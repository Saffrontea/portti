package main

// WireGuard on the gateway: one wg(4) interface per org with a tunnel
// (policy orgs[].wireguard: name ptN, the org's net and port), in the org's
// FIB and in the interface group "pt" (what pf.conf refers to). Its peers
// are exactly the org's WireGuard devices (key -> address/32) and
// connectors (key -> address/32 + routes). Each org's gateway private key
// is generated here and never leaves ptgw; the public keys are reported to
// ptorg and ptctl in the agent's report, so enrollment can hand them out.
//
// wg(4) only accepts a packet from a peer if its source address is in that
// peer's allowed-ips, which is what makes `wg:<key>` a trustworthy channel
// for ptproxy; pf additionally drops tunnel addresses arriving elsewhere.
//
// Routing per org: the org's FIB holds its tunnel net (the interface's own
// prefix), its connectors' routes and a default route out; FIB 0 (the
// gateway's own services: ptproxy, unbound) holds every org's tunnel net,
// so answers find their way back, and no org's private routes. An org in
// FIB 0 shares that table (policy validation keeps such orgs' routes apart).

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"portti/ptctl/internal/policy"
)

// tunGroup is the interface group of the org tunnels (pf.conf: $wg_if).
const tunGroup = "pt"

type route struct {
	fib int
	dst string // "default", a prefix, or "host:<address>"
	via string // an interface name, or "gw:<address>"
}

type wireguard struct {
	keyDir string

	mu      sync.Mutex
	pubs    map[string]string // org id -> gateway public key
	pending *policy.Policy    // failed to apply; retried every tick
	applied uint64
}

func run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return string(out), nil
}

func (g *wireguard) keyPath(org string) string { return filepath.Join(g.keyDir, "wg-"+org+".key") }

// ensureKey creates the org's private key once (0600) and returns the public key.
func (g *wireguard) ensureKey(org string) (string, error) {
	path := g.keyPath(org)
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		k, err := run("wg", "genkey")
		if err != nil {
			return "", err
		}
		if err := writeAtomic(path, []byte(strings.TrimSpace(k)+"\n"), 0o600); err != nil {
			return "", err
		}
		log.Printf("wireguard: generated gateway key %s", path)
	}
	cmd := exec.Command("wg", "pubkey")
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	cmd.Stdin = f
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("wg pubkey: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// keys: the gateway's public key per org tunnel (reported to both planes:
// ptorg hands them to enrolling devices).
func (g *wireguard) keys() map[string]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return maps.Clone(g.pubs)
}

// apply brings the interfaces in line with p; on error it is retried by retry().
func (g *wireguard) apply(p *policy.Policy) error {
	err := g.sync(p)
	g.mu.Lock()
	defer g.mu.Unlock()
	if err != nil {
		g.pending = p
		return fmt.Errorf("wireguard v%d: %w", p.Version, err)
	}
	g.pending, g.applied = nil, p.Version
	return nil
}

func (g *wireguard) retry() error {
	g.mu.Lock()
	p := g.pending
	g.mu.Unlock()
	if p == nil {
		return nil
	}
	return g.apply(p)
}

// groupMembers lists the interfaces of the org tunnel group.
func groupMembers() []string {
	out, err := run("ifconfig", "-g", tunGroup)
	if err != nil {
		return nil // no member yet: the group does not exist
	}
	return strings.Fields(out)
}

// defaultGateway is FIB 0's default router and its interface (orgs' FIBs
// go out the same way).
func defaultGateway() (gw, ifn string, err error) {
	out, err := run("route", "-n", "get", "default")
	if err != nil {
		return "", "", err
	}
	for l := range strings.SplitSeq(out, "\n") {
		l = strings.TrimSpace(l)
		if v, ok := strings.CutPrefix(l, "gateway:"); ok {
			gw = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(l, "interface:"); ok {
			ifn = strings.TrimSpace(v)
		}
	}
	if gw == "" || ifn == "" {
		return "", "", errors.New("route get default: no gateway")
	}
	return gw, ifn, nil
}

func (g *wireguard) sync(p *policy.Policy) error {
	want := map[string]*policy.Org{} // interface -> org
	for i := range p.Orgs {
		if o := &p.Orgs[i]; o.WireGuard.Net != "" {
			want[o.WireGuard.Ifname] = o
		}
	}
	for _, ifn := range groupMembers() {
		if want[ifn] == nil {
			if _, err := run("ifconfig", ifn, "destroy"); err != nil {
				return err
			}
			log.Printf("wireguard: destroyed %s (no org has it)", ifn)
		}
	}
	pubs := map[string]string{}
	wantRoutes := map[route]bool{}
	var upstream, upIf string
	ifnames := make([]string, 0, len(want))
	for ifn := range want {
		ifnames = append(ifnames, ifn)
	}
	sort.Strings(ifnames)
	for _, ifn := range ifnames {
		o := want[ifn]
		pub, err := g.syncOrg(o)
		if err != nil {
			return fmt.Errorf("org %s: %w", o.ID, err)
		}
		pubs[o.ID] = pub
		for _, c := range o.Connectors {
			for _, r := range c.Routes {
				wantRoutes[route{o.FIB, r, ifn}] = true
			}
		}
		// wg sites: their networks behind the org's tunnel, in its FIB and in
		// FIB 0 (ptproxy and unbound answer from there; site prefixes are
		// unique across orgs, policy validation sees to it)
		for _, st := range o.Sites {
			if st.Kind != policy.SiteWG {
				continue
			}
			for _, src := range st.Sources {
				wantRoutes[route{o.FIB, src, ifn}] = true
				wantRoutes[route{0, src, ifn}] = true
			}
		}
		if o.FIB != 0 {
			// the tunnel net in both tables: the org's (its connected route
			// stays in the FIB the address was added in, if the interface
			// moved since) and FIB 0 (answers from ptproxy, unbound)
			wantRoutes[route{o.FIB, o.WireGuard.Net, ifn}] = true
			wantRoutes[route{0, o.WireGuard.Net, ifn}] = true
			if upstream == "" {
				if upstream, upIf, err = defaultGateway(); err != nil {
					return err
				}
			}
			// out like FIB 0: the upstream router is on a network whose
			// connected route only FIB 0 has, so reach it by its interface
			wantRoutes[route{o.FIB, "host:" + upstream, upIf}] = true
			wantRoutes[route{o.FIB, "default", "gw:" + upstream}] = true
			// The gateway's own addresses are its own in the org's FIB too.
			// Without them a packet pf rdr's to ptproxy (10.1.0.1:3129, an
			// address of another interface) is not taken as for this host in
			// the org's FIB: it is forwarded by the default route, NATed on
			// the way out, and comes back from the outside address.
			for _, a := range localAddrs(staticRoutes(0)) {
				wantRoutes[route{o.FIB, "host:" + a, "lo0"}] = true
			}
		}
	}
	g.mu.Lock()
	g.pubs = pubs
	g.mu.Unlock()
	return syncRoutes(wantRoutes, want)
}

// syncOrg brings one org's interface and peers in line; returns the public key.
func (g *wireguard) syncOrg(o *policy.Org) (string, error) {
	ifn := o.WireGuard.Ifname
	pub, err := g.ensureKey(o.ID)
	if err != nil {
		return "", err
	}
	if _, err := run("ifconfig", ifn); err != nil {
		if _, err := run("ifconfig", "wg", "create", "name", ifn); err != nil {
			return "", err
		}
		log.Printf("wireguard: created %s for org %s", ifn, o.ID)
	}
	if _, err := run("ifconfig", ifn, "group", tunGroup); err != nil {
		return "", err
	}
	// the FIB of packets arriving on the interface: the org's table
	if out, _ := run("ifconfig", ifn); !strings.Contains(out, "fib: "+strconv.Itoa(o.FIB)) && (o.FIB != 0 || strings.Contains(out, "fib: ")) {
		if _, err := run("ifconfig", ifn, "fib", strconv.Itoa(o.FIB)); err != nil {
			return "", fmt.Errorf("%w (does the gateway have net.fibs > %d?)", err, o.FIB)
		}
		log.Printf("wireguard: %s in fib %d", ifn, o.FIB)
	}
	if _, err := run("wg", "set", ifn, "private-key", g.keyPath(o.ID), "listen-port", strconv.Itoa(o.WireGuard.Port)); err != nil {
		return "", err
	}
	gw := o.Gateway().String()
	addr := fmt.Sprintf("%s/%d", gw, o.Prefix().Bits())
	if out, _ := run("ifconfig", ifn, "inet"); !strings.Contains(out, "inet "+gw+" ") {
		if _, err := run("ifconfig", ifn, "inet", addr); err != nil {
			return "", err
		}
		log.Printf("wireguard: %s address %s", ifn, addr)
	}
	if _, err := run("ifconfig", ifn, "up"); err != nil {
		return "", err
	}

	want := map[string]string{} // key -> allowed ips, as wg(8) prints them
	for _, d := range o.Devices {
		if d.WgKey != "" {
			want[d.WgKey] = d.IP + "/32"
		}
	}
	// connectors: their tunnel address plus the private networks behind them
	for _, c := range o.Connectors {
		ips := append([]string{c.IP + "/32"}, c.Routes...)
		sort.Strings(ips)
		want[c.WgKey] = strings.Join(ips, " ")
	}
	// wg sites: the router's tunnel address plus the site's networks (wg(4)
	// takes those sources from this peer only: the link decides the org)
	for _, st := range o.Sites {
		if st.Kind == policy.SiteWG {
			ips := append([]string{st.IP + "/32"}, st.Sources...)
			sort.Strings(ips)
			want[st.WgKey] = strings.Join(ips, " ")
		}
	}
	out, err := run("wg", "show", ifn, "allowed-ips")
	if err != nil {
		return "", err
	}
	have := parseAllowedIPs(out)
	var added, removed []string
	for k := range have {
		if _, ok := want[k]; !ok {
			if _, err := run("wg", "set", ifn, "peer", k, "remove"); err != nil {
				return "", err
			}
			removed = append(removed, k[:8])
		}
	}
	for k, ips := range want {
		if sameSet(have[k], ips) {
			continue
		}
		if _, err := run("wg", "set", ifn, "peer", k, "allowed-ips", strings.ReplaceAll(ips, " ", ",")); err != nil {
			return "", err
		}
		added = append(added, ips)
	}
	if len(added)+len(removed) > 0 {
		sort.Strings(added)
		log.Printf("wireguard %s (org %s): peers set %v, removed %v (%d total)", ifn, o.ID, added, removed, len(want))
	}
	return pub, nil
}

// parseAllowedIPs reads `wg show <if> allowed-ips`: "<key>\t<ip/len> [...]" or "(none)".
func parseAllowedIPs(out string) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		ips := f[1:]
		if ips[0] == "(none)" {
			ips = nil
		}
		m[f[0]] = strings.Join(ips, " ")
	}
	return m
}

func sameSet(a, b string) bool {
	x, y := strings.Fields(a), strings.Fields(b)
	sort.Strings(x)
	sort.Strings(y)
	return strings.Join(x, " ") == strings.Join(y, " ")
}

// route(8): the table is the trailing modifier "-fib N" (route(8): add
// [-net] destination gateway [-fib number]; get/delete likewise).

func routeFib(r route) []string { return []string{"-fib", strconv.Itoa(r.fib)} }

// routeDst: route(8) arguments naming r's destination.
func routeDst(r route) []string {
	if r.dst == "default" {
		return []string{"default"}
	}
	if h, ok := strings.CutPrefix(r.dst, "host:"); ok {
		return []string{"-host", h}
	}
	return []string{"-net", r.dst}
}

// routeAdd: route(8) add arguments for r.
func routeAdd(r route) []string {
	args := append([]string{"-q", "add"}, routeDst(r)...)
	if gw, ok := strings.CutPrefix(r.via, "gw:"); ok {
		args = append(args, gw)
	} else {
		args = append(args, "-interface", r.via)
	}
	return append(args, routeFib(r)...)
}

func routeDel(fib int, dst string) []string {
	return append(append([]string{"-q", "delete"}, routeDst(route{fib: fib, dst: dst})...), routeFib(route{fib: fib})...)
}

// netstatDst: how `netstat -rn` names r's destination ("default", the
// address of a host route, a prefix).
func netstatDst(dst string) string {
	if h, ok := strings.CutPrefix(dst, "host:"); ok {
		return h
	}
	return dst
}

// staticRoute is a static route as `netstat -rn -4 -F N` lists it.
type staticRoute struct {
	dst, gw, flags, netif string
}

// localAddrs are the gateway's own addresses: FIB 0's host routes via lo0
// (net.add_addr_allfibs=0 puts them in FIB 0 only).
func localAddrs(have []staticRoute) []string {
	var out []string
	for _, h := range have {
		if h.netif == "lo0" && strings.Contains(h.flags, "H") && h.dst != "127.0.0.1" {
			out = append(out, h.dst)
		}
	}
	return out
}

// staticRoutes lists the static (S) IPv4 routes of a FIB.
func staticRoutes(fib int) []staticRoute {
	out, err := run("netstat", "-rn", "-4", "-F", strconv.Itoa(fib))
	if err != nil {
		return nil
	}
	var rs []staticRoute
	for l := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || !strings.Contains(f[2], "S") || f[0] == "Destination" {
			continue
		}
		rs = append(rs, staticRoute{f[0], f[1], f[2], f[3]})
	}
	return rs
}

// routeIn: r is in place among a FIB's static routes.
func routeIn(r route, have []staticRoute) bool {
	for _, h := range have {
		if h.dst != netstatDst(r.dst) {
			continue
		}
		if gw, ok := strings.CutPrefix(r.via, "gw:"); ok {
			return h.gw == gw
		}
		return h.netif == r.via
	}
	return false
}

// numFIBs is net.fibs (1 if unreadable).
func numFIBs() int {
	out, err := run("sysctl", "-n", "net.fibs")
	if err != nil {
		return 1
	}
	n, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || n < 1 {
		return 1
	}
	return n
}

// syncRoutes makes the routes this agent owns exactly want, reading the
// tables (not a memory of past changes, which a restart would lose): in
// FIB 0 its routes are the static ones via an org tunnel; FIBs above 0
// are the orgs', so every static route there is its own.
func syncRoutes(want map[route]bool, tunnels map[string]*policy.Org) error {
	nf := numFIBs()
	for r := range want {
		if r.fib >= nf {
			return fmt.Errorf("route %s in fib %d: the gateway has net.fibs=%d", r.dst, r.fib, nf)
		}
	}
	// add what is missing, host routes first (a default route needs its gateway reachable)
	var order []route
	for r := range want {
		order = append(order, r)
	}
	sort.Slice(order, func(i, j int) bool {
		hi, hj := strings.HasPrefix(order[i].dst, "host:"), strings.HasPrefix(order[j].dst, "host:")
		if hi != hj {
			return hi
		}
		return fmt.Sprint(order[i]) < fmt.Sprint(order[j])
	})
	for _, r := range order {
		if routeIn(r, staticRoutes(r.fib)) {
			continue
		}
		run("route", routeDel(r.fib, r.dst)...) // a stale one elsewhere
		if _, err := run("route", routeAdd(r)...); err != nil {
			return err
		}
		log.Printf("wireguard: route fib %d %s via %s", r.fib, r.dst, r.via)
	}
	// remove what is ours and no longer wanted
	members := map[string]bool{}
	for _, ifn := range groupMembers() {
		members[ifn] = true
	}
	for f := range nf {
		for _, h := range staticRoutes(f) {
			if f == 0 && !members[h.netif] {
				continue // the gateway's own (default route, control tunnel, ...)
			}
			wanted := false
			for r := range want {
				if r.fib == f && netstatDst(r.dst) == h.dst {
					wanted = true
				}
			}
			if !wanted {
				dst := h.dst
				if dst != "default" && !strings.Contains(dst, "/") {
					dst = "host:" + dst
				}
				run("route", routeDel(f, dst)...)
				log.Printf("wireguard: route fib %d %s removed", f, h.dst)
			}
		}
	}
	return nil
}

// endpoints: each peer's observed endpoint on every org tunnel (`wg show
// <if> endpoints`; keys are unique across orgs).
func (g *wireguard) endpoints() map[string]string {
	m := map[string]string{}
	for _, ifn := range groupMembers() {
		out, err := run("wg", "show", ifn, "endpoints")
		if err != nil {
			continue
		}
		for l := range strings.SplitSeq(out, "\n") {
			f := strings.Fields(l)
			if len(f) == 2 && f[1] != "(none)" {
				m[f[0]] = f[1]
			}
		}
	}
	return m
}
