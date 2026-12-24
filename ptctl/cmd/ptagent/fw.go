package main

// L3/L4 firewall: compile the policy into the pf anchors "portti/fw" (the
// orgs' and the top-level firewall), "portti/pa" (Private Access L4) and
// "portti/tun" (each org's tunnel services) and load each atomically with
// pfctl; read pflog0 through tcpdump and ship one {"type":"fw"} line per
// logged packet (first packet of each state), attributed to its org.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os/exec"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"portti/ptctl/internal/fw"
	"portti/ptctl/internal/policy"
)

const (
	anchor    = "portti/fw"
	paAnchor  = "portti/pa"     // Private Access L4, evaluated before the internal-network blocks
	tunAnchor = "portti/tun"    // per-org tunnel services (resolver, ICMP, WireGuard port)
	fwRefresh = 5 * time.Minute // re-resolve host names in tables
)

type firewall struct {
	corpIf, corpNet, pflogIf string
	extIf                    string // NAT side (peer-to-peer underlay)
	eps                      policy.Endpoints

	mu       sync.Mutex
	pending  *policy.Policy // failed to load; retried by refresh
	pol      *policy.Policy
	compiled fw.Compiled
	labels   map[string][]fw.Label // anchor base name -> rule number -> org and rule
	applied  uint64
	err      string
	main     []string // labels of ptgw's main ruleset, by rule number
	loadedAt time.Time
	tableAt  time.Time // the tunnel source table last checked
	out      *recordLog
}

// apply loads p's firewall into the anchors. pfctl -f replaces an anchor's
// rules and tables in one transaction.
func (f *firewall) apply(p *policy.Policy) error {
	f.mu.Lock()
	o := fw.Opts{CorpIf: f.corpIf, CorpNet: f.corpNet, TunIf: tunGroup, ExtIf: f.extIf, Endpoints: f.eps}
	f.mu.Unlock()
	c := fw.Compile(p, o)
	pa := fw.CompilePA(p, o)
	tun := fw.CompileTun(p, o)
	var errs []string
	// the sources real only on an org tunnel first: pf.conf rdr's, NATs and
	// antispoofs by them, and the anchors' org sources include them
	if err := syncTunnelTable(p); err != nil {
		errs = append(errs, err.Error())
	}
	for _, l := range []struct{ anchor, text string }{{anchor, c.Text}, {paAnchor, pa.Text}, {tunAnchor, tun.Text}} {
		cmd := exec.Command("pfctl", "-a", l.anchor, "-f", "-")
		cmd.Stdin = strings.NewReader(l.text)
		if out, err := cmd.CombinedOutput(); err != nil {
			errs = append(errs, fmt.Sprintf("pfctl %s: %v: %s", l.anchor, err, bytes.TrimSpace(out)))
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(errs) > 0 {
		f.pending = p
		f.err = strings.Join(errs, "; ")
		return fmt.Errorf("firewall v%d: %s", p.Version, f.err)
	}
	if sr, err := exec.Command("pfctl", "-sr").Output(); err == nil {
		f.main = fw.MainLabels(string(sr))
	}
	// rule numbers as pf counts them (lists expand), for pflog attribution
	f.labels = map[string][]fw.Label{}
	for _, a := range []string{anchor, paAnchor, tunAnchor} {
		if sr, err := exec.Command("pfctl", "-a", a, "-sr").Output(); err == nil {
			f.labels[path.Base(a)] = fw.AnchorLabels(string(sr))
		}
	}
	changed := f.applied != p.Version
	f.pending = nil
	f.pol, f.compiled, f.applied, f.err, f.loadedAt = p, c, p.Version, "", time.Now()
	if changed {
		log.Printf("firewall v%d loaded into anchors %s (%d rules, skipped %v), %s (%d rules, skipped %v) and %s (%d rules)",
			p.Version, anchor, len(c.Rules), c.Skipped, paAnchor, len(pa.Rules), pa.Skipped, tunAnchor, len(tun.Rules))
	}
	return nil
}

// syncTunnelTable makes pf's tunnel source table exactly p's (a reload of
// pf.conf resets it to the pool alone).
func syncTunnelTable(p *policy.Policy) error {
	want := fw.TunnelSources(p)
	if out, err := exec.Command("pfctl", "-t", fw.TunnelTable, "-T", "show").Output(); err == nil {
		have := strings.Fields(string(out))
		slices.Sort(have)
		w := slices.Clone(want)
		slices.Sort(w)
		if slices.Equal(have, w) {
			return nil
		}
	}
	args := append([]string{"-t", fw.TunnelTable, "-T", "replace"}, want...)
	if out, err := exec.Command("pfctl", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("pfctl table %s: %v: %s", fw.TunnelTable, err, bytes.TrimSpace(out))
	}
	log.Printf("firewall: table %s = %v", fw.TunnelTable, want)
	return nil
}

// refresh retries a failed load, and reloads periodically when tables
// contain host names (pfctl resolves them only at load time); every 30 s it
// checks the tunnel source table (pf.conf reloads reset it).
func (f *firewall) refresh() error {
	f.mu.Lock()
	if f.pol != nil && time.Since(f.tableAt) > 30*time.Second {
		f.tableAt = time.Now()
		pol := f.pol
		f.mu.Unlock()
		if err := syncTunnelTable(pol); err != nil {
			return err
		}
		f.mu.Lock()
	}
	p := f.pending
	if p == nil && f.pol != nil && f.compiled.HasNames && time.Since(f.loadedAt) > fwRefresh {
		p = f.pol
	}
	f.mu.Unlock()
	if p == nil {
		return nil
	}
	return f.apply(p)
}

func (f *firewall) status() (uint64, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.applied, f.err
}

type fwLine struct {
	Type          string `json:"type"`
	TS            int64  `json:"ts_ms"`
	Mode          string `json:"mode"`
	Client        string `json:"client"`
	Org           string `json:"org"` // org id ("" = none)
	User          string `json:"user"`
	Method        string `json:"method"` // protocol
	Host          string `json:"host"`   // destination address
	Port          int    `json:"port"`
	Action        string `json:"action"`
	Rule          string `json:"rule"`
	PolicyVersion uint64 `json:"policy_version"`
	Status        int    `json:"status"`
}

func (f *firewall) record(ev fw.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	l := fw.Label{Rule: "pf-main"}
	switch {
	case ev.Anchor != "" && ev.SubRule >= 0 && ev.SubRule < len(f.labels[ev.Anchor]):
		l = f.labels[ev.Anchor][ev.SubRule]
	case ev.Anchor == "" && ev.MainRule >= 0 && ev.MainRule < len(f.main):
		l.Rule = f.main[ev.MainRule] // ptgw's own pf.conf (e.g. pf:internal)
	}
	user := ""
	if f.pol != nil {
		og := f.pol.OriginOf(ev.Src)
		if l.Org == "" && og.Org != nil {
			l.Org = og.Org.ID // a main-ruleset rule: the source tells the org
		}
		if og.Device != nil && og.Org != nil && og.Org.ID == l.Org {
			user = og.Device.User
		}
	}
	action := map[string]string{"pass": "allow", "block": "block"}[ev.Action]
	b, _ := json.Marshal(fwLine{"fw", time.Now().UnixMilli(), "firewall", ev.Src, l.Org, user, ev.Proto, ev.Dst, ev.DstPort, action, l.Rule, f.applied, 0})
	if err := f.out.write(append(b, '\n')); err != nil {
		log.Printf("firewall record: %v", err)
	}
}

// readPflog runs tcpdump on the pflog interface forever (restarting on exit).
func (f *firewall) readPflog() {
	for {
		cmd := exec.Command("tcpdump", "-l", "-n", "-e", "-tt", "-i", f.pflogIf)
		out, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			log.Printf("pflog: %v", err)
			time.Sleep(10 * time.Second)
			continue
		}
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if ev, ok := fw.ParseLine(sc.Text()); ok {
				f.record(ev)
			}
		}
		log.Printf("pflog: tcpdump exited: %v", cmd.Wait())
		time.Sleep(5 * time.Second)
	}
}

// setEndpoints records observed endpoints; true if they changed (the
// peer-to-peer rules depend on them, so the caller re-applies).
func (f *firewall) setEndpoints(eps policy.Endpoints) (bool, *policy.Policy) {
	// only the peers' own endpoints matter to the rules; NAT mappings
	// ("dev|con" keys) come and go with traffic and are for the coordinator
	peers := policy.Endpoints{}
	for k, v := range eps {
		if !strings.Contains(k, "|") {
			peers[k] = v
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	same := len(peers) == len(f.eps)
	for k, v := range peers {
		same = same && f.eps[k] == v
	}
	f.eps = peers
	return !same, f.pol
}
