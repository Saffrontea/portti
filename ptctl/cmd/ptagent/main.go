// ptagent — runs next to ptproxy (in ptgw).
//
// Pulls the policy's two parts (docs/org-plane.md): the frame from ptctl and
// every org's contents from ptorg (ETag each), merges them (internal/policy
// Merge: an org whose new contents do not fit keeps its last good ones, or
// is blocked) and atomically replaces ptproxy's policy file, whose version is
// this gateway's own generation counter. It reports what it applied to
// both planes. Logs are not its business: logpush ships ptproxy's log,
// ptagent's own and the firewall records ptagent writes (see
// docs/log-platform.md).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"portti/ptctl/internal/dnsconf"
	"portti/ptctl/internal/fw"
	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
)

type agent struct {
	ctl, id    string
	token      string // ptctl's agent token
	org        string // ptorg's gateway side
	orgToken   string // ptorg's agent token
	statePath  string // what was applied (generation, frame, each org's contents)
	policyPath string
	bundlePath string
	bundleGID  int // -1: leave ownership alone
	fw         *firewall
	wg         *wireguard
	client     *http.Client

	dnsPath   string // unbound config for private app names ("" = not here)
	dnsLast   string
	relayPath string // relay table for ptrelay ("" = no relay here)
	relayLast []byte

	epSent time.Time
	epLast map[string]string

	frameTag, contentsTag string
	frame                 *policy.Frame               // newest frame that validated
	frameErr              string                      // the newest frame was refused
	cands                 map[string]*policy.Contents // newest contents per org (nil: never fetched)
	contentsErr           string
	good                  map[string]*policy.Contents // applied per org
	rejected              []policy.Rejection
	gen                   uint64 // generation of the policy ptproxy runs

	repSent time.Time
	repLast []byte

	pol *policy.Policy // last applied (categories are re-synced against it)
	cat catState
}

// agentState is what the agent applied, kept across restarts (so a
// restart with ptorg or ptctl unreachable changes nothing).
type agentState struct {
	Generation uint64                      `json:"generation"`
	Frame      *policy.Frame               `json:"frame"`
	Good       map[string]*policy.Contents `json:"good"`
}

func main() {
	host, _ := os.Hostname()
	ctl := flag.String("ctl", "http://10.3.0.2:8080", "ptctl's agent side (the frame, the CA, the category database)")
	id := flag.String("id", host, "agent id")
	tokenFile := flag.String("token-file", "/usr/local/etc/ptagent/token", "ptctl agent token file")
	org := flag.String("org", "http://10.3.0.3:8090", "ptorg's gateway side (the orgs' contents)")
	orgTokenFile := flag.String("org-token-file", "/usr/local/etc/ptagent/ptorg.token", "ptorg agent token file")
	statePath := flag.String("state", "/var/db/ptagent/state.json", "what was applied (kept across restarts)")
	pol := flag.String("policy", "/usr/local/etc/ptproxy/policy.json", "ptproxy policy file to manage")
	interval := flag.Duration("interval", 2*time.Second, "poll interval")
	bundle := flag.String("tls-bundle", "/usr/local/etc/ptproxy/tls/gateway.pem", "gateway CA bundle (intermediate + root + key)")
	caInterval := flag.Duration("ca-interval", time.Minute, "gateway CA check interval")
	corpIf := flag.String("corp-if", "epair21b", "corp-side interface (firewall anchor rules); empty disables the firewall")
	corpNet := flag.String("corp-net", "10.1.0.0/24", "corp network")
	extIf := flag.String("ext-if", "epair20b", "NAT (outside) interface, for peer-to-peer underlay rules")
	pflogIf := flag.String("pflog", "pflog0", "pflog interface to read firewall logs from")
	fwLog := flag.String("fw-log", "/var/log/ptagent-fw.log", "where firewall records go (JSON lines; logpush ships them)")
	wgKeys := flag.String("wg-key-dir", "/usr/local/etc/ptagent", "where the orgs' gateway WireGuard private keys are (wg-<org id>.key, created on first use); empty disables the org tunnels")
	dnsPath := flag.String("dns-conf", "/var/unbound/conf.d/portti-apps.conf", "resolver config for private app names (local_unbound); empty disables")
	relayPath := flag.String("relay-table", "/var/run/ptrelay/table.json", "table for ptrelay (policy wireguard.relay); empty disables")
	tlsGroup := flag.String("tls-group", "ptsign", "group allowed to read the bundle (ptproxy's signer, which alone holds the CA key; never the proxy's own group); empty = root only")
	flag.Parse()
	httpx.SetProduct("ptagent")

	tok, err := os.ReadFile(*tokenFile)
	if err != nil {
		log.Fatal(err)
	}
	otok, err := os.ReadFile(*orgTokenFile)
	if err != nil {
		log.Fatal(err)
	}
	a := &agent{
		ctl: strings.TrimRight(*ctl, "/"), id: *id, token: strings.TrimSpace(string(tok)),
		org: strings.TrimRight(*org, "/"), orgToken: strings.TrimSpace(string(otok)), statePath: *statePath,
		policyPath: *pol, bundlePath: *bundle,
		client: &http.Client{Timeout: 10 * time.Second, Transport: httpx.Transport(nil)}, relayPath: *relayPath, dnsPath: *dnsPath,
	}
	if *wgKeys != "" {
		a.wg = &wireguard{keyDir: *wgKeys}
	}
	if *corpIf != "" {
		out, err := openRecordLog(*fwLog)
		if err != nil {
			log.Fatal(err)
		}
		a.fw = &firewall{corpIf: *corpIf, corpNet: *corpNet, extIf: *extIf, pflogIf: *pflogIf, out: out}
		go a.fw.readPflog()
	}
	a.bundleGID = -1
	if *tlsGroup != "" {
		g, err := user.LookupGroup(*tlsGroup)
		if err != nil {
			log.Fatalf("tls-group: %v", err)
		}
		if a.bundleGID, err = strconv.Atoi(g.Gid); err != nil {
			log.Fatalf("tls-group: %v", err)
		}
	}
	if err := a.loadState(); err != nil {
		log.Fatal(err)
	}
	if b, err := os.ReadFile(a.policyPath); err == nil {
		if p, err := policy.Parse(b); err == nil {
			a.gen = max(a.gen, p.Version)
			if a.wg != nil { // report the keys even before the next policy change
				if err := a.wg.apply(p); err != nil {
					log.Print(err) // retry() picks it up
				}
			}
		}
	}
	log.Printf("ptagent %s: ctl=%s org=%s policy=%s (generation %d)", a.id, a.ctl, a.org, a.policyPath, a.gen)

	var lastErr [6]string // de-duplicate repeated errors in our own log
	report := func(i int, err error) {
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		if msg != lastErr[i] {
			if msg == "" {
				log.Printf("recovered")
			} else {
				log.Print(msg)
			}
			lastErr[i] = msg
		}
	}
	var lastCA time.Time
	for {
		report(0, a.syncPolicy())
		report(1, a.sendReport())
		if a.wg != nil {
			report(5, a.wg.retry())
			report(5, a.syncEndpoints())
		}
		if a.fw != nil {
			report(3, a.fw.refresh())
			report(4, a.fw.out.reopenIfMoved())
		}
		if time.Since(lastCA) >= *caInterval {
			err := a.ensureGatewayCA()
			report(2, err)
			if err == nil {
				lastCA = time.Now()
			} // on error, retry on the next tick
		}
		time.Sleep(*interval)
	}
}

// request: a call to ptctl.
func (a *agent) request(method, path string, body io.Reader) (*http.Request, error) {
	return a.requestTo(a.ctl, a.token, method, path, body)
}

// orgRequest: a call to ptorg.
func (a *agent) orgRequest(method, path string, body io.Reader) (*http.Request, error) {
	return a.requestTo(a.org, a.orgToken, method, path, body)
}

func (a *agent) requestTo(base, token, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequest(method, base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Portti-Agent", a.id)
	return req, nil
}

func (a *agent) loadState() error {
	b, err := os.ReadFile(a.statePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var st agentState
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("%s: %w", a.statePath, err)
	}
	a.gen, a.good = st.Generation, st.Good
	if st.Frame != nil {
		f, err := policy.ParseFrame(st.Frame.Marshal())
		if err != nil {
			return fmt.Errorf("%s: frame: %w", a.statePath, err)
		}
		a.frame = f
	}
	if a.good != nil {
		a.cands = maps.Clone(a.good) // until ptorg answers: what was applied
	}
	return nil
}

func (a *agent) saveState() error {
	b, _ := json.MarshalIndent(agentState{Generation: a.gen, Frame: a.frame, Good: a.good}, "", "  ")
	if err := os.MkdirAll(filepath.Dir(a.statePath), 0o700); err != nil {
		return err
	}
	return writeAtomic(a.statePath, b, 0o600)
}

// get fetches one part (ETag): its body, or nil when unchanged.
func (a *agent) get(req *http.Request, tag *string, what string) ([]byte, error) {
	if *tag != "" {
		req.Header.Set("If-None-Match", *tag)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil, nil
	case http.StatusOK:
	default:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("%s: %s: %s", what, resp.Status, bytes.TrimSpace(msg))
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	*tag = resp.Header.Get("ETag")
	return b, nil
}

// fetch brings the frame and the contents up to date; true if either changed.
func (a *agent) fetch() (bool, error) {
	changed := false
	var errs []error
	req, err := a.request("GET", "/api/frame", nil)
	if err != nil {
		return false, err
	}
	tag := a.frameTag
	if b, err := a.get(req, &tag, "frame"); err != nil {
		errs = append(errs, err)
	} else if b != nil {
		if f, err := policy.ParseFrame(b); err != nil {
			a.frameErr = err.Error()
			errs = append(errs, fmt.Errorf("frame from ptctl rejected: %w", err)) // never hand ptproxy something invalid
		} else {
			a.frame, a.frameTag, a.frameErr, changed = f, tag, "", true
		}
	}
	req, err = a.orgRequest("GET", "/api/contents", nil)
	if err != nil {
		return false, err
	}
	tag = a.contentsTag
	if b, err := a.get(req, &tag, "contents"); err != nil {
		a.contentsErr = err.Error()
		errs = append(errs, err)
	} else if b != nil {
		var in struct {
			Orgs map[string]json.RawMessage `json:"orgs"`
		}
		if err := json.Unmarshal(b, &in); err != nil {
			a.contentsErr = err.Error()
			errs = append(errs, fmt.Errorf("contents: %w", err))
		} else {
			cands := map[string]*policy.Contents{}
			for id, raw := range in.Orgs {
				c, err := policy.ParseContents(raw)
				if err != nil { // that org's newest is refused; the others go on
					a.rejectedNow(policy.Rejection{Org: id, Error: err.Error()})
					if g := a.good[id]; g != nil {
						cands[id] = g
					}
					continue
				}
				cands[id] = c
			}
			a.cands, a.contentsTag, a.contentsErr, changed = cands, tag, "", true
		}
	} else {
		a.contentsErr = ""
	}
	return changed, errors.Join(errs...)
}

func (a *agent) rejectedNow(r policy.Rejection) {
	log.Printf("org %s: contents refused: %s", r.Org, r.Error)
}

// merge builds the policy from the frame and the contents; nil when there
// is nothing to apply yet (no frame, or no contents ever fetched: a gateway
// that cannot reach ptorg keeps what it runs).
func (a *agent) merge() (*policy.Policy, error) {
	if a.frame == nil || a.cands == nil {
		return nil, nil
	}
	p, applied, rej, err := policy.Merge(a.frame, a.cands, a.good)
	if err != nil {
		a.frameErr = err.Error()
		return nil, fmt.Errorf("frame v%d with the orgs' contents: %w", a.frame.Version, err)
	}
	for _, r := range rej {
		known := false
		for _, o := range a.rejected {
			known = known || (o.Org == r.Org && o.Version == r.Version)
		}
		if !known {
			log.Printf("org %s: contents v%d refused (keeping v%d): %s", r.Org, r.Version, r.Kept, r.Error)
		}
	}
	a.rejected, a.good = rej, applied
	return p, nil
}

func (a *agent) syncPolicy() error {
	changed, ferr := a.fetch()
	if !changed && a.pol != nil {
		if ferr != nil {
			return ferr
		}
		return a.syncCategories(a.pol) // ptctl's database may have changed
	}
	p, err := a.merge()
	if err != nil || p == nil {
		return errors.Join(ferr, err)
	}
	// the tries it names first: ptproxy would block on categories it lacks
	if err := a.syncCategories(p); err != nil {
		return errors.Join(ferr, err)
	}
	// a new generation only when what ptproxy runs changes
	p.Version = a.gen
	body := p.Marshal()
	cur, rerr := os.ReadFile(a.policyPath)
	if rerr != nil || !bytes.Equal(cur, body) {
		a.gen++
		p.Version = a.gen
		body = p.Marshal()
		if err := writeAtomic(a.policyPath, body, 0o644); err != nil {
			return fmt.Errorf("policy write: %w", err)
		}
		log.Printf("applied generation %d: frame v%d, %d orgs (%s)", a.gen, a.frame.Version, len(p.Orgs), a.versions())
	}
	if err := a.saveState(); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	a.pol = p
	errs := []error{ferr}
	if a.wg != nil { // before the firewall: its rules name the interface
		if err := a.wg.apply(p); err != nil {
			errs = append(errs, err) // retry() picks it up
		}
	}
	if a.fw != nil {
		if err := a.fw.apply(p); err != nil { // on failure refresh() retries
			errs = append(errs, err)
		}
	}
	if err := a.applyDNS(p); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// versions: "org:version" of what is applied, for the log.
func (a *agent) versions() string {
	var out []string
	for _, of := range a.frame.Orgs {
		v := uint64(0)
		if g := a.good[of.ID]; g != nil {
			v = g.Version
		}
		out = append(out, fmt.Sprintf("%s v%d", of.ID, v))
	}
	return strings.Join(out, ", ")
}

// sendReport tells both planes what is applied, when it changed (or every
// 30 s, which also says the agent is alive).
func (a *agent) sendReport() error {
	rep := map[string]any{"generation": a.gen, "orgs": map[string]uint64{}, "rejected": a.rejected}
	if a.frame != nil {
		rep["frame_applied"] = a.frame.Version
	}
	if a.frameErr != "" {
		rep["frame_error"] = a.frameErr
	}
	if a.contentsErr != "" {
		rep["contents_error"] = a.contentsErr
	}
	for id, c := range a.good {
		rep["orgs"].(map[string]uint64)[id] = c.Version
	}
	if a.wg != nil {
		rep["wg_public_keys"] = a.wg.keys()
		rep["fibs"] = numFIBs() // the gateway's capacity: orgs get FIBs 1 .. fibs-1
	}
	if a.fw != nil {
		v, e := a.fw.status()
		rep["fw_generation"] = v
		if e != "" {
			rep["fw_error"] = e
		}
	}
	if a.cat.manifest != nil {
		rep["catdb"] = a.cat.manifest.Version
	}
	b, _ := json.Marshal(rep)
	if bytes.Equal(b, a.repLast) && time.Since(a.repSent) < 30*time.Second {
		return nil
	}
	var errs []error
	for _, to := range []struct {
		what string
		req  func(string, string, io.Reader) (*http.Request, error)
	}{{"ptctl", a.request}, {"ptorg", a.orgRequest}} {
		req, err := to.req("POST", "/api/agents/report", bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := a.client.Do(req)
		if err != nil {
			errs = append(errs, fmt.Errorf("report to %s: %w", to.what, err))
			continue
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			errs = append(errs, fmt.Errorf("report to %s: %s", to.what, resp.Status))
		}
	}
	if len(errs) == 0 {
		a.repSent, a.repLast = time.Now(), b
	}
	return errors.Join(errs...)
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// syncEndpoints reports the WireGuard endpoints the gateway observes to the
// control plane (peer-to-peer coordination) and re-applies the firewall when
// they moved (its peer-to-peer rules name them).
func (a *agent) syncEndpoints() error {
	eps := a.wg.endpoints()
	if eps == nil {
		return nil
	}
	// the NAT mappings of device -> connector flows (this gateway is the NAT)
	if ss, err := exec.Command("pfctl", "-ss").Output(); err == nil {
		byEp := map[string]string{} // observed endpoint -> key
		for k, v := range eps {
			byEp[v] = k
		}
		for pair, pub := range fw.NatMappings(string(ss)) {
			dev, con := byEp[pair[0]], byEp[pair[1]]
			if dev != "" && con != "" {
				eps[policy.MappingKey(dev, con)] = pub
			}
		}
	}
	var fwChanged bool
	var pol *policy.Policy
	if a.fw != nil {
		fwChanged, pol = a.fw.setEndpoints(eps)
	}
	if pol != nil {
		a.writeRelay(pol.Relay(eps))
	}
	// the coordinator needs every change (mappings too); the firewall only peers'
	same := len(eps) == len(a.epLast)
	for k, v := range eps {
		same = same && a.epLast[k] == v
	}
	if same && time.Since(a.epSent) < time.Minute {
		return nil
	}
	b, _ := json.Marshal(map[string]any{"endpoints": eps})
	req, err := a.orgRequest("POST", "/api/agents/endpoints", bytes.NewReader(b)) // the coordinator is ptorg's
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("endpoints: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("endpoints: %s", resp.Status)
	}
	a.epSent, a.epLast = time.Now(), eps
	if fwChanged && pol != nil {
		log.Printf("wireguard: endpoints changed (%d peers), re-applying firewall", len(eps))
		return a.fw.apply(pol)
	}
	return nil
}

// writeRelay hands ptrelay its table (pairs + the endpoints this gateway
// observed) when it changed. ptrelay re-reads it by mtime.
func (a *agent) writeRelay(t policy.RelayTable) {
	if a.relayPath == "" {
		return
	}
	b, _ := json.MarshalIndent(t, "", "  ")
	if bytes.Equal(b, a.relayLast) {
		return
	}
	if err := os.MkdirAll(filepath.Dir(a.relayPath), 0o755); err != nil {
		log.Printf("relay table: %v", err)
		return
	}
	tmp := a.relayPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		log.Printf("relay table: %v", err)
		return
	}
	if err := os.Rename(tmp, a.relayPath); err != nil {
		log.Printf("relay table: %v", err)
		return
	}
	a.relayLast = b
	log.Printf("relay table: %d pairs", len(t.Pairs))
}

// applyDNS writes the resolver's private app names (per-device views) and
// reloads it when they changed.
func (a *agent) applyDNS(p *policy.Policy) error {
	if a.dnsPath == "" {
		return nil
	}
	c := dnsconf.Compile(p)
	if c == a.dnsLast {
		return nil
	}
	if cur, err := os.ReadFile(a.dnsPath); err != nil || string(cur) != c {
		if err := writeAtomic(a.dnsPath, []byte(c), 0o644); err != nil {
			return fmt.Errorf("dns: %w", err)
		}
		// unbound's reload re-reads views and data but does not open new
		// listening addresses: those need a restart
		cmd := exec.Command("local-unbound-control", "reload")
		if dnsNeedsRestart(string(cur), c) {
			cmd = exec.Command("service", "local_unbound", "restart")
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("dns: %s: %v: %s", strings.Join(cmd.Args, " "), err, bytes.TrimSpace(out))
		}
		log.Printf("dns: private app names for generation %d loaded", p.Version)
	}
	a.dnsLast = c
	return nil
}

// dnsNeedsRestart: did the listening addresses change between two configs?
func dnsNeedsRestart(old, new string) bool {
	ifs := func(c string) string {
		var out []string
		for l := range strings.SplitSeq(c, "\n") {
			if t := strings.TrimSpace(l); strings.HasPrefix(t, "interface:") {
				out = append(out, t)
			}
		}
		return strings.Join(out, ",")
	}
	return ifs(old) != ifs(new)
}
