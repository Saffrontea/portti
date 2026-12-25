package fw

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"portti/ptctl/internal/policy"
)

func k(c byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{c}, 32)) }

var opts = Opts{CorpIf: "epair21b", CorpNet: "10.1.0.0/24", TunIf: "pt"}

// one org "oaaa" with corp address devices and a firewall; %s = identity
var compileDoc = `{"version":7,"default":"allow",%s
	"firewall":{"default":"allow","rules":[{"name":"anon-dns","action":"allow","proto":"udp","dst":["9.9.9.9"],"ports":[53]}]},
	"orgs":[{"id":"oaaa","name":"Acme",
		"groups":[{"id":"g-eng","name":"eng"},{"id":"g-sales","name":"sales"},{"id":"g-hr","name":"hr"}],
		"users":[{"id":"u-alice","name":"alice","groups":["eng"]},
		         {"id":"u-bob","name":"bob","groups":["sales"]}],
		"devices":[{"ip":"10.1.0.10","user":"alice"},{"ip":"10.1.0.11","user":"bob"}],
		"sites":[{"name":"hq","kind":"ip","sources":["10.1.0.128/25"]}],
		"firewall":{"default":"block","rules":[
		  {"name":"eng-ssh","action":"allow","proto":"tcp","dst":["github.com","192.0.2.0/24"],"ports":[22,2222],"groups":["eng"]},
		  {"name":"hr-only","action":"allow","proto":"tcp","dst":["any"],"ports":[443],"groups":["hr"]},
		  {"name":"dns-quad8","action":"allow","proto":"udp","dst":["8.8.8.8"],"ports":[53]},
		  {"name":"no-icmp","action":"block","proto":"icmp","dst":["any"]}]}}]}`

func TestCompile(t *testing.T) {
	p, err := policy.Parse(fmt.Appendf(nil, compileDoc, `"identity":{"ip_bound":true},`))
	if err != nil {
		t.Fatal(err)
	}
	c := Compile(p, opts)
	ifs := "{ epair21b pt }"
	want := []string{
		"# org oaaa",
		"table <o0> const { 10.1.0.128/25 10.1.0.10 10.1.0.11 }",
		"table <s1> const { 10.1.0.10 }",
		"table <d2> const { github.com 192.0.2.0/24 }",
		`pass in quick log on ` + ifs + ` inet proto tcp from <s1> to <d2> port { 22 2222 } label "ptfw:oaaa/eng-ssh"`,
		"# oaaa/hr-only: skipped, no device for its users/groups",
		"table <d3> const { 8.8.8.8/32 }",
		`pass in quick log on ` + ifs + ` inet proto udp from <o0> to <d3> port { 53 } label "ptfw:oaaa/dns-quad8"`,
		`block return in quick log on ` + ifs + ` inet proto icmp from <o0> to any label "ptfw:oaaa/no-icmp"`,
		`block return in quick log on ` + ifs + ` inet from <o0> to any label "ptfw:oaaa/default"`,
		"# traffic of no org",
		`pass in quick log on ` + ifs + ` inet proto udp from 10.1.0.0/24 to <d4> port { 53 } label "ptfw:-/anon-dns"`,
		`pass in quick log on ` + ifs + ` inet from 10.1.0.0/24 to any label "ptfw:-/default"`,
	}
	for _, w := range want {
		if !strings.Contains(c.Text, w+"\n") {
			t.Errorf("missing line:\n  %s\nin:\n%s", w, c.Text)
		}
	}
	// org rules come first: they are quick, the top level gets what is left
	if strings.Index(c.Text, "ptfw:oaaa/default") > strings.Index(c.Text, "ptfw:-/anon-dns") {
		t.Error("org rules after the top level")
	}
	names := []string{}
	for _, r := range c.Rules {
		names = append(names, r.Org+"/"+r.Name)
	}
	if got := strings.Join(names, ","); got != "oaaa/eng-ssh,oaaa/dns-quad8,oaaa/no-icmp,oaaa/default,/anon-dns,/default" {
		t.Errorf("rule order %s", got)
	}
	if !c.HasNames || len(c.Skipped) != 1 || c.Skipped[0] != "oaaa/hr-only" {
		t.Errorf("HasNames=%v Skipped=%v", c.HasNames, c.Skipped)
	}

	// Without ip_bound, bare-IP devices stand for nobody: user rules are
	// skipped, and the org's sources are its site only.
	p, err = policy.Parse(fmt.Appendf(nil, compileDoc, ""))
	if err != nil {
		t.Fatal(err)
	}
	c = Compile(p, opts)
	if strings.Join(c.Skipped, ",") != "oaaa/eng-ssh,oaaa/hr-only" || strings.Contains(c.Text, "10.1.0.10") ||
		!strings.Contains(c.Text, "table <o0> const { 10.1.0.128/25 }\n") {
		t.Errorf("without ip_bound: Skipped=%v\n%s", c.Skipped, c.Text)
	}
}

func TestParseLine(t *testing.T) {
	cases := []struct {
		line string
		want Event
	}{
		// verbatim from `tcpdump -n -e -tt -i pflog0` in ptgw (FreeBSD 15.1)
		{"1796909899.165791 rule 7.fw.2/0(match): block in on epair21b: 10.1.0.10.24855 > 172.65.251.78.22: Flags [S], seq 652080320, win 65535, options [mss 1460,nop,wscale 8,sackOK,TS val 1984934764 ecr 0], length 0",
			Event{"fw", 7, 2, "block", "tcp", "10.1.0.10", 24855, "172.65.251.78", 22}},
		{"1796909903.384095 rule 7.fw.0/0(match): pass in on epair21b: 10.1.0.10.46191 > 8.8.8.8.53: 38529+ A? www.freebsd.org. (33)",
			Event{"fw", 7, 0, "pass", "udp", "10.1.0.10", 46191, "8.8.8.8", 53}},
		{"1796909901.276996 rule 4/0(match): block in on epair21b: 10.1.0.10.20238 > 10.0.0.3.8080: Flags [S], seq 1087069571, win 65535, length 0",
			Event{"", 4, -1, "block", "tcp", "10.1.0.10", 20238, "10.0.0.3", 8080}},
		{"1796908580.3 rule 7.fw.1/0(match): pass in on epair21b: 10.1.0.10 > 8.8.8.8: ICMP echo request, id 1, seq 0, length 64",
			Event{"fw", 7, 1, "pass", "icmp", "10.1.0.10", 0, "8.8.8.8", 0}},
	}
	for _, c := range cases {
		got, ok := ParseLine(c.line)
		if !ok || got != c.want {
			t.Errorf("ParseLine(%q)\n got  %+v %v\n want %+v", c.line, got, ok, c.want)
		}
	}
	if _, ok := ParseLine("tcpdump: listening on pflog0"); ok {
		t.Error("noise must not parse")
	}
}

func TestMainLabels(t *testing.T) {
	sr := `pass in quick on epair21b inet proto udp from 10.1.0.0/24 to (epair21b) port = domain keep state
pass in quick on epair21b inet proto tcp from 10.1.0.0/24 to (epair21b) port = 3128 flags S/SA keep state
block return in log quick on epair21b inet from 10.1.0.0/24 to <__automatic_0> label "pf:internal"
anchor "portti/fw" all
block return in log on epair21b all label "pf:fallback"
`
	got := strings.Join(MainLabels(sr), ",")
	if got != "pf-main#0,pf-main#1,pf:internal,pf-main#3,pf:fallback" {
		t.Error(got)
	}
}

// An org of the PA tests: tunnel pt<n> on 10.2.<n>.0/24, connector "dc" for
// 10.4.0.0/24 (the same private net in every org), apps as given.
func paOrg(id string, n int, fib int, dev, con byte, extra, apps string) string {
	return fmt.Sprintf(`{"id":%q,"name":"Same","fib":%d,"wireguard":{"ifname":"pt%d","net":"10.2.%d.0/24","port":%d},
		"groups":[{"id":"g-eng-%s","name":"eng"},{"id":"g-hr-%s","name":"hr"}],
		"users":[{"id":"u-alice-%s","name":"alice","groups":["eng"]},{"id":"u-bob-%s","name":"bob"}],
		"devices":[{"ip":"10.2.%d.3","user":"alice","wg_key":%q},{"ip":"10.2.%d.4","user":"bob","wg_key":%q}],
		"connectors":[{"name":"dc","ip":"10.2.%d.2","wg_key":%q,"routes":["10.4.0.0/24"]}]%s,
		"private_apps":[%s]}`, id, fib, n, n, 51829+n, id, id, id, id, n, k(dev), n, k(dev+1), n, k(con), extra, apps)
}

func TestCompilePA(t *testing.T) {
	apps := `{"name":"wiki","hosts":["wiki.corp"],"addrs":["10.4.0.10"],"ports":[80,443],"connector":"dc","mode":"inspect"},
		  {"name":"db","addrs":["10.4.0.10"],"ports":[5432,80],"connector":"dc","mode":"inspect","groups":["eng"]},
		  {"name":"hr","addrs":["10.4.0.30"],"ports":[22],"connector":"dc","mode":"inspect","groups":["hr"]},
		  {"name":"files","addrs":["10.4.0.20"],"ports":[445],"connector":"dc","mode":"direct"}`
	p, err := policy.Parse([]byte(`{"version":9,"default":"allow","wireguard":{"endpoint_host":"10.1.0.1"},"orgs":[` +
		paOrg("oaaa", 1, 1, 1, 10, `,"sites":[{"name":"hq","kind":"ip","sources":["10.1.0.0/24"]}]`, apps) + `,` +
		paOrg("obbb", 2, 2, 3, 11, ``, `{"name":"files","addrs":["10.4.0.10"],"ports":[445],"connector":"dc","mode":"direct"}`) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	c := CompilePA(p, opts)
	for _, w := range []string{
		"# oaaa/wiki: HTTP(S) only, handled by ptproxy",
		"table <pa0_src> const { 10.2.1.3 }",
		`pass in quick log on { pt1 epair21b } inet proto tcp from <pa0_src> to { 10.4.0.10/32 } port { 5432 } keep state label "ptpa:oaaa/db"`,
		"# oaaa/hr: skipped, no device for its users/groups",
		`block return in quick log on pt1 inet from any to { 10.4.0.20/32 } label "ptpa:oaaa/files:direct-only"`,
		`block return in quick log on epair21b inet from { 10.1.0.0/24 } to { 10.4.0.20/32 } label "ptpa:oaaa/files:direct-only"`,
		// obbb's direct app at acme's inspected address: only on obbb's tunnel
		`block return in quick log on pt2 inet from any to { 10.4.0.10/32 } label "ptpa:obbb/files:direct-only"`,
		"nat on pt1 inet from 10.2.1.0/24 to { 10.4.0.10/32 10.4.0.30/32 } -> 10.2.1.1",
	} {
		if !strings.Contains(c.Text, w+"\n") {
			t.Errorf("missing:\n  %s\nin:\n%s", w, c.Text)
		}
	}
	if strings.Contains(c.Text, "port { 5432 80 }") {
		t.Error("HTTP port of an inspect app must stay with ptproxy")
	}
	if strings.Contains(c.Text, "on pt1 inet from any to { 10.4.0.10/32 } label \"ptpa:obbb") || strings.Contains(c.Text, "nat on pt2") {
		t.Errorf("one org's rules leak onto another's tunnel:\n%s", c.Text)
	}
	got := AnchorLabels(`pass in log quick on pt1 inet proto tcp from <pa0_src> to 10.4.0.10 port = 5432 flags S/SA keep state label "ptpa:oaaa/db"
block return in log quick on pt2 inet from any to 10.4.0.10 label "ptpa:obbb/files:direct-only"
pass in log quick on epair21b inet proto udp from 10.1.0.0/24 to <d4> port = domain keep state label "ptfw:-/anon-dns"
pass in quick on pt1 inet proto udp from 10.2.1.0/24 to 10.2.1.1 port = domain keep state label "pttun:oaaa/dns"
pass in quick all`)
	want := []Label{{"oaaa", "app:db"}, {"obbb", "app:files:direct-only"}, {"", "anon-dns"}, {"oaaa", "tun:dns"}, {"", "anchor#4"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("labels: %v", got)
	}
	if l := ParseLabel("pf:internal"); l != (Label{Rule: "pf:internal"}) {
		t.Errorf("main ruleset label: %v", l)
	}
}

func TestCompilePANatAndP2P(t *testing.T) {
	p, err := policy.Parse([]byte(`{"version":9,"default":"allow","wireguard":{"endpoint_host":"10.1.0.1","nat_inside":"10.1.0.0/24","nat_public":"10.0.0.2"},"orgs":[` +
		paOrg("oaaa", 1, 0, 1, 10, ``, `{"name":"db","addrs":["10.4.0.10"],"ports":[5432],"connector":"dc","mode":"inspect"},
		  {"name":"files","addrs":["10.4.0.20"],"ports":[5432],"connector":"dc","mode":"direct","groups":["eng"]}`) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	o := opts
	o.ExtIf = "epair20b"
	o.Endpoints = policy.Endpoints{}
	if none := CompilePA(p, o); !strings.Contains(none.Text, "# p2p oaaa/dc: connector endpoint not observed yet") {
		t.Errorf("unobserved:\n%s", none.Text)
	}
	o.Endpoints = policy.Endpoints{k(1): "10.1.0.10:40000", k(10): "10.0.0.4:50000"}
	c := CompilePA(p, o)
	want := []string{
		"nat on pt1 inet from 10.2.1.0/24 to { 10.4.0.10/32 } -> 10.2.1.1",
		`pass in quick log on epair21b inet proto udp from 10.1.0.10 port 40000 to 10.0.0.4 port 50000 keep state label "ptpa:oaaa/p2p:dc"`,
		`block return in quick log on pt1 inet from any to { 10.4.0.20/32 } label "ptpa:oaaa/files:direct-only"`,
	}
	for _, w := range want {
		if !strings.Contains(c.Text, w+"\n") {
			t.Errorf("missing:\n  %s\nin:\n%s", w, c.Text)
		}
	}
	// translation before filtering
	if strings.Index(c.Text, "nat on pt1") > strings.Index(c.Text, "pass in quick") {
		t.Errorf("nat after filter:\n%s", c.Text)
	}
	m := NatMappings(`all udp 10.0.0.2:51820 -> 10.0.0.4:36375       MULTIPLE:MULTIPLE
all udp 10.0.0.4:36375 <- 10.1.0.10:40005       NO_TRAFFIC:SINGLE
all udp 10.0.0.2:50592 (10.1.0.10:40005) -> 10.0.0.4:36375       SINGLE:NO_TRAFFIC
all tcp 10.1.0.1:3129 (198.18.0.1:443) <- 10.2.0.3:47501       FIN_WAIT_2:FIN_WAIT_2`)
	if len(m) != 1 || m[[2]string{"10.1.0.10:40005", "10.0.0.4:36375"}] != "10.0.0.2:50592" {
		t.Errorf("mappings: %v", m)
	}
}

func TestCompilePARelay(t *testing.T) {
	p, err := policy.Parse([]byte(`{"version":9,"default":"allow","wireguard":{"endpoint_host":"10.1.0.1","nat_inside":"10.1.0.0/24","nat_public":"10.0.0.2","relay":"10.0.0.2:41000"},"orgs":[` +
		paOrg("oaaa", 1, 0, 1, 10, ``, `{"name":"files","addrs":["10.4.0.20"],"ports":[5432],"connector":"dc","mode":"direct","groups":["eng"],"relay":"encrypted"}`) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	o := opts
	o.ExtIf = "epair20b"
	o.Endpoints = policy.Endpoints{k(1): "10.1.0.10:40000", k(10): "10.0.0.4:50000"}
	c := CompilePA(p, o)
	pr := p.Relay(nil).Pairs[0] // ports: the pair's slot (policy tests cover the slots)
	for _, w := range []string{
		fmt.Sprintf(`pass in quick log on epair21b inet proto udp from 10.1.0.10 to 10.0.0.2 port %d keep state label "ptpa:oaaa/relay:dc"`, pr.DevicePort),
		fmt.Sprintf(`pass in quick log on epair20b inet proto udp from 10.0.0.4 to 10.0.0.2 port %d keep state label "ptpa:oaaa/relay:dc"`, pr.ConnectorPort),
		`block return in quick log on pt1 inet from any to { 10.4.0.20/32 } label "ptpa:oaaa/files:direct-only"`,
	} {
		if !strings.Contains(c.Text, w+"\n") {
			t.Errorf("missing:\n  %s\nin:\n%s", w, c.Text)
		}
	}
	if strings.Count(c.Text, "ptpa:oaaa/relay:") != 2 {
		t.Errorf("relay rules:\n%s", c.Text)
	}
}

func TestCompileTun(t *testing.T) {
	p, err := policy.Parse([]byte(`{"default":"block","wireguard":{"endpoint_host":"10.1.0.1"},"orgs":[` +
		paOrg("oaaa", 1, 1, 1, 10, ``, ``) + `,` + paOrg("obbb", 2, 2, 3, 11, ``, ``) + `,{"id":"occc","name":"No tunnel"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	c := CompileTun(p, opts)
	for _, w := range []string{
		`pass in quick on pt1 inet proto { tcp udp } from 10.2.1.0/24 to 10.2.1.1 port 53 label "pttun:oaaa/dns"`,
		`pass in quick on pt1 inet proto icmp from 10.2.1.0/24 to 10.2.1.1 label "pttun:oaaa/icmp"`,
		`pass in quick on epair21b inet proto udp from 10.1.0.0/24 to (epair21b) port 51830 label "pttun:oaaa/wg"`,
		`pass in quick on pt2 inet proto { tcp udp } from 10.2.2.0/24 to 10.2.2.1 port 53 label "pttun:obbb/dns"`,
		`pass in quick on epair21b inet proto udp from 10.1.0.0/24 to (epair21b) port 51831 label "pttun:obbb/wg"`,
	} {
		if !strings.Contains(c.Text, w+"\n") {
			t.Errorf("missing:\n  %s\nin:\n%s", w, c.Text)
		}
	}
	if strings.Contains(c.Text, "occc") || strings.Contains(c.Text, "from 10.2.1.0/24 to 10.2.2.1") {
		t.Errorf("tunnels:\n%s", c.Text)
	}
}

// UDP to apps: every port is L4 (pf), 443 included (ptgw pf.conf: no QUIC rdr to internal nets).
func TestCompilePAUDP(t *testing.T) {
	p, err := policy.Parse([]byte(`{"version":9,"default":"allow","wireguard":{"endpoint_host":"10.1.0.1"},"orgs":[` +
		paOrg("oaaa", 1, 1, 1, 10, `,"sites":[{"name":"hq","kind":"ip","sources":["10.1.0.0/24"]}]`,
			`{"name":"web","addrs":["10.4.0.10"],"ports":[443],"connector":"dc","mode":"inspect"},
			 {"name":"quic","addrs":["10.4.0.10"],"proto":"udp","ports":[443,8443],"connector":"dc","mode":"inspect","groups":["eng"]},
			 {"name":"voip","addrs":["10.4.0.50"],"proto":"udp","ports":[5060],"connector":"dc","mode":"inspect"}`) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	c := CompilePA(p, opts)
	for _, w := range []string{
		`inet proto udp from <pa0_src> to { 10.4.0.10/32 } port { 443 8443 } keep state label "ptpa:oaaa/quic"`,
		`inet proto udp from <pa1_src> to { 10.4.0.50/32 } port { 5060 } keep state label "ptpa:oaaa/voip"`,
		"# oaaa/web: HTTP(S) only, handled by ptproxy",
	} {
		if !strings.Contains(c.Text, w) {
			t.Errorf("missing:\n  %s\nin:\n%s", w, c.Text)
		}
	}
	if !strings.Contains(c.Text, "nat on pt1 inet from 10.2.1.0/24 to { 10.4.0.10/32 10.4.0.50/32 } -> 10.2.1.1") {
		t.Errorf("udp apps SNATed like any L4 app:\n%s", c.Text)
	}
}

// wg sites: their networks are tunnel sources (the pf table), the org's in
// its anchors, never corp's.
func TestWgSites(t *testing.T) {
	site := `,"sites":[{"name":"hq","kind":"ip","sources":["10.1.0.128/25"]},{"name":"branch","kind":"wg","sources":["10.5.1.0/24"],"ip":"10.2.1.9","wg_key":"` + k(20) + `"}]`
	apps := `{"name":"files","addrs":["10.4.0.20"],"ports":[445],"connector":"dc","mode":"direct"}`
	p, err := policy.Parse([]byte(`{"default":"block","wireguard":{"pool":"10.2.0.0/16","endpoint_host":"10.1.0.1"},"orgs":[` +
		paOrg("oaaa", 1, 1, 1, 10, site, apps) + `,` + paOrg("obbb", 2, 2, 3, 11, ``, ``) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(TunnelSources(p), " "); got != "10.2.0.0/16 10.5.1.0/24" {
		t.Errorf("tunnel sources: %s", got)
	}
	tun := CompileTun(p, opts).Text
	if !strings.Contains(tun, `pass in quick on pt1 inet proto { tcp udp } from { 10.2.1.0/24 10.5.1.0/24 } to 10.2.1.1 port 53 label "pttun:oaaa/dns"`) ||
		strings.Contains(tun, "on pt2 inet proto { tcp udp } from { ") {
		t.Errorf("tun:\n%s", tun)
	}
	pa := CompilePA(p, opts).Text
	if !strings.Contains(pa, `block return in quick log on epair21b inet from { 10.1.0.128/25 } to { 10.4.0.20/32 }`) || strings.Contains(pa, "epair21b inet from { 10.1.0.128/25 10.5.1.0/24 }") {
		t.Errorf("corp sources must not hold wg sites:\n%s", pa)
	}
	main := Compile(p, opts).Text
	if !strings.Contains(main, "10.5.1.0/24") {
		t.Errorf("the org's firewall must cover its wg site:\n%s", main)
	}
}

func TestLabelCannotEndItsQuotes(t *testing.T) {
	if l := label("ptpa", "oaaa", `x" from any`); l != "ptpa:oaaa/x from any" {
		t.Fatalf("label: %q", l)
	}
}
