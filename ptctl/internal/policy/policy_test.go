package policy

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

const testOrg = "oaaa"

// inOrg is a policy with top-level members top (must set "default") and
// one org "oaaa" whose members are org (written as policy documents are:
// this only adds the org's id and name and the enclosing array).
func inOrg(top, org string) string {
	sep := ""
	if org != "" {
		sep = ","
	}
	return `{` + top + `,"orgs":[{"id":"` + testOrg + `","name":"Test"` + sep + org + `}]}`
}

// The tunnel an org of the tests uses unless a test says otherwise.
const (
	wgTop = `"wireguard":{"endpoint_host":"10.1.0.1"}`
	wgOrg = `"wireguard":{"ifname":"pt1","net":"10.2.0.0/24","port":51830}`
)

func parseOrg(t *testing.T, doc string) (*Policy, *Org) {
	t.Helper()
	p, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return p, p.OrgByID(testOrg)
}

func k(c string) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte(c), 32)) }

func TestMatch(t *testing.T) {
	cases := []struct {
		pat, host string
		want      bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "www.example.com", false},
		{"*.example.com", "www.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "badexample.com", false},
		{"*", "anything", true},
	}
	for _, c := range cases {
		if got := Match(c.pat, c.host); got != c.want {
			t.Errorf("Match(%q,%q)=%v want %v", c.pat, c.host, got, c.want)
		}
	}
}

func TestParseAndEvaluate(t *testing.T) {
	_, o := parseOrg(t, inOrg(`"version":3,"default":"block"`, `"default":"allow","rules":[
		{"name":"allow-docs","action":"allow","hosts":["docs.Example.com."]},
		{"name":"block-ex","action":"block","hosts":["example.com","*.example.com"]}]`))
	if o.Rules[0].Hosts[0] != "docs.example.com" {
		t.Errorf("not normalized: %q", o.Rules[0].Hosts[0])
	}
	for host, want := range map[string][2]string{
		"docs.example.com": {"allow", "allow-docs"},
		"WWW.example.com":  {"block", "block-ex"},
		"freebsd.org":      {"allow", "default"},
	} {
		d := o.Evaluate(host, HostCats{}, Req{}, nil)
		a, r := d.Action, d.Rule
		if string(a) != want[0] || r != want[1] {
			t.Errorf("Evaluate(%q)=(%s,%s) want %v", host, a, r, want)
		}
	}
}

func TestParseRejects(t *testing.T) {
	top := `"default":"allow"`
	bad := map[string]string{
		"unknown key":     inOrg(top, `"rulez":[]`),
		"unknown top key": `{"default":"allow","users":[]}`,
		"no top default":  `{"orgs":[]}`,
		"bad default":     inOrg(`"default":"maybe"`, ``),
		"bad org default": inOrg(top, `"default":"maybe"`),
		"no name":         inOrg(top, `"rules":[{"action":"block","hosts":["a.com"]}]`),
		"reserved name":   inOrg(top, `"rules":[{"name":"default","action":"block","hosts":["a.com"]}]`),
		"dup name":        inOrg(top, `"rules":[{"name":"x","action":"block","hosts":["a.com"]},{"name":"x","action":"block","hosts":["b.com"]}]`),
		"empty hosts":     inOrg(top, `"rules":[{"name":"x","action":"block","hosts":[]}]`),
		"mid wildcard":    inOrg(top, `"rules":[{"name":"x","action":"block","hosts":["a.*.com"]}]`),
		"bad char":        inOrg(top, `"rules":[{"name":"x","action":"block","hosts":["a b.com"]}]`),
		"trailing data":   `{"default":"allow"} {}`,
		"bad action":      inOrg(top, `"rules":[{"name":"x","action":"deny","hosts":["a.com"]}]`),
		"empty label":     inOrg(top, `"rules":[{"name":"x","action":"block","hosts":["a..com"]}]`),
		"no user id":      inOrg(top, `"users":[{"name":"a"}]`),
		"dup user id":     inOrg(top, `"users":[{"id":"u-a","name":"a"},{"id":"u-a","name":"b"}]`),
		"dup user":        inOrg(top, `"users":[{"id":"u-a","name":"a"},{"id":"u-b","name":"a"}]`),
		"bad user name":   inOrg(top, `"users":[{"id":"u-ab","name":"A B"}]`),
		"bad device ip":   inOrg(top, `"users":[{"id":"u-a","name":"a"}],"devices":[{"ip":"10.1.0.300","user":"a"}]`),
		"v6 device":       inOrg(top, `"users":[{"id":"u-a","name":"a"}],"devices":[{"ip":"::1","user":"a"}]`),
		"dup device":      inOrg(top, `"users":[{"id":"u-a","name":"a"}],"devices":[{"ip":"10.1.0.1","user":"a"},{"ip":"10.1.0.1","user":"a"}]`),
		"bad tls default": inOrg(top, `"tls_inspection":{"default":"maybe"}`),
		"bad tls host":    inOrg(top, `"tls_inspection":{"inspect":["a b"]}`),
		"path no slash":   inOrg(top, `"rules":[{"name":"x","action":"block","hosts":["a.com"],"paths":["admin"]}]`),
		"path mid star":   inOrg(top, `"rules":[{"name":"x","action":"block","hosts":["a.com"],"paths":["/a*b"]}]`),
		"path query":      inOrg(top, `"rules":[{"name":"x","action":"block","hosts":["a.com"],"paths":["/a?b=1"]}]`),
		"fw bad proto":    inOrg(top, `"firewall":{"rules":[{"name":"x","action":"allow","proto":"gre","dst":["any"]}]}`),
		"fw icmp port":    inOrg(top, `"firewall":{"rules":[{"name":"x","action":"allow","proto":"icmp","dst":["any"],"ports":[1]}]}`),
		"fw bad port":     inOrg(top, `"firewall":{"rules":[{"name":"x","action":"allow","proto":"tcp","dst":["any"],"ports":[70000]}]}`),
		"fw no dst":       inOrg(top, `"firewall":{"rules":[{"name":"x","action":"allow","proto":"tcp","dst":[]}]}`),
		"fw v6 dst":       inOrg(top, `"firewall":{"rules":[{"name":"x","action":"allow","proto":"tcp","dst":["2001:db8::/32"]}]}`),
		"fw wild dst":     inOrg(top, `"firewall":{"rules":[{"name":"x","action":"allow","proto":"tcp","dst":["*.example.com"]}]}`),
		"fw bad default":  inOrg(top, `"firewall":{"default":"drop"}`),
		"bad group ref":   inOrg(top, `"rules":[{"name":"x","action":"block","hosts":["a.com"],"groups":["Eng!"]}]`),
	}
	for name, in := range bad {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestIdentityRules(t *testing.T) {
	_, o := parseOrg(t, inOrg(`"default":"block","require_auth":true`, `"default":"block",
		"groups":[{"id":"g-eng","name":"eng"},{"id":"g-sales","name":"sales"}],
		"users":[{"id":"u-alice","name":"alice","groups":["eng"]},
		         {"id":"u-bob","name":"bob","groups":["sales"]}],
		"rules":[
		  {"name":"eng-github","action":"allow","hosts":["github.com"],"groups":["eng"]},
		  {"name":"bob-only","action":"allow","hosts":["crm.example"],"users":["bob"]},
		  {"name":"everyone","action":"allow","hosts":["*.freebsd.org"]}]`))
	if o.Users[0].ID != "u-alice" || o.UserByID("u-bob").Name != "bob" {
		t.Error("UserByID")
	}
	alice, bob := o.User("alice"), o.User("bob")
	for _, c := range []struct {
		host string
		u    *User
		rule string
	}{
		{"github.com", alice, "eng-github"},
		{"github.com", bob, "default"},
		{"github.com", nil, "default"},
		{"crm.example", bob, "bob-only"},
		{"crm.example", alice, "default"},
		{"www.freebsd.org", nil, "everyone"},
	} {
		if r := o.Evaluate(c.host, HostCats{}, Req{}, c.u).Rule; r != c.rule {
			t.Errorf("Evaluate(%q,%v)=%s want %s", c.host, c.u, r, c.rule)
		}
	}
}

// Cross-check with ptproxy's Rust test vector.
func TestRename(t *testing.T) {
	p, o := parseOrg(t, inOrg(`"default":"allow"`, `"groups":[{"id":"g-eng","name":"eng"}],
		"users":[{"id":"u1aaa","name":"alice","groups":["eng"]},{"id":"u2bbb","name":"bob","groups":[]}],
		"devices":[{"ip":"10.1.0.10","user":"alice"}],
		"rules":[{"name":"r","action":"block","hosts":["x"],"users":["alice","bob"]}],
		"response_rules":[{"name":"rr","action":"block","hosts":["x"],"users":["alice"],"status":["5xx"]}],
		"firewall":{"default":"allow","rules":[{"name":"f","action":"allow","proto":"tcp","dst":["any"],"users":["alice"]}]}`))
	if err := o.RenameUser("alice", "bob"); err == nil {
		t.Error("rename onto an existing name accepted")
	}
	if err := o.RenameUser("alice", "alicia"); err != nil {
		t.Fatal(err)
	}
	if o.UserByID("u1aaa").Name != "alicia" || o.Devices[0].User != "alicia" || o.Rules[0].Users[0] != "alicia" ||
		o.ResponseRules[0].Users[0] != "alicia" || o.Firewall.Rules[0].Users[0] != "alicia" || o.Rules[0].Users[1] != "bob" {
		t.Errorf("references not renamed: %+v", o)
	}
	if err := p.Normalize(); err != nil {
		t.Fatal(err)
	}
}

func TestDevices(t *testing.T) {
	p, o := parseOrg(t, inOrg(`"default":"allow","identity":{"ip_bound":true}`, `"users":[{"id":"u-alice","name":"alice"}],
		"devices":[{"ip":" 10.1.0.10 ","user":"alice"}]`))
	if do, u := p.DeviceUser("10.1.0.10"); u == nil || u.Name != "alice" || do != o {
		t.Errorf("got %v %v", do, u)
	}
	if do, u := p.DeviceUser("10.1.0.99"); u != nil || do != nil {
		t.Error("unknown device must be anonymous, in no org")
	}
	if _, err := Parse([]byte(inOrg(`"default":"allow"`, `"devices":[{"ip":"10.1.0.11","user":"ghost"}]`))); err == nil {
		t.Error("a device of an unknown user accepted")
	}
}

// Same cases as ptproxy's channels test.
func TestChannels(t *testing.T) {
	key := strings.Repeat("A", 43) + "="
	doc := func(ipBound bool) string {
		return inOrg(fmt.Sprintf(`"default":"allow","identity":{"ip_bound":%v},%s`, ipBound, wgTop), wgOrg+`,
		"users":[{"id":"u-alice","name":"alice"},{"id":"u-bob","name":"bob"}],
		"devices":[{"ip":"10.2.0.10","user":"alice","wg_key":" `+key+` "},{"ip":"10.1.0.11","user":"bob"}]`)
	}
	p, o := parseOrg(t, doc(false))
	devUser := func(p *Policy, ip string) string {
		if _, u := p.DeviceUser(ip); u != nil {
			return u.Name
		}
		return ""
	}
	if og := p.OriginOf("10.2.0.10"); og.Channel != "wg:"+key || og.Device == nil || og.Org != o || devUser(p, "10.2.0.10") != "alice" {
		t.Errorf("wg device: %+v", og)
	}
	if og := p.OriginOf("10.1.0.11"); og.Channel != "" || og.Org != nil || devUser(p, "10.1.0.11") != "" {
		t.Errorf("bare-IP device must not count without ip_bound: %+v", og)
	}
	if og := p.OriginOf("10.1.0.99"); og.Channel != "" {
		t.Errorf("unknown address: %+v", og)
	}
	p, _ = parseOrg(t, doc(true))
	if og := p.OriginOf("10.1.0.11"); og.Channel != "ip:10.1.0.11" || og.Device == nil || devUser(p, "10.1.0.11") != "bob" {
		t.Errorf("ip_bound device: %+v", og)
	}
	if og := p.OriginOf("10.1.0.99"); og.Channel != "ip:10.1.0.99" || og.Device != nil || og.Org != nil {
		t.Errorf("ip_bound anonymous: %+v", og)
	}
	user := `"users":[{"id":"u-a","name":"a"},{"id":"u-b","name":"b"}],`
	for name, bad := range map[string]string{
		"key outside net": inOrg(`"default":"allow",`+wgTop, wgOrg+`,`+user+`"devices":[{"ip":"10.1.0.5","user":"a","wg_key":"`+key+`"}]`),
		"key on gateway":  inOrg(`"default":"allow",`+wgTop, wgOrg+`,`+user+`"devices":[{"ip":"10.2.0.1","user":"a","wg_key":"`+key+`"}]`),
		"key without net": inOrg(`"default":"allow"`, user+`"devices":[{"ip":"10.2.0.9","user":"a","wg_key":"`+key+`"}]`),
		"ip dev in net":   inOrg(`"default":"allow",`+wgTop, wgOrg+`,`+user+`"devices":[{"ip":"10.2.0.9","user":"a"}]`),
		"net too big":     inOrg(`"default":"allow",`+wgTop, `"wireguard":{"ifname":"pt1","net":"10.0.0.0/8","port":51830}`),
		"bad port":        inOrg(`"default":"allow",`+wgTop, `"wireguard":{"ifname":"pt1","net":"10.2.0.0/24","port":80}`),
		"short key":       inOrg(`"default":"allow",`+wgTop, wgOrg+`,`+user+`"devices":[{"ip":"10.2.0.2","user":"a","wg_key":"abc"}]`),
		"dup key":         inOrg(`"default":"allow",`+wgTop, wgOrg+`,`+user+`"devices":[{"ip":"10.2.0.2","user":"a","wg_key":"`+key+`"},{"ip":"10.2.0.3","user":"b","wg_key":"`+key+`"}]`),
		"unknown":         `{"default":"allow","identity":{"ip":true}}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Same cases as ptproxy's paths_and_tls_mode test.
func TestPathsAndTLSMode(t *testing.T) {
	_, o := parseOrg(t, inOrg(`"default":"allow"`, `"default":"allow",
		"tls_inspection":{"default":"bypass","inspect":["*.Example.org","example.org"],"bypass":["bank.example.org"]},
		"rules":[{"name":"no-admin","action":"block","hosts":["example.org"],"paths":["/admin*","/login"]}]`))
	for path, want := range map[string]string{
		"":                 "no-admin", // connection level: may apply inside (Inner)
		"/admin/users?x=1": "no-admin",
		"/login?next=/":    "no-admin",
		"/login2":          "default",
		"/":                "default",
	} {
		if r := o.Evaluate("example.org", HostCats{}, Req{Path: path}, nil).Rule; r != want {
			t.Errorf("path %q: got %s want %s", path, r, want)
		}
	}
	for host, want := range map[string]TLSMode{"www.example.org": TLSInspect, "bank.example.org": TLSBypass, "www.freebsd.org": TLSBypass} {
		if got := o.TLSModeFor(host, HostCats{}); got != want {
			t.Errorf("TLSModeFor(%q)=%s want %s", host, got, want)
		}
	}
	q, _ := Parse([]byte(`{"default":"allow"}`))
	if q.TLSModeFor("x", HostCats{}) != TLSBypass {
		t.Error("absent tls_inspection must mean bypass")
	}
}

// Spellings of one path that an origin reads as the same resource are one
// path to the rules (requests are canonical before they are evaluated, as
// in ptproxy), for block and allow rules alike; patterns are canonical too.
func TestPathSpellings(t *testing.T) {
	_, o := parseOrg(t, inOrg(`"default":"block"`, `"default":"block",
		"rules":[{"name":"no-advisories","action":"block","hosts":["github.com"],"paths":["/%73ecurity/advisories*"]},
		         {"name":"gh","action":"allow","hosts":["github.com"]},
		         {"name":"public","action":"allow","hosts":["files.example"],"paths":["/public*"]}]`))
	if got := o.Rules[0].Paths[0]; got != "/security/advisories*" {
		t.Errorf("pattern stored as %q", got)
	}
	for _, c := range []struct{ host, path, want string }{
		{"github.com", "/security/advisories/", "no-advisories"},
		{"github.com", "//security/advisories/", "no-advisories"},
		{"github.com", "/%73ecurity/advisories/", "no-advisories"},
		{"github.com", "/x/../security/advisories/", "no-advisories"},
		{"github.com", "/x/%2e%2e/security//advisories", "no-advisories"},
		{"github.com", "/security/x", "gh"},
		{"files.example", "/public/a", "public"},
		{"files.example", "/public/../admin", "default"},
		{"files.example", "/public//../admin", "default"},
	} {
		cp, err := CanonicalPath(c.path)
		if err != nil {
			t.Fatalf("%s: %v", c.path, err)
		}
		if r := o.Evaluate(c.host, HostCats{}, Req{Path: cp, Method: "GET", Headers: map[string][]string{}}, nil).Rule; r != c.want {
			t.Errorf("%s%s (as %s): got %s want %s", c.host, c.path, cp, r, c.want)
		}
	}
	for _, bad := range []string{"/a%2Fb", "/a%2fb", "/a%5Cb", "/a%00", `/a\b`, "/a%", "/a%zz", "/a\tb"} {
		if _, err := CanonicalPath(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
	for _, bad := range []string{"//a*", "/a//b", "/a/./b", "/a/../b", "/a/..", "/a%2F*", "/a*b"} {
		if _, err := Parse([]byte(`{"default":"allow","rules":[{"name":"r","action":"block","hosts":["x"],"paths":["` + bad + `"]}]}`)); err == nil {
			t.Errorf("pattern %q: accepted", bad)
		}
	}
	for raw, want := range map[string]string{"/a/.": "/a/", "/a/..": "/", "/日本": "/%E6%97%A5%E6%9C%AC", "/%7euser": "/~user", "/a%3fb": "/a%3Fb", "/": "/"} {
		if got, err := CanonicalPath(raw); err != nil || got != want {
			t.Errorf("%q: got %q %v want %q", raw, got, err, want)
		}
	}
}

func TestFirewallNormalize(t *testing.T) {
	_, o := parseOrg(t, inOrg(`"default":"allow"`, `"firewall":{"rules":[
		{"name":"r","action":"allow","proto":"tcp","dst":["GitHub.com.","8.8.8.8","10.9.8.7/8","any"],"ports":[22]}]}`))
	if o.Firewall.Default != Block {
		t.Errorf("absent firewall.default must be block, got %q", o.Firewall.Default)
	}
	got := strings.Join(o.Firewall.Rules[0].Dst, ",")
	if got != "github.com,8.8.8.8/32,10.0.0.0/8,any" {
		t.Errorf("dst normalized to %s", got)
	}
}

func TestHeaderValueMatches(t *testing.T) {
	cases := []struct {
		pat, val string
		want     bool
	}{
		{"", "anything", true},
		{"*", "", true},
		{"*curl*", "curl/8.4.0", true},
		{"*CURL*", "curl/8.4.0", true},
		{"curl*", "curl/8.4.0", true},
		{"curl*", "libcurl/8", false},
		{"*json", "application/json", true},
		{"*json", "application/jsonx", false},
		{"application/json", "application/json", true},
		{"application/json", "application/xml", false},
	}
	for _, c := range cases {
		if got := HeaderValueMatches(c.pat, c.val); got != c.want {
			t.Errorf("HeaderValueMatches(%q,%q)=%v want %v", c.pat, c.val, got, c.want)
		}
	}
}

// Every field line of a header counts, and every element of a comma list
// in one (mirrors ptproxy request_headers_see_every_line).
func TestRequestHeadersSeeEveryLine(t *testing.T) {
	_, o := parseOrg(t, inOrg(`"default":"allow"`, `"default":"allow","rules":[
		{"name":"no-admin","action":"block","hosts":["*"],"request_headers":{"x-role":"admin"}},
		{"name":"no-curl","action":"block","hosts":["*"],"request_headers":{"user-agent":"curl*"}}]`))
	for _, c := range []struct {
		h    map[string][]string
		want string
	}{
		{map[string][]string{"x-role": {"user"}}, "default"},
		{map[string][]string{"x-role": {"user", "admin"}}, "no-admin"},
		{map[string][]string{"x-role": {"user, admin"}}, "no-admin"},
		{map[string][]string{"x-role": {"user,admin"}}, "no-admin"},
		{map[string][]string{"user-agent": {"Mozilla/5.0", "curl/8"}}, "no-curl"},
		{map[string][]string{"x-role": {"administrator"}}, "default"},
	} {
		if r := o.Evaluate("x.example", HostCats{}, Req{Path: "/", Method: "GET", Headers: c.h}, nil).Rule; r != c.want {
			t.Errorf("%v: got %s want %s", c.h, r, c.want)
		}
	}
}

func TestMethodsAndHeaders(t *testing.T) {
	_, o := parseOrg(t, inOrg(`"default":"allow"`, `"default":"allow","rules":[
		{"name":"no-post","action":"block","hosts":["api.example"],"methods":["post","put"]},
		{"name":"no-curl","action":"block","hosts":["*"],"request_headers":{"User-Agent":"*curl*"}},
		{"name":"has-x","action":"block","hosts":["h.example"],"request_headers":{"x-flag":""}}
	]`))
	// methods normalized to upper-case
	if got := strings.Join(o.Rules[0].Methods, ","); got != "POST,PUT" {
		t.Errorf("methods normalized to %q", got)
	}
	// request_headers key lower-cased
	if _, ok := o.Rules[1].RequestHeaders["user-agent"]; !ok {
		t.Errorf("request_headers key not lower-cased: %v", o.Rules[1].RequestHeaders)
	}

	eq := func(host string, req Req, want string) {
		t.Helper()
		if r := o.Evaluate(host, HostCats{}, req, nil).Rule; r != want {
			t.Errorf("Evaluate(%q,%+v)=%s want %s", host, req, r, want)
		}
	}
	none := map[string][]string{} // a request without headers (nil: not visible)
	eq("api.example", Req{Path: "/", Method: "GET", Headers: none}, "default")
	eq("api.example", Req{Path: "/", Method: "POST", Headers: none}, "no-post")
	// connection level: a block that may apply inside, decided per request where inspected
	if d := o.Evaluate("api.example", HostCats{}, Req{}, nil); d.Action != Block || d.Rule != "no-post" || !d.Inner {
		t.Errorf("connection level: %+v", d)
	}

	eq("anything.test", Req{Path: "/", Method: "GET", Headers: map[string][]string{"user-agent": {"curl/8.4.0"}}}, "no-curl")
	eq("anything.test", Req{Path: "/", Method: "GET", Headers: map[string][]string{"user-agent": {"Mozilla/5.0"}}}, "default")
	if d := o.Evaluate("anything.test", HostCats{}, Req{}, nil); d.Rule != "no-curl" || !d.Inner {
		t.Errorf("headers not visible: %+v", d)
	}
	// a visible dimension that does not match settles it even then
	if d := o.Evaluate("api.example", HostCats{}, Req{Method: "GET", Headers: map[string][]string{"user-agent": {"Mozilla/5.0"}}}, nil); d.Rule != "default" || d.Inner {
		t.Errorf("visible mismatch: %+v", d)
	}

	eq("h.example", Req{Headers: map[string][]string{"x-flag": {"0"}}}, "has-x")
	eq("h.example", Req{Headers: map[string][]string{"y": {"1"}}}, "default")
}

func TestRejectsBadRequestAxes(t *testing.T) {
	bad := []string{
		inOrg(`"default":"allow"`, `"rules":[{"name":"r","action":"block","hosts":["x"],"methods":["GET POST"]}]`),
		inOrg(`"default":"allow"`, `"rules":[{"name":"r","action":"block","hosts":["x"],"request_headers":{"bad name":"v"}}]`),
		inOrg(`"default":"allow"`, `"rules":[{"name":"r","action":"block","hosts":["x"],"unknown_key":1}]`),
	}
	for _, b := range bad {
		if _, err := Parse([]byte(b)); err == nil {
			t.Errorf("expected rejection for %s", b)
		}
	}
}

func TestContentTypeAndStatusMatch(t *testing.T) {
	if !ContentTypeMatches("application/*", "application/json") || ContentTypeMatches("application/*", "text/json") {
		t.Error("content-type prefix match")
	}
	if !ContentTypeMatches("*", "x/y") || !ContentTypeMatches("*/*", "x/y") {
		t.Error("content-type wildcard")
	}
	if NormalizeContentType("Application/JSON; charset=utf-8") != "application/json" {
		t.Error("content-type normalize")
	}
	if !StatusMatches("5xx", 503) || StatusMatches("5xx", 499) || !StatusMatches("403", 403) || StatusMatches("403", 404) {
		t.Error("status match")
	}
}

func TestResponseRulesEval(t *testing.T) {
	_, o := parseOrg(t, inOrg(`"default":"allow"`, `"response_rules":[
		{"name":"no-exe","action":"block","hosts":["*"],"content_types":["application/octet-stream"]},
		{"name":"ok-zip","action":"allow","hosts":["cdn.example"],"content_types":["application/zip"]},
		{"name":"cap-zip","action":"block","hosts":["*"],"content_types":["application/zip"],"max_bytes":1000},
		{"name":"no-5xx","action":"block","hosts":["flaky.example"],"status":["5xx"]}
	]`))
	type want struct {
		kind  RespActionKind
		rule  string
		limit uint64
	}
	cases := []struct {
		host string
		resp Resp
		w    want
	}{
		{"x.test", Resp{200, "application/octet-stream", -1}, want{RespBlock, "no-exe", 0}},
		{"x.test", Resp{200, "text/html", -1}, want{RespPass, "", 0}},
		{"cdn.example", Resp{200, "application/zip", 99999}, want{RespPass, "", 0}},
		{"y.test", Resp{200, "application/zip", 5000}, want{RespBlock, "cap-zip", 0}},
		{"y.test", Resp{200, "application/zip", 10}, want{RespPass, "", 0}},
		{"y.test", Resp{200, "application/zip", -1}, want{RespCap, "cap-zip", 1000}},
		{"flaky.example", Resp{503, "", -1}, want{RespBlock, "no-5xx", 0}},
		{"flaky.example", Resp{200, "", -1}, want{RespPass, "", 0}},
	}
	for _, c := range cases {
		a := o.EvaluateResponse(c.host, HostCats{}, "/", nil, c.resp)
		if a.Kind != c.w.kind || a.Rule != c.w.rule || a.Limit != c.w.limit {
			t.Errorf("EvaluateResponse(%q,%+v)=%+v want %+v", c.host, c.resp, a, c.w)
		}
	}
}

func TestRejectsBadResponseRules(t *testing.T) {
	bad := []string{
		`"response_rules":[{"name":"r","action":"block","hosts":["x"]}]`,                              // no condition
		`"response_rules":[{"name":"r","action":"block","hosts":["x"],"content_types":["bad type"]}]`, // bad CT
		`"response_rules":[{"name":"r","action":"block","hosts":["x"],"status":["7xx"]}]`,             // bad status class
		`"response_rules":[{"name":"r","action":"block","hosts":["x"],"status":["999"]}]`,             // out of range
		`"response_rules":[{"name":"r","action":"block","hosts":["x"],"max_bytes":0}]`,                // zero cap
		`"response_rules":[{"name":"default","action":"block","hosts":["x"],"status":["5xx"]}]`,       // reserved name
	}
	for _, b := range bad {
		if _, err := Parse([]byte(inOrg(`"default":"allow"`, b))); err == nil {
			t.Errorf("expected rejection for %s", b)
		}
	}
}

func TestWgAllocation(t *testing.T) {
	// canonical keys (Normalize re-encodes, so non-canonical base64 would not round-trip)
	p, o := parseOrg(t, inOrg(`"default":"allow",`+wgTop, `"wireguard":{"ifname":"pt1","net":"10.2.0.0/29","port":51830,"dns":"10.2.0.1"},
		"users":[{"id":"u-a","name":"a"},{"id":"u-b","name":"b"},{"id":"u-c","name":"c"}],
		"devices":[{"ip":"10.2.0.2","user":"a","wg_key":"`+k("A")+`"},{"ip":"10.2.0.4","user":"b","wg_key":"`+k("B")+`"}]`))
	if g := o.Gateway().String(); g != "10.2.0.1" {
		t.Errorf("gateway %s", g)
	}
	want := []string{"10.2.0.3", "10.2.0.5", "10.2.0.6"} // .7 is broadcast
	for i, w := range want {
		a, err := o.NextWgAddress()
		if err != nil || a.String() != w {
			t.Fatalf("alloc %d: %v %v", i, a, err)
		}
		o.Devices = append(o.Devices, Device{IP: a.String(), User: "c", WgKey: k(string(rune('C' + i)))})
	}
	if _, err := o.NextWgAddress(); err == nil {
		t.Error("full net still allocates")
	}
	if _, d := p.DeviceByKey(k("B")); d == nil || d.IP != "10.2.0.4" {
		t.Error("DeviceByKey")
	}
	if do, d := p.DeviceByKey(k("Z")); do != nil || d != nil {
		t.Error("DeviceByKey of an unknown key")
	}
	if err := p.Normalize(); err != nil {
		t.Fatal(err)
	}
}

// Same cases as ptproxy's require_levels test.
func TestRequire(t *testing.T) {
	_, o := parseOrg(t, inOrg(`"default":"allow"`, `"default":"allow","users":[{"id":"u-alice","name":"alice"}],
		"rules":[{"name":"hr","action":"allow","hosts":["hr.example"],"require":"user"},
		         {"name":"x","action":"block","hosts":["x.example"]}]`))
	if d := o.Evaluate("hr.example", HostCats{}, Req{}, o.User("alice")); d.Action != Allow || o.Requirement(d.Rule) != LevelUser {
		t.Errorf("hr: %s %s %q", d.Action, d.Rule, o.Requirement(d.Rule))
	}
	if o.Requirement("x") != "" || o.Requirement("default") != "" {
		t.Error("no requirement expected")
	}
	for name, bad := range map[string]string{
		"unknown level":   `"rules":[{"name":"r","action":"allow","hosts":["a"],"require":"mfa"}]`,
		"require + block": `"rules":[{"name":"r","action":"block","hosts":["a"],"require":"user"}]`,
	} {
		if _, err := Parse([]byte(inOrg(`"default":"allow"`, bad))); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestConnectors(t *testing.T) {
	doc := func(c string) string {
		return inOrg(`"default":"allow","wireguard":{"endpoint_host":"10.1.0.1","connector_host":"10.0.0.2"}`, wgOrg+`,
		"users":[{"id":"u-a","name":"a"}],"devices":[{"ip":"10.2.0.2","user":"a","wg_key":"`+k("A")+`"}],"connectors":[`+c+`]`)
	}
	p, o := parseOrg(t, doc(`{"name":"dc1","ip":"10.2.0.3","wg_key":"`+k("C")+`","routes":["10.4.0.7/24"]}`))
	if c := o.Connector("dc1"); c == nil || c.Routes[0] != "10.4.0.0/24" {
		t.Errorf("connector: %+v", c)
	}
	if !p.KeyInUse(k("C")) || !p.KeyInUse(k("A")) || p.KeyInUse(k("Z")) {
		t.Error("KeyInUse")
	}
	if a, _ := o.NextWgAddress(); a.String() != "10.2.0.4" {
		t.Errorf("allocation skips connectors: %v", a)
	}
	if og := p.OriginOf("10.2.0.3"); og.Device != nil || og.Connector == nil || og.Org != o || og.Channel != "" {
		t.Errorf("a connector is the org's, not a user's device: %+v", og)
	}
	if o.ConnectorEndpoint() != "10.0.0.2:51830" || o.Endpoint() != "10.1.0.1:51830" {
		t.Errorf("endpoints %s %s", o.Endpoint(), o.ConnectorEndpoint())
	}
	for name, c := range map[string]string{
		"ip taken by a device": `{"name":"dc1","ip":"10.2.0.2","wg_key":"` + k("C") + `","routes":["10.4.0.0/24"]}`,
		"key of a device":      `{"name":"dc1","ip":"10.2.0.3","wg_key":"` + k("A") + `","routes":["10.4.0.0/24"]}`,
		"route in tunnel net":  `{"name":"dc1","ip":"10.2.0.3","wg_key":"` + k("C") + `","routes":["10.2.0.0/16"]}`,
		"no routes":            `{"name":"dc1","ip":"10.2.0.3","wg_key":"` + k("C") + `","routes":[]}`,
		"gateway ip":           `{"name":"dc1","ip":"10.2.0.1","wg_key":"` + k("C") + `","routes":["10.4.0.0/24"]}`,
	} {
		if _, err := Parse([]byte(doc(c))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Same cases as ptproxy's private_apps test.
func TestPrivateApps(t *testing.T) {
	doc := func(apps string) string {
		return inOrg(`"default":"allow",`+wgTop, wgOrg+`,
		"groups":[{"id":"g-eng","name":"eng"},{"id":"g-sales","name":"sales"}],
		"users":[{"id":"u-alice","name":"alice","groups":["eng"]},{"id":"u-bob","name":"bob","groups":["sales"]}],
		"connectors":[{"name":"dc1","ip":"10.2.0.2","wg_key":"`+k("C")+`","routes":["10.4.0.0/24"]}],
		"private_apps":[`+apps+`]`)
	}
	_, o := parseOrg(t, doc(`{"name":"wiki","hosts":["Wiki.Corp."],"addrs":["10.4.0.10"],"ports":[80],"connector":"dc1","mode":"inspect","groups":["eng"],"require":"user"},
		{"name":"db","addrs":["10.4.0.10/32"],"ports":[5432],"connector":"dc1","mode":"inspect","users":["alice"]},
		{"name":"files","addrs":["10.4.0.20"],"ports":[445],"connector":"dc1","mode":"direct"}`))
	alice, bob := o.User("alice"), o.User("bob")
	apps := o.AppsAt("wiki.corp")
	if len(apps) != 1 {
		t.Fatalf("wiki.corp: %+v", apps)
	}
	wiki := apps[0]
	if wiki.Addrs[0] != "10.4.0.10/32" || wiki.Proto != "tcp" || !wiki.L7(80) {
		t.Fatalf("wiki: %+v", wiki)
	}
	if at := o.AppsAt("10.4.0.10"); len(at) != 2 || at[0].Name != "wiki" || at[1].Name != "db" {
		t.Errorf("by address: every app there, in order (%v)", at)
	}
	if o.AppsAt("example.org") != nil || o.AppsAt("10.4.0.99") != nil {
		t.Error("not an app")
	}
	for _, c := range []struct {
		host, proto string
		port        int
		u           *User
		a           Action
		rule        string
		ok          bool
	}{
		{"10.4.0.10", "tcp", 5432, alice, Allow, "app:db", true},
		{"10.4.0.10", "tcp", 443, alice, Block, "app:wiki:port", true},
		{"wiki.corp", "udp", 80, alice, Block, "app:wiki:port", true},
		{"10.4.0.11", "tcp", 80, alice, Block, "private:not-an-app", true},
		{"192.168.64.1", "tcp", 443, alice, Block, "private:not-an-app", true},
		{"8.8.8.8", "tcp", 443, alice, "", "", false},
		{"example.org", "tcp", 443, alice, "", "", false},
	} {
		if a, r, ok := EvaluateApp(o, c.host, c.proto, c.port, c.u); a != c.a || r != c.rule || ok != c.ok {
			t.Errorf("EvaluateApp %s %s/%d: %s %s %v", c.host, c.proto, c.port, a, r, ok)
		}
	}
	if _, r, _ := EvaluateApp(nil, "10.4.0.10", "tcp", 80, nil); r != "private:not-an-app" {
		t.Errorf("no org reaches no app: %s", r)
	}
	for _, c := range []struct {
		app  string
		port int
		u    *User
		a    Action
		rule string
	}{
		{"wiki", 80, alice, Allow, "app:wiki"},
		{"wiki", 80, bob, Block, "app:wiki"},
		{"wiki", 81, alice, Block, "app:wiki:port"},
		{"wiki", 80, nil, Block, "app:wiki:anonymous"},
		{"db", 5432, alice, Allow, "app:db"},
		{"files", 445, alice, Block, "app:files:direct-only"},
	} {
		app, _ := o.App(c.app)
		if a, r := o.AppAllows(app, "tcp", c.port, c.u); a != c.a || r != c.rule {
			t.Errorf("%s:%d: %s %s", c.app, c.port, a, r)
		}
	}
	for name, bad := range map[string]string{
		"outside connector routes": `{"name":"x","addrs":["10.9.0.1"],"ports":[80],"connector":"dc1","mode":"inspect"}`,
		"unknown connector":        `{"name":"x","addrs":["10.4.0.1"],"ports":[80],"connector":"nope","mode":"inspect"}`,
		"require on L4":            `{"name":"x","addrs":["10.4.0.1"],"ports":[5432],"connector":"dc1","mode":"inspect","require":"user"}`,
		"require on direct":        `{"name":"x","addrs":["10.4.0.1"],"ports":[80],"connector":"dc1","mode":"direct","require":"user"}`,
		"host on a /24":            `{"name":"x","hosts":["a.corp"],"addrs":["10.4.0.0/24"],"ports":[80],"connector":"dc1","mode":"inspect"}`,
		"bad mode":                 `{"name":"x","addrs":["10.4.0.1"],"ports":[80],"connector":"dc1","mode":"tunnel"}`,
		"no ports":                 `{"name":"x","addrs":["10.4.0.1"],"ports":[],"connector":"dc1","mode":"inspect"}`,
		"unknown group":            `{"name":"x","addrs":["10.4.0.1"],"ports":[80],"connector":"dc1","mode":"inspect","groups":["ops"]}`,
	} {
		if _, err := Parse([]byte(doc(bad))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDirect(t *testing.T) {
	doc := func(apps string) string {
		return inOrg(`"default":"allow",`+wgTop, wgOrg+`,
		"groups":[{"id":"g-eng","name":"eng"}],
		"users":[{"id":"u-alice","name":"alice","groups":["eng"]},{"id":"u-bob","name":"bob"}],
		"devices":[{"ip":"10.2.0.3","user":"alice","wg_key":"`+k("A")+`"},{"ip":"10.2.0.4","user":"bob","wg_key":"`+k("B")+`"}],
		"connectors":[{"name":"dc1","ip":"10.2.0.2","wg_key":"`+k("C")+`","routes":["10.4.0.0/24"]}],
		"private_apps":[`+apps+`]`)
	}
	if _, err := Parse([]byte(doc(`{"name":"wiki","addrs":["10.4.0.10"],"ports":[80],"connector":"dc1","mode":"inspect"},
		{"name":"db2","addrs":["10.4.0.0/28"],"ports":[5433],"connector":"dc1","mode":"direct"}`))); err == nil {
		t.Error("an address both inspected and direct was accepted")
	}
	p, _ := parseOrg(t, doc(`{"name":"wiki","addrs":["10.4.0.10"],"ports":[80],"connector":"dc1","mode":"inspect"},
		{"name":"files","addrs":["10.4.0.20"],"ports":[5432,80],"connector":"dc1","mode":"direct","groups":["eng"]}`))
	eps := Endpoints{k("A"): "10.1.0.10:40000", k("C"): "10.0.0.4:50000"}
	corp := netip.MustParsePrefix("10.1.0.0/24")

	d := p.DirectFor(k("A"), eps, "10.0.0.2", corp)
	if d.Role != "device" || len(d.Peers) != 1 || d.Peers[0].PublicKey != k("C") || d.Peers[0].Endpoint != "10.0.0.4:50000" ||
		strings.Join(d.Peers[0].AllowedIPs, ",") != "10.4.0.20/32,10.2.0.2/32" || d.Peers[0].TunnelIP != "10.2.0.2" {
		t.Errorf("alice: %+v", d)
	}
	if b := p.DirectFor(k("B"), eps, "10.0.0.2", corp); b.Role != "device" || len(b.Peers) != 0 {
		t.Errorf("bob (not in eng): %+v", b)
	}
	c := p.DirectFor(k("C"), eps, "10.0.0.2", corp)
	if c.Role != "connector" || len(c.Peers) != 1 || c.Peers[0].Endpoint != "10.0.0.2:40000" || c.Peers[0].AllowedIPs[0] != "10.2.0.3/32" {
		t.Errorf("connector peers (alice behind the gateway's NAT, same port): %+v", c.Peers)
	}
	if len(c.Rules) != 1 || c.Rules[0].Src != "10.2.0.3" || c.Rules[0].Dst[0] != "10.4.0.20/32" || len(c.Rules[0].Ports) != 2 {
		t.Errorf("connector rules: %+v", c.Rules)
	}
	if n := p.DirectFor(k("Z"), eps, "10.0.0.2", corp); n.Role != "none" {
		t.Errorf("unknown key: %+v", n)
	}
	// versions: stable for the same input, changed by an endpoint move
	if p.DirectFor(k("A"), eps, "10.0.0.2", corp).Version != d.Version {
		t.Error("version not stable")
	}
	eps[k("C")] = "10.0.0.4:50001"
	if p.DirectFor(k("A"), eps, "10.0.0.2", corp).Version == d.Version {
		t.Error("version did not follow the endpoint")
	}
	if len(p.DirectConnectors()) != 1 {
		t.Error("DirectConnectors")
	}
	// the NAT's actual mapping wins over the port-preserving guess
	eps[MappingKey(k("A"), k("C"))] = "10.0.0.2:50592"
	if c := p.DirectFor(k("C"), eps, "10.0.0.2", corp); c.Peers[0].Endpoint != "10.0.0.2:50592" {
		t.Errorf("mapped endpoint: %+v", c.Peers)
	}
}

func TestRelay(t *testing.T) {
	doc := func(relay, apps string) string {
		return inOrg(`"default":"allow","wireguard":{"endpoint_host":"10.1.0.1","nat_inside":"10.1.0.0/24","nat_public":"10.0.0.2"`+relay+`}`, wgOrg+`,
		"groups":[{"id":"g-eng","name":"eng"}],
		"users":[{"id":"u-alice","name":"alice","groups":["eng"]},{"id":"u-bob","name":"bob"}],
		"devices":[{"ip":"10.2.0.3","user":"alice","wg_key":"`+k("A")+`"},{"ip":"10.2.0.4","user":"bob","wg_key":"`+k("B")+`"}],
		"connectors":[{"name":"dc1","ip":"10.2.0.2","wg_key":"`+k("C")+`","routes":["10.4.0.0/24"]}],
		"private_apps":[`+apps+`]`)
	}
	files := `{"name":"files","addrs":["10.4.0.20"],"ports":[5432],"connector":"dc1","mode":"direct","groups":["eng"],"relay":"encrypted"}`
	for name, d := range map[string]string{
		"relay without wireguard.relay": doc(``, files),
		"relay on an inspect app":       doc(`,"relay":"10.0.0.2:41000"`, `{"name":"w","addrs":["10.4.0.10"],"ports":[80],"connector":"dc1","mode":"inspect","relay":"encrypted"}`),
		"unknown relay kind":            doc(`,"relay":"10.0.0.2:41000"`, `{"name":"f","addrs":["10.4.0.20"],"ports":[1],"connector":"dc1","mode":"direct","relay":"plain"}`),
		"apps of a connector disagree":  doc(`,"relay":"10.0.0.2:41000"`, files+`,{"name":"g","addrs":["10.4.0.21"],"ports":[1],"connector":"dc1","mode":"direct"}`),
		"relay port too low":            doc(`,"relay":"10.0.0.2:80"`, files),
		"org port in relay range":       strings.Replace(doc(`,"relay":"10.0.0.2:51800"`, files), `"port":51830`, `"port":51801`, 1),
	} {
		if _, err := Parse([]byte(d)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	p, _ := parseOrg(t, doc(`,"relay":"10.0.0.2:41000"`, files))
	eps := Endpoints{k("A"): "10.1.0.10:40000", k("C"): "10.0.0.4:50000"}
	rt := p.Relay(eps)
	dp := 41000 + 2*relayHome(testOrg, k("A"), k("C"))
	if rt.Listen != "10.0.0.2" || len(rt.Pairs) != 1 || rt.Pairs[0].DevicePort != dp || rt.Pairs[0].ConnectorPort != dp+1 ||
		rt.Pairs[0].DeviceAddr != "10.1.0.10:40000" || rt.Pairs[0].ConnectorAddr != "10.0.0.4:50000" || rt.Pairs[0].Org != testOrg {
		t.Errorf("relay table (bob is not in eng): %+v", rt)
	}
	d := p.Direct(k("A"), eps, nil)
	if len(d.Peers) != 1 || d.Peers[0].Relay != fmt.Sprintf("10.0.0.2:%d", dp) || d.Peers[0].Endpoint != "10.0.0.4:50000" {
		t.Errorf("device: %+v", d.Peers)
	}
	c := p.Direct(k("C"), eps, nil)
	if len(c.Peers) != 1 || c.Peers[0].Relay != fmt.Sprintf("10.0.0.2:%d", dp+1) || c.Peers[0].Endpoint != "10.0.0.2:40000" {
		t.Errorf("connector, device direct: %+v", c.Peers)
	}
	c2 := p.Direct(k("C"), eps, Paths{MappingKey(k("A"), k("C")): {Path: "relay", At: 77}})
	if c2.Peers[0].Endpoint != "10.0.0.2:40000" || c2.Peers[0].Path != "relay" || c2.Peers[0].PathAt != 77 || c2.Version == c.Version ||
		strings.Join(c2.Peers[0].Apps, ",") != "files" {
		t.Errorf("connector, device on the relay (it moves itself, told the path): %+v", c2.Peers)
	}
	if len(d.Apps) != 1 || d.Apps[0].Name != "files" || !d.Apps[0].Relay || strings.Join(d.Peers[0].Apps, ",") != "files" || d.Peers[0].Keepalive != DirectKeepalive {
		t.Errorf("device apps: %+v / %+v", d.Apps, d.Peers)
	}
	// no relay allowed: no relay endpoint, whatever the device says
	p2, _ := parseOrg(t, doc(`,"relay":"10.0.0.2:41000"`, `{"name":"files","addrs":["10.4.0.20"],"ports":[5432],"connector":"dc1","mode":"direct","groups":["eng"]}`))
	if d := p2.Direct(k("A"), eps, nil); d.Peers[0].Relay != "" || len(p2.Relay(eps).Pairs) != 0 {
		t.Errorf("relay not allowed: %+v", d.Peers)
	}
	if c := p2.Direct(k("C"), eps, Paths{MappingKey(k("A"), k("C")): {Path: "relay", At: 1}}); c.Peers[0].Endpoint != "10.0.0.2:40000" || c.Peers[0].Path != "" {
		t.Errorf("relay not allowed, connector: %+v", c.Peers)
	}
}

// Same cases as ptproxy policy.rs dlp_scope.
func TestDlpScope(t *testing.T) {
	p, o := parseOrg(t, inOrg(`"default":"allow"`, `"default":"allow","groups":[{"id":"g-eng","name":"eng"},{"id":"g-dev","name":"dev"}],"users":[{"id":"u-a","name":"alice","groups":["eng"]},{"id":"u-b","name":"bob"}],
		"dlp_rules":[
		  {"name":"ok-upload","action":"allow","hosts":["upload.example.org"],"paths":["/approved*"]},
		  {"name":"eng-watch","action":"monitor","hosts":["*"],"groups":["eng"],"detectors":["secrets"]},
		  {"name":"cards","action":"block","hosts":["*.example.org","example.org"],"methods":["post","put"],"detectors":["credit_card"],
		   "patterns":[{"name":"conf","regex":"社外秘","max_len":16}],"keywords":["Falcon"]},
		  {"name":"bulk-watch","action":"monitor","hosts":["bulk.example"],"detectors":["credit_card"],"min_matches":3}]`))
	_ = p
	alice, bob := o.User("alice"), o.User("bob")
	names := func(h, path, m string, u *User) string {
		var v []string
		for _, r := range o.DlpFor(h, HostCats{}, path, m, u) {
			v = append(v, r.Name)
		}
		return strings.Join(v, ",")
	}
	for _, c := range []struct {
		h, path, m string
		u          *User
		want       string
	}{
		{"example.org", "/", "POST", alice, "eng-watch,cards"},
		{"example.org", "/", "POST", bob, "cards"},
		{"example.org", "/", "GET", bob, ""},
		{"other.net", "/", "POST", alice, "eng-watch"},
		{"upload.example.org", "/approved/x", "POST", alice, ""},
		{"upload.example.org", "/other", "PUT", bob, "cards"},
	} {
		if got := names(c.h, c.path, c.m, c.u); got != c.want {
			t.Errorf("DlpFor(%s %s %s) = %q, want %q", c.m, c.h, c.path, got, c.want)
		}
	}
	if o.DlpRules[2].Methods[0] != "POST" {
		t.Errorf("methods are upper-cased: %v", o.DlpRules[2].Methods)
	}
}

func TestRejectsBadDlpRules(t *testing.T) {
	bad := []string{
		`"dlp_rules":[{"name":"r","action":"block","hosts":["x"]}]`,                                                      // looks for nothing
		`"dlp_rules":[{"name":"r","action":"warn","hosts":["x"],"detectors":["secrets"]}]`,                               // action
		`"dlp_rules":[{"name":"r","action":"block","hosts":[],"detectors":["secrets"]}]`,                                 // no hosts
		`"dlp_rules":[{"name":"r","action":"block","hosts":["x"],"detectors":["ssn"]}]`,                                  // unknown detector
		`"dlp_rules":[{"name":"r","action":"block","hosts":["x"],"patterns":[{"name":"p","regex":"("}]}]`,                // bad regex
		`"dlp_rules":[{"name":"r","action":"block","hosts":["x"],"patterns":[{"name":"p","regex":"(?=a)"}]}]`,            // lookahead: neither RE2 nor Rust
		`"dlp_rules":[{"name":"r","action":"block","hosts":["x"],"patterns":[{"name":"p","regex":"a","max_len":0}]}]`,    // max_len
		`"dlp_rules":[{"name":"r","action":"block","hosts":["x"],"patterns":[{"name":"p","regex":"a","max_len":5000}]}]`, // max_len
		`"dlp_rules":[{"name":"r","action":"block","hosts":["x"],"keywords":[""]}]`,                                      // empty keyword
		`"dlp_rules":[{"name":"r","action":"block","hosts":["x"],"detectors":["secrets"],"min_matches":0}]`,              // min_matches
		`"dlp_rules":[{"name":"r","action":"block","hosts":["x"],"detectors":["secrets"],"min_matches":2}]`,              // block: first finding
		`"dlp_rules":[{"name":"dlp:x","action":"block","hosts":["x"],"detectors":["secrets"]}]`,                          // reserved
		`"dlp_rules":[{"name":"r","action":"block","hosts":["x"],"detectors":["secrets"],"groups":["nope"]}]`,            // unknown group
		`"dlp_rules":[{"name":"r","action":"block","hosts":["x"],"detectors":["secrets"]},{"name":"r","action":"monitor","hosts":["x"],"detectors":["secrets"]}]`,
	}
	for _, b := range bad {
		if _, err := Parse([]byte(inOrg(`"default":"allow"`, b))); err == nil {
			t.Errorf("expected rejection for %s", b)
		}
	}
	// top level: no users/groups
	if _, err := Parse([]byte(`{"default":"allow","dlp_rules":[{"name":"r","action":"block","hosts":["x"],"detectors":["secrets"],"users":["a"]}]}`)); err == nil {
		t.Error("top-level dlp rule naming users must be rejected")
	}
}

func TestRenameRewritesDlpRules(t *testing.T) {
	_, o := parseOrg(t, inOrg(`"default":"allow"`, `"default":"allow","groups":[{"id":"g-eng","name":"eng"},{"id":"g-dev","name":"dev"}],"users":[{"id":"u-a","name":"alice","groups":["eng"]}],
		"dlp_rules":[{"name":"r","action":"block","hosts":["x"],"users":["alice"],"groups":["eng"],"detectors":["secrets"]}]`))
	o.swapRefs("alice", "alicia", true)
	o.swapRefs("eng", "dev", false)
	if r := o.DlpRules[0]; r.Users[0] != "alicia" || r.Groups[0] != "dev" {
		t.Errorf("refs not rewritten: %+v", r)
	}
}

func TestRelayCapacity(t *testing.T) {
	p, o := parseOrg(t, inOrg(
		`"default":"allow","wireguard":{"endpoint_host":"10.1.0.1","relay":"10.0.0.2:65000"}`,
		`"wireguard":{"ifname":"pt1","net":"10.2.0.0/16","port":51830},
		"users":[{"id":"u-alice","name":"alice"}],
		"connectors":[{"name":"dc1","ip":"10.2.0.2","wg_key":"`+k("C")+`","routes":["10.4.0.0/24"]}],
		"private_apps":[{"name":"files","addrs":["10.4.0.20"],"ports":[445],"connector":"dc1","mode":"direct","relay":"encrypted"}]`))
	for i := 0; i < 257; i++ {
		var key [32]byte
		key[0], key[1] = byte(i/256), byte(i%256)
		o.Devices = append(o.Devices, Device{
			IP: fmt.Sprintf("10.2.%d.%d", (i+3)/256, (i+3)%256), User: "alice",
			WgKey: base64.StdEncoding.EncodeToString(key[:]),
		})
	}
	extra := o.Devices[256]
	o.Devices = o.Devices[:256]
	if err := p.Normalize(); err != nil {
		t.Fatal("256 pairs should fit:", err)
	}
	if rt := p.Relay(nil); len(rt.Pairs) != 256 || rt.Pairs[255].ConnectorPort != 65511 {
		t.Fatal("unexpected relay range")
	}
	o.Devices = append(o.Devices, extra)
	if err := p.Normalize(); err == nil {
		t.Fatal("accepted 257 pairs, outside the reserved relay port range")
	}
}

// Adding or removing a pair leaves the other pairs' ports alone, except
// pairs in the same run of colliding slots.
func TestRelayPortsStable(t *testing.T) {
	p, o := parseOrg(t, inOrg(
		`"default":"allow","wireguard":{"endpoint_host":"10.1.0.1","relay":"10.0.0.2:41000"}`,
		`"wireguard":{"ifname":"pt1","net":"10.2.0.0/16","port":51830},
		"users":[{"id":"u-alice","name":"alice"}],
		"connectors":[{"name":"dc1","ip":"10.2.0.2","wg_key":"`+k("C")+`","routes":["10.4.0.0/24"]}],
		"private_apps":[{"name":"files","addrs":["10.4.0.20"],"ports":[445],"connector":"dc1","mode":"direct","relay":"encrypted"}]`))
	key := func(i int) string {
		var b [32]byte
		b[0], b[1] = 0xee, byte(i)
		return base64.StdEncoding.EncodeToString(b[:])
	}
	for i := 0; i < 40; i++ {
		o.Devices = append(o.Devices, Device{IP: fmt.Sprintf("10.2.1.%d", i+1), User: "alice", WgKey: key(i)})
	}
	ports := func() map[string]int {
		m := map[string]int{}
		for _, pr := range p.Relay(nil).Pairs {
			m[pr.Device] = pr.DevicePort
		}
		return m
	}
	before := ports()
	// a pair moves only if a pair of the same run came or went
	runOf := func(m map[string]int, dev string) bool {
		h := relayHome(testOrg, dev, k("C"))
		return m[dev] != 41000+2*h
	}
	o.Devices = append(o.Devices[:7], o.Devices[8:]...) // remove one, add one
	o.Devices = append(o.Devices, Device{IP: "10.2.1.200", User: "alice", WgKey: key(200)})
	after := ports()
	moved := 0
	for dev, port := range after {
		if b, ok := before[dev]; ok && b != port {
			if !runOf(before, dev) && !runOf(after, dev) {
				t.Errorf("%s moved %d -> %d though it sits on its own slot", dev, b, port)
			}
			moved++
		}
	}
	if moved > 3 {
		t.Errorf("%d of 39 pairs moved after one removal and one addition", moved)
	}
	seen := map[int]bool{}
	for _, port := range after {
		if seen[port] || port < 41000 || port >= 41000+2*MaxRelayPairs || port%2 != 0 {
			t.Fatalf("bad port %d", port)
		}
		seen[port] = true
	}
}

func TestRejectTunnelBroadcast(t *testing.T) {
	for _, peer := range []string{
		`"users":[{"id":"u-alice","name":"alice"}],"devices":[{"ip":"10.2.0.255","user":"alice","wg_key":"` + k("A") + `"}]`,
		`"connectors":[{"name":"dc1","ip":"10.2.0.255","wg_key":"` + k("C") + `","routes":["10.4.0.0/24"]}]`,
	} {
		if _, err := Parse([]byte(inOrg(`"default":"allow",`+wgTop, wgOrg+","+peer))); err == nil {
			t.Errorf("accepted a tunnel broadcast address: %s", peer)
		}
	}
}

func TestRejectDuplicateConnectorRoute(t *testing.T) {
	doc := inOrg(`"default":"allow",`+wgTop, wgOrg+`,
		"connectors":[
			{"name":"dc1","ip":"10.2.0.2","wg_key":"`+k("A")+`","routes":["10.4.0.0/24"]},
			{"name":"dc2","ip":"10.2.0.3","wg_key":"`+k("B")+`","routes":["10.4.0.42/24"]}
		]`)
	if _, err := Parse([]byte(doc)); err == nil {
		t.Fatal("accepted two WireGuard peers with the same allowed prefix")
	}
}

func TestRequireAuthDefault(t *testing.T) {
	p, err := Parse([]byte(`{"default":"block"}`))
	if err != nil || !p.RequireAuth {
		t.Fatalf("omitted require_auth must mean true: %v %v", p, err)
	}
	if p, _ := Parse(p.Marshal()); !p.RequireAuth {
		t.Error("round trip")
	}
	if p, _ := Parse([]byte(`{"default":"block","require_auth":false}`)); p.RequireAuth {
		t.Error("explicit false")
	}
}
