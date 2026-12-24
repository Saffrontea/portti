package policy

import (
	"strconv"
	"strings"
	"testing"
)

// Two tenants with overlapping private networks in separate FIBs. Same
// cases as ptproxy's orgs test.
func twoOrgs(fibB int) string {
	return `{"version":1,"default":"block","require_auth":true,
	"wireguard":{"pool":"10.2.0.0/16","endpoint_host":"10.1.0.1","relay":"10.0.0.2:41000"},
	"rules":[{"name":"anon-docs","action":"allow","hosts":["docs.example"]}],
	"orgs":[
	 {"id":"oaaa","name":"Same Name","login_domain":"acme.example","fib":1,
	  "wireguard":{"ifname":"pt1","net":"10.2.1.0/24","port":51830,"dns":"10.2.1.1"},
	  "admins":{"groups":["it"]},
	  "groups":[{"id":"g-eng-a","name":"eng"},{"id":"g-it-a","name":"it"}],
	  "users":[{"id":"u-alice","name":"alice","groups":["eng","it"]},{"id":"u-bob-a","name":"bob","groups":[]}],
	  "devices":[{"ip":"10.2.1.2","user":"alice","wg_key":"` + k("A") + `"}],
	  "sites":[{"name":"hq","kind":"ip","sources":["10.1.0.0/24"]}],
	  "connectors":[{"name":"dc","ip":"10.2.1.3","wg_key":"` + k("C") + `","routes":["10.4.0.0/24"]}],
	  "private_apps":[{"name":"wiki","hosts":["wiki.corp"],"addrs":["10.4.0.10"],"ports":[80],"connector":"dc","mode":"inspect","groups":["eng"]},
	                  {"name":"files","addrs":["10.4.0.20"],"ports":[445],"connector":"dc","mode":"direct","relay":"encrypted"}],
	  "default":"allow",
	  "rules":[{"name":"eng-only","action":"allow","hosts":["git.example"],"groups":["eng"]},{"name":"no-git","action":"block","hosts":["git.example"]}]},
	 {"id":"obbb","name":"Same Name","login_domain":"beta.example","fib":` + strconv.Itoa(fibB) + `,
	  "wireguard":{"ifname":"pt2","net":"10.2.2.0/24","port":51831},
	  "groups":[{"id":"g-eng-b","name":"eng"}],
	  "users":[{"id":"u-bob-b","name":"bob","groups":["eng"]}],
	  "devices":[{"ip":"10.2.2.2","user":"bob","wg_key":"` + k("B") + `"}],
	  "connectors":[{"name":"dc","ip":"10.2.2.3","wg_key":"` + k("D") + `","routes":["10.4.0.0/24"]}],
	  "private_apps":[{"name":"wiki","hosts":["wiki.corp"],"addrs":["10.4.0.10"],"ports":[80],"connector":"dc","mode":"inspect"},
	                  {"name":"files","addrs":["10.4.0.20"],"ports":[445],"connector":"dc","mode":"direct","relay":"encrypted"}],
	  "default":"block"}]}`
}

func TestOrgs(t *testing.T) {
	p, err := Parse([]byte(twoOrgs(2)))
	if err != nil {
		t.Fatal(err)
	}
	a, b := p.OrgByID("oaaa"), p.OrgByID("obbb")
	if a == nil || b == nil || a.Name != b.Name {
		t.Fatal("two orgs with the same display name, told apart by id")
	}
	if p.OrgByLoginDomain("ACME.example.") != a || p.OrgByLoginDomain("nope.example") != nil || p.OrgByLoginDomain("") != nil {
		t.Error("OrgByLoginDomain")
	}
	// the same user name in two orgs is two users
	if o, u := p.UserByID("u-bob-b"); o != b || u.Name != "bob" {
		t.Error("UserByID across orgs")
	}
	if o, u := p.ResolveLogin("bob@beta.example", nil); o != b || u.ID != "u-bob-b" {
		t.Errorf("login with domain: %v %v", o, u)
	}
	if o, u := p.ResolveLogin("bob", a); o != a || u.ID != "u-bob-a" {
		t.Errorf("bare login where the org is known: %v %v", o, u)
	}
	if o, _ := p.ResolveLogin("bob", nil); o != nil {
		t.Error("a bare name with no org known names nobody")
	}
	if o, _ := p.ResolveLogin("bob@beta.example", a); o != nil {
		t.Error("a login naming another org than the connection's must fail")
	}
	// origins: device, connector, site, nothing
	if og := p.OriginOf("10.2.2.2"); og.Org != b || og.Device == nil {
		t.Errorf("beta device: %+v", og)
	}
	if og := p.OriginOf("10.1.0.77"); og.Org != a || og.Site == nil || og.Site.Name != "hq" || og.Channel != "" {
		t.Errorf("site: %+v", og)
	}
	if og := p.OriginOf("192.0.2.1"); og.Org != nil {
		t.Errorf("no org: %+v", og)
	}
	// rules are the org's; traffic of no org gets the top level
	alice := a.User("alice")
	if r := p.Scope(a).Evaluate("git.example", HostCats{}, Req{}, alice).Rule; r != "eng-only" {
		t.Error(r)
	}
	if r := p.Scope(a).Evaluate("git.example", HostCats{}, Req{}, nil).Rule; r != "no-git" {
		t.Error("site traffic (org known, no user) uses the org's rules: " + r)
	}
	if d := p.Scope(nil).Evaluate("git.example", HostCats{}, Req{}, nil); d.Action != Block || d.Rule != "default" {
		t.Error(d)
	}
	if r := p.Scope(nil).Evaluate("docs.example", HostCats{}, Req{}, nil).Rule; r != "anon-docs" {
		t.Error(r)
	}
	// a group name means the group of the user's own org
	if IdentityMatch(nil, []string{"eng"}, b.User("bob")) != true || a.AppAllowsName("wiki", 80, a.User("bob")) {
		t.Error("groups are per org")
	}
	if !a.IsAdmin(alice) || a.IsAdmin(a.User("bob")) || b.IsAdmin(b.User("bob")) || a.IsAdmin(b.User("bob")) {
		t.Error("IsAdmin")
	}
	// apps of the same name and address in two orgs are two apps
	if a.AppsAt("wiki.corp")[0] == b.AppsAt("wiki.corp")[0] || b.AppsAt("10.4.0.10") == nil {
		t.Error("apps per org")
	}
	// relay pairs are per org, from one port range
	rt := p.Relay(Endpoints{})
	orgs := map[string]bool{}
	for _, pr := range rt.Pairs {
		orgs[pr.Org] = true
	}
	if len(rt.Pairs) != 2 || !orgs["oaaa"] || !orgs["obbb"] || rt.Pairs[0].DevicePort == rt.Pairs[1].DevicePort {
		t.Errorf("relay: %+v", rt.Pairs)
	}
	d := p.Direct(k("B"), Endpoints{}, nil)
	if d.Role != "device" || len(d.Peers) != 1 || d.Peers[0].PublicKey != k("D") {
		t.Errorf("beta device peers its own connector only: %+v", d.Peers)
	}
	if c := p.Direct(k("C"), Endpoints{}, nil); len(c.Peers) != 1 || c.Peers[0].PublicKey != k("A") {
		t.Errorf("acme connector peers acme devices only: %+v", c.Peers)
	}
	if a.Endpoint() != "10.1.0.1:51830" || b.ConnectorEndpoint() != "10.1.0.1:51831" || a.Gateway().String() != "10.2.1.1" {
		t.Error("org endpoints")
	}
	// allocation for a third org
	tun, err := p.NextOrgTunnel()
	if err != nil || tun.Ifname != "pt3" || tun.Net != "10.2.0.0/24" || tun.Port != 51832 {
		t.Errorf("next tunnel: %+v %v", tun, err)
	}
	if p.NextFIB() != 3 {
		t.Error("next fib")
	}
	// round trip
	q, err := Parse(p.Marshal())
	if err != nil || q.OrgByID("obbb").Users[0].Groups[0] != "eng" {
		t.Fatalf("round trip: %v", err)
	}
}

// AppAllowsName is a test shorthand.
func (o *Org) AppAllowsName(app string, port int, u *User) bool {
	a, err := o.App(app)
	if err != nil {
		return false
	}
	act, _ := o.AppAllows(a, "tcp", port, u)
	return act == Allow
}

func TestOrgsRejects(t *testing.T) {
	good := twoOrgs(2)
	if _, err := Parse([]byte(twoOrgs(1))); err == nil || !strings.Contains(err.Error(), "fib") {
		t.Errorf("overlapping routes in one fib: %v", err)
	}
	for name, c := range map[string][2]string{
		"dup org id":           {`"id":"obbb"`, `"id":"oaaa"`},
		"dup login domain":     {`"login_domain":"beta.example"`, `"login_domain":"acme.example"`},
		"bad login domain":     {`"login_domain":"beta.example"`, `"login_domain":"beta"`},
		"dup user id":          {`"id":"u-bob-b"`, `"id":"u-alice"`},
		"dup group id":         {`"id":"g-eng-b"`, `"id":"g-eng-a"`},
		"dup ifname":           {`"ifname":"pt2"`, `"ifname":"pt1"`},
		"dup port":             {`"port":51831`, `"port":51830`},
		"overlapping nets":     {`"net":"10.2.1.0/24"`, `"net":"10.2.0.0/16"`},
		"group of other org":   {`"name":"no-git","action":"block","hosts":["git.example"]`, `"name":"no-git","action":"block","hosts":["git.example"],"groups":["sales"]`},
		"unknown member group": {`"users":[{"id":"u-bob-b","name":"bob","groups":["eng"]}]`, `"users":[{"id":"u-bob-b","name":"bob","groups":["it"]}]`},
		"unknown rule user":    {`"name":"no-git","action":"block","hosts":["git.example"]`, `"name":"no-git","action":"block","hosts":["git.example"],"users":["carol"]`},
		"user in top rules":    {`{"name":"anon-docs","action":"allow","hosts":["docs.example"]}`, `{"name":"anon-docs","action":"allow","hosts":["docs.example"],"users":["alice"]}`},
		"require in top rules": {`{"name":"anon-docs","action":"allow","hosts":["docs.example"]}`, `{"name":"anon-docs","action":"allow","hosts":["docs.example"],"require":"user"}`},
		"site in tunnel net":   {`"sources":["10.1.0.0/24"]`, `"sources":["10.2.2.0/28"]`},
		"device in other net":  {`"ip":"10.2.2.2","user":"bob"`, `"ip":"10.2.1.9","user":"bob"`},
		"bad org name":         {`"id":"obbb","name":"Same Name"`, `"id":"obbb","name":""`},
		"bad fib":              {`"fib":2`, `"fib":99`},
		"net needs ifname":     {`"ifname":"pt2",`, ``},
		"admins unknown":       {`"admins":{"groups":["it"]}`, `"admins":{"groups":["ops"]}`},
		"bad site kind":        {`"kind":"ip"`, `"kind":"mpls"`},
		"user id unknown":      {`"id":"u-bob-b"`, `"id":"unknown"`},
	} {
		if !strings.Contains(good, c[0]) {
			t.Fatalf("%s: fixture lacks %s", name, c[0])
		}
		doc := strings.Replace(good, c[0], c[1], 1)
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
	// no endpoint host: an org tunnel cannot be reached
	if _, err := Parse([]byte(strings.Replace(good, `"endpoint_host":"10.1.0.1",`, ``, 1))); err == nil {
		t.Error("tunnel without endpoint_host accepted")
	}
}

func TestGroupsLifecycle(t *testing.T) {
	p, err := Parse([]byte(twoOrgs(2)))
	if err != nil {
		t.Fatal(err)
	}
	a := p.OrgByID("oaaa")
	if m := a.Members("eng"); strings.Join(m, ",") != "alice" {
		t.Errorf("members %v", m)
	}
	if err := a.RenameGroup("eng", "it"); err == nil {
		t.Error("rename onto an existing group")
	}
	if err := a.RenameGroup("eng", "engineering"); err != nil {
		t.Fatal(err)
	}
	if a.Group("engineering").ID != "g-eng-a" || a.Users[0].Groups[0] != "engineering" || a.Rules[0].Groups[0] != "engineering" ||
		a.PrivateApps[0].Groups[0] != "engineering" {
		t.Errorf("rename did not follow: %+v", a)
	}
	if p.OrgByID("obbb").Group("eng") == nil {
		t.Error("renaming in one org touched another")
	}
	if err := a.DeleteGroup("engineering"); err == nil || !strings.Contains(err.Error(), "rule eng-only") {
		t.Errorf("delete of a group in use: %v", err)
	}
	if err := a.DeleteGroup("it"); err == nil || !strings.Contains(err.Error(), "admins") {
		t.Errorf("delete of the admin group: %v", err)
	}
	a.Admins = Admins{Users: []string{"alice"}}
	if err := a.DeleteGroup("it"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(a.User("alice").Groups, ",") != "engineering" {
		t.Errorf("membership not removed: %v", a.User("alice").Groups)
	}
	if _, err := a.DeleteUser("alice"); err == nil {
		t.Error("delete of a user named by admins")
	}
	if gone, err := a.DeleteUser("bob"); err != nil || gone.ID != "u-bob-a" {
		t.Fatal(err)
	}
	if err := a.RenameUser("alice", "alicia"); err != nil || a.Admins.Users[0] != "alicia" || a.Devices[0].User != "alicia" {
		t.Errorf("rename user: %v %+v", err, a.Admins)
	}
	if err := p.Normalize(); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteUserDropsDevices(t *testing.T) {
	p, err := Parse([]byte(twoOrgs(2)))
	if err != nil {
		t.Fatal(err)
	}
	b := p.OrgByID("obbb")
	if _, err := b.DeleteUser("bob"); err != nil {
		t.Fatal(err)
	}
	if len(b.Devices) != 0 {
		t.Error("devices of a deleted user remain")
	}
	if err := p.Normalize(); err != nil {
		t.Fatal(err)
	}
}
