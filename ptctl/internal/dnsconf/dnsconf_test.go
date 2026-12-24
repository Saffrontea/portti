package dnsconf

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"portti/ptctl/internal/policy"
)

func TestCompile(t *testing.T) {
	k := func(c byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{c}, 32)) }
	p, err := policy.Parse([]byte(`{"version":7,"default":"allow","wireguard":{"endpoint_host":"10.1.0.1"},"orgs":[{"id":"o-test","name":"Test",
		"wireguard":{"ifname":"pt1","net":"10.2.0.0/24","port":51830,"dns":"10.2.0.1"},
		"groups":[{"id":"g-eng","name":"eng"},{"id":"g-sales","name":"sales"}],
		"users":[{"id":"u-a","name":"alice","groups":["eng"]},{"id":"u-b","name":"bob","groups":["sales"]}],
		"devices":[{"ip":"10.2.0.3","user":"alice","wg_key":"` + k(1) + `"},{"ip":"10.2.0.4","user":"bob","wg_key":"` + k(2) + `"},{"ip":"10.1.0.20","user":"bob"}],
		"connectors":[{"name":"dc1","ip":"10.2.0.2","wg_key":"` + k(3) + `","routes":["10.4.0.0/24"]}],
		"private_apps":[
		  {"name":"wiki","hosts":["wiki.corp"],"addrs":["10.4.0.10"],"ports":[80],"connector":"dc1","mode":"inspect","groups":["eng"]},
		  {"name":"files","hosts":["files.corp"],"addrs":["10.4.0.20"],"ports":[5432],"connector":"dc1","mode":"direct"},
		  {"name":"raw","addrs":["10.4.0.30"],"ports":[22],"connector":"dc1","mode":"direct"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	c := Compile(p)
	for _, w := range []string{
		"    # org o-test\n    interface: 10.2.0.1\n",
		// wg0 comes up after unbound at boot: FreeBSD binds early only with IP_BINDANY
		"    ip-transparent: yes",
		"    access-control: 10.2.0.0/24 allow\n",
		// everyone else: app names do not exist
		"    local-zone: \"files.corp.\" always_nxdomain\n",
		"    local-zone: \"wiki.corp.\" always_nxdomain\n",
		"    access-control-view: 10.2.0.3/32 ptdev-10-2-0-3\n",
		"    access-control-view: 10.2.0.4/32 ptdev-10-2-0-4\n",
	} {
		if !strings.Contains(c, w) {
			t.Errorf("missing %q in:\n%s", w, c)
		}
	}
	alice := c[strings.Index(c, "name: \"ptdev-10-2-0-3\""):strings.Index(c, "name: \"ptdev-10-2-0-4\"")]
	bob := c[strings.Index(c, "name: \"ptdev-10-2-0-4\""):]
	if !strings.Contains(alice, "\"wiki.corp. 60 IN A 10.4.0.10\"") || !strings.Contains(alice, "\"files.corp. 60 IN A 10.4.0.20\"") {
		t.Errorf("alice (eng) sees both:\n%s", alice)
	}
	if strings.Contains(bob, "wiki.corp") || !strings.Contains(bob, "files.corp") {
		t.Errorf("bob (sales) sees files only:\n%s", bob)
	}
	if strings.Contains(c, "ip-freebind") {
		t.Error("ip-freebind is Linux-only: unbound on FreeBSD exits when the tunnel address is not up yet")
	}
	if strings.Contains(c, "10.1.0.20") {
		t.Error("a bare corp address got a view")
	}
	if strings.Contains(c, "10.4.0.30") {
		t.Error("an app without a name got DNS data")
	}
	p.Orgs[0].WireGuard = policy.OrgWireGuard{}
	if Compile(p) != "" {
		t.Error("no tunnel, no config")
	}
}

// Two orgs with the same app name at different (and the same) addresses:
// each device sees its own org's.
func TestCompileOrgs(t *testing.T) {
	k := func(c byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{c}, 32)) }
	org := func(id, n string, fib int, dev, con byte, addr string) string {
		return `{"id":"` + id + `","name":"X","fib":` + string(rune('0'+fib)) + `,"wireguard":{"ifname":"pt` + n + `","net":"10.2.` + n + `.0/24","port":5183` + n + `},
		  "users":[{"id":"u-` + id + `","name":"alice"}],
		  "devices":[{"ip":"10.2.` + n + `.3","user":"alice","wg_key":"` + k(dev) + `"}],
		  "connectors":[{"name":"dc","ip":"10.2.` + n + `.2","wg_key":"` + k(con) + `","routes":["10.4.0.0/24"]}],
		  "private_apps":[{"name":"wiki","hosts":["wiki.corp"],"addrs":["` + addr + `"],"ports":[80],"connector":"dc","mode":"inspect"}]}`
	}
	p, err := policy.Parse([]byte(`{"default":"block","wireguard":{"endpoint_host":"10.1.0.1"},"orgs":[` +
		org("oaa", "1", 1, 1, 2, "10.4.0.10") + `,` + org("obb", "2", 2, 3, 4, "10.4.0.11") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	c := Compile(p)
	for _, w := range []string{
		"    # org oaa\n    interface: 10.2.1.1\n", "    # org obb\n    interface: 10.2.2.1\n",
		"    access-control: 10.2.1.0/24 allow\n", "    access-control: 10.2.2.0/24 allow\n",
	} {
		if !strings.Contains(c, w) {
			t.Errorf("missing %q in:\n%s", w, c)
		}
	}
	if strings.Count(c, `local-zone: "wiki.corp." always_nxdomain`) != 1 {
		t.Errorf("one default zone per name:\n%s", c)
	}
	a := c[strings.Index(c, `name: "ptdev-10-2-1-3"`):strings.Index(c, `name: "ptdev-10-2-2-3"`)]
	b := c[strings.Index(c, `name: "ptdev-10-2-2-3"`):]
	if !strings.Contains(a, "IN A 10.4.0.10") || strings.Contains(a, "10.4.0.11") || !strings.Contains(b, "IN A 10.4.0.11") {
		t.Errorf("views per org:\n%s", c)
	}
}
