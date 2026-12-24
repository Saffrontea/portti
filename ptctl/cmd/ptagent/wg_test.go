package main

import (
	"strings"
	"testing"
)

func TestParseAllowedIPs(t *testing.T) {
	out := "kA=\t10.2.0.2/32\nkB=\t(none)\nkC=\t10.2.0.3/32 10.2.0.9/32\n"
	m := parseAllowedIPs(out)
	if m["kA="] != "10.2.0.2/32" || m["kB="] != "" || m["kC="] != "10.2.0.3/32 10.2.0.9/32" || len(m) != 3 {
		t.Errorf("%q", m)
	}
}

func TestSameSet(t *testing.T) {
	if !sameSet("10.4.0.0/24 10.2.0.2/32", "10.2.0.2/32 10.4.0.0/24") || sameSet("10.2.0.2/32", "10.2.0.2/32 10.4.0.0/24") {
		t.Error("sameSet")
	}
}

// route(8) takes the table as a trailing "-fib N" (FreeBSD 15.1 man page).
func TestRouteArgs(t *testing.T) {
	r := route{fib: 2, dst: "10.4.0.0/24", via: "pt1"}
	if got := strings.Join(routeAdd(r), " "); got != "-q add -net 10.4.0.0/24 -interface pt1 -fib 2" {
		t.Error(got)
	}
	if got := strings.Join(routeAdd(route{fib: 3, dst: "default", via: "gw:10.0.0.1"}), " "); got != "-q add default 10.0.0.1 -fib 3" {
		t.Error(got)
	}
	if got := strings.Join(routeDel(2, "10.4.0.0/24"), " "); got != "-q delete -net 10.4.0.0/24 -fib 2" {
		t.Error(got)
	}
	if got := strings.Join(routeAdd(route{fib: 1, dst: "host:10.0.0.1", via: "epair20b"}), " "); got != "-q add -host 10.0.0.1 -interface epair20b -fib 1" {
		t.Error(got)
	}
	// netstat names a host route by its address, the default route "default"
	have := []staticRoute{{"default", "10.0.0.1", "UGS", "epair20b"}, {"10.0.0.1", "link#20", "UHS", "epair20b"}, {"10.4.0.0/24", "link#44", "US", "pt1"}}
	for _, r := range []route{{1, "default", "gw:10.0.0.1"}, {1, "host:10.0.0.1", "epair20b"}, {1, "10.4.0.0/24", "pt1"}} {
		if !routeIn(r, have) {
			t.Errorf("%+v not found", r)
		}
	}
	if routeIn(route{1, "10.4.0.0/24", "pt2"}, have) || routeIn(route{1, "default", "gw:10.0.0.9"}, have) {
		t.Error("a route via something else counted")
	}
}

func TestLocalAddrs(t *testing.T) {
	fib0 := []staticRoute{{"10.0.0.2", "link#37", "UHS", "lo0"}, {"10.1.0.1", "link#37", "UHS", "lo0"}, {"127.0.0.1", "link#37", "UHS", "lo0"},
		{"10.2.0.0/24", "link#44", "US", "pt1"}, {"default", "10.0.0.1", "UGS", "epair20b"}}
	if got := strings.Join(localAddrs(fib0), ","); got != "10.0.0.2,10.1.0.1" {
		t.Error(got)
	}
}
