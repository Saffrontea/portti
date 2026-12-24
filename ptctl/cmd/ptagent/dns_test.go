package main

import "testing"

func TestDNSNeedsRestart(t *testing.T) {
	a := "server:\n    interface: 10.2.0.1\n    access-control: 10.2.0.0/24 allow\nview:\n    name: \"x\"\n"
	b := "server:\n    interface: 10.2.0.1\n    access-control: 10.2.0.0/24 allow\nview:\n    name: \"y\"\n"
	c := "server:\n    interface: 10.3.0.1\n"
	if !dnsNeedsRestart("", a) {
		t.Error("first config: the address is new")
	}
	if dnsNeedsRestart(a, b) {
		t.Error("only views changed: reload is enough")
	}
	if !dnsNeedsRestart(a, c) {
		t.Error("address changed")
	}
}
