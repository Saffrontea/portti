package main

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"portti/ptctl/internal/policy"
)

func udp(t *testing.T) *net.UDPConn {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func recv(c *net.UDPConn) (string, netip.AddrPort) {
	c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	b := make([]byte, 100)
	n, from, err := c.ReadFromUDPAddrPort(b)
	if err != nil {
		return "", from
	}
	return string(b[:n]), from
}

func TestRelayForwardsOnlyObservedEndpoints(t *testing.T) {
	dev, con, stranger := udp(t), udp(t), udp(t)
	// a free pair of ports
	probe := udp(t)
	base := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	lo := netip.MustParseAddr("127.0.0.1")
	r := &relay{listen: lo, pairs: map[[2]int]*pair{}}
	r.apply(policy.RelayTable{Listen: "127.0.0.1", Pairs: []policy.RelayPair{{Name: "a<->c", DevicePort: base, ConnectorPort: base + 1,
		DeviceAddr: dev.LocalAddr().String(), ConnectorAddr: con.LocalAddr().String()}}})
	defer r.apply(policy.RelayTable{})
	devSide := net.UDPAddrFromAddrPort(netip.AddrPortFrom(lo, uint16(base)))
	conSide := net.UDPAddrFromAddrPort(netip.AddrPortFrom(lo, uint16(base+1)))

	dev.WriteToUDP([]byte("hello"), devSide)
	if got, from := recv(con); got != "hello" || from.Port() != uint16(base+1) {
		t.Fatalf("device -> connector: %q from %v", got, from)
	}
	con.WriteToUDP([]byte("back"), conSide)
	if got, from := recv(dev); got != "back" || from.Port() != uint16(base) {
		t.Fatalf("connector -> device: %q from %v", got, from)
	}
	// someone else on either port: dropped
	stranger.WriteToUDP([]byte("x"), devSide)
	stranger.WriteToUDP([]byte("y"), conSide)
	if got, _ := recv(con); got != "" {
		t.Errorf("stranger reached the connector: %q", got)
	}
	if got, _ := recv(dev); got != "" {
		t.Errorf("stranger reached the device: %q", got)
	}
	st := r.stats()
	if len(st) != 1 || st[0].ToConnector != 1 || st[0].ToDevice != 1 || st[0].Dropped != 2 {
		t.Errorf("stats: %+v", st)
	}
	// connector not observed (yet): nothing goes anywhere
	r.apply(policy.RelayTable{Listen: "127.0.0.1", Pairs: []policy.RelayPair{{Name: "a<->c", DevicePort: base, ConnectorPort: base + 1,
		DeviceAddr: dev.LocalAddr().String()}}})
	dev.WriteToUDP([]byte("lost"), devSide)
	if got, _ := recv(con); got != "" {
		t.Errorf("forwarded without an observed connector: %q", got)
	}
}
