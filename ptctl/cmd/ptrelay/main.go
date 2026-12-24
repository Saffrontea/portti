// ptrelay: the encrypted relay for Private Access direct apps that allow it.
//
// It moves UDP datagrams between the two WireGuard endpoints of a device ⇄
// connector pair and nothing else: it has no keys, so what it carries is
// ciphertext it can neither read nor forge. Each pair has two ports (one per
// side); a datagram is forwarded only if it comes from the endpoint the
// gateway observed for that side, to the endpoint observed for the other.
//
// The table is written by ptagent (from the policy and the observed endpoints)
// and re-read when it changes. Runs unprivileged: ports are >= 1024.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"portti/ptctl/internal/policy"
)

type counters struct {
	ToCon, ToDev     atomic.Uint64 // datagrams forwarded
	BytesToCon       atomic.Uint64
	BytesToDev       atomic.Uint64
	Dropped          atomic.Uint64 // from anyone but the observed endpoint, or no other side yet
	LastForwardNanos atomic.Int64
}

// pair: the two sockets of one relay pair and where they forward.
type pair struct {
	name     string
	dev, con *net.UDPConn
	addrs    atomic.Pointer[[2]netip.AddrPort] // observed device, connector endpoints
	c        counters
	active   atomic.Bool
}

type relay struct {
	listen netip.Addr
	mu     sync.Mutex
	pairs  map[[2]int]*pair // (device port, connector port)
}

func parse(s string) netip.AddrPort {
	ap, _ := netip.ParseAddrPort(s)
	return ap
}

// forward reads datagrams on in (from side want) and sends them out of out
// to the other side.
func (p *pair) forward(in, out *net.UDPConn, fromDev bool) {
	buf := make([]byte, 65535)
	for {
		n, src, err := in.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		a := p.addrs.Load()
		from, to := a[0], a[1]
		if !fromDev {
			from, to = a[1], a[0]
		}
		if !from.IsValid() || !to.IsValid() || src != from {
			p.c.Dropped.Add(1)
			continue
		}
		if _, err := out.WriteToUDPAddrPort(buf[:n], to); err != nil {
			p.c.Dropped.Add(1)
			continue
		}
		if fromDev {
			p.c.ToCon.Add(1)
			p.c.BytesToCon.Add(uint64(n))
		} else {
			p.c.ToDev.Add(1)
			p.c.BytesToDev.Add(uint64(n))
		}
		p.c.LastForwardNanos.Store(time.Now().UnixNano())
		if !p.active.Swap(true) {
			log.Printf("relay %s: carrying traffic", p.name)
		}
	}
}

func (r *relay) apply(t policy.RelayTable) {
	r.mu.Lock()
	defer r.mu.Unlock()
	want := map[[2]int]policy.RelayPair{}
	for _, pr := range t.Pairs {
		want[[2]int{pr.DevicePort, pr.ConnectorPort}] = pr
	}
	for ports, p := range r.pairs {
		if w, ok := want[ports]; !ok || w.Name != p.name {
			p.dev.Close()
			p.con.Close()
			delete(r.pairs, ports)
			log.Printf("relay %s: removed (ports %d/%d)", p.name, ports[0], ports[1])
		}
	}
	for ports, pr := range want {
		p := r.pairs[ports]
		if p == nil {
			dev, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(r.listen, uint16(ports[0]))))
			if err != nil {
				log.Printf("relay %s: %v", pr.Name, err)
				continue
			}
			con, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(r.listen, uint16(ports[1]))))
			if err != nil {
				dev.Close()
				log.Printf("relay %s: %v", pr.Name, err)
				continue
			}
			p = &pair{name: pr.Name, dev: dev, con: con}
			p.addrs.Store(&[2]netip.AddrPort{})
			r.pairs[ports] = p
			go p.forward(dev, con, true)
			go p.forward(con, dev, false)
			log.Printf("relay %s: listening on %s ports %d (device) / %d (connector)", pr.Name, r.listen, ports[0], ports[1])
		}
		next := [2]netip.AddrPort{parse(pr.DeviceAddr), parse(pr.ConnectorAddr)}
		if *p.addrs.Load() != next {
			p.addrs.Store(&next)
			log.Printf("relay %s: device %v, connector %v", pr.Name, next[0], next[1])
		}
	}
}

type pairStats struct {
	Name          string `json:"name"`
	DevicePort    int    `json:"device_port"`
	ConnectorPort int    `json:"connector_port"`
	ToConnector   uint64 `json:"to_connector"`
	ToDevice      uint64 `json:"to_device"`
	BytesToCon    uint64 `json:"bytes_to_connector"`
	BytesToDev    uint64 `json:"bytes_to_device"`
	Dropped       uint64 `json:"dropped"`
	LastForward   int64  `json:"last_forward_age,omitempty"` // seconds
}

func (r *relay) stats() []pairStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []pairStats{}
	for ports, p := range r.pairs {
		s := pairStats{Name: p.name, DevicePort: ports[0], ConnectorPort: ports[1],
			ToConnector: p.c.ToCon.Load(), ToDevice: p.c.ToDev.Load(), BytesToCon: p.c.BytesToCon.Load(),
			BytesToDev: p.c.BytesToDev.Load(), Dropped: p.c.Dropped.Load()}
		if t := p.c.LastForwardNanos.Load(); t != 0 {
			s.LastForward = int64(time.Since(time.Unix(0, t)).Seconds())
			if s.LastForward > 180 && p.active.Swap(false) {
				log.Printf("relay %s: idle", p.name)
			}
		}
		out = append(out, s)
	}
	return out
}

func main() {
	table := flag.String("table", "/var/run/ptrelay/table.json", "relay table (written by ptagent)")
	statsPath := flag.String("stats", "/var/run/ptrelay/stats.json", "counters, rewritten every 10 s")
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.LUTC)

	r := &relay{pairs: map[[2]int]*pair{}}
	var mtime time.Time
	tick := time.NewTicker(2 * time.Second)
	n := 0
	for ; ; <-tick.C {
		if st, err := os.Stat(*table); err == nil && !st.ModTime().Equal(mtime) {
			b, err := os.ReadFile(*table)
			var t policy.RelayTable
			if err == nil {
				err = json.Unmarshal(b, &t)
			}
			a, aerr := netip.ParseAddr(t.Listen)
			switch {
			case err != nil:
				log.Printf("table: %v", err)
			case aerr != nil && len(t.Pairs) > 0:
				log.Printf("table: listen %q: %v", t.Listen, aerr)
			default:
				mtime = st.ModTime()
				if r.listen != a && len(r.pairs) > 0 {
					r.apply(policy.RelayTable{}) // address moved: rebind everything
				}
				r.listen = a
				r.apply(t)
			}
		}
		if n++; n%5 == 0 {
			b, _ := json.MarshalIndent(map[string]any{"pairs": r.stats()}, "", "  ")
			tmp := *statsPath + ".tmp"
			if os.WriteFile(tmp, b, 0o644) == nil {
				os.Rename(tmp, *statsPath)
			}
		}
	}
}
