package main

// Peer-to-peer coordination: the gateway's agent reports the endpoints it
// observes; devices and connectors pull their direct configuration (through
// the gateway's portal, which vouches for the requester's channel) and, in the
// same request, report which path each of their direct peers is on — so the
// admin can see a direct app that does not work instead of it failing quietly.

import (
	"log"
	"maps"
	"net/http"
	"sort"
	"strings"
	"time"

	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
)

// pathReport: one side's view of its direct peers.
type pathReport struct {
	At    time.Time
	Peers map[string]peerPath // peer key ->
}

type peerPath struct {
	// The path this side is on: direct | relay. A device moving to the
	// relay reports "relay" before the session is up, so the connector
	// is told to answer there (it lets back only what it sent to).
	Path      string `json:"path"`
	Up        bool   `json:"up"`                    // packets from the peer within the last 15 s
	LastRxAge *int64 `json:"last_rx_age,omitempty"` // seconds since the last packet from the peer
	Since     int64  `json:"since,omitempty"`       // on this path since (unix seconds)
	Endpoint  string `json:"endpoint,omitempty"`
}

// reports older than this say nothing (the agents report every 30 s)
const reportTTL = 2 * time.Minute

func (s *server) postEndpoints(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Endpoints policy.Endpoints `json:"endpoints"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	s.epMu.Lock()
	changed := len(in.Endpoints) != len(s.endpoints)
	for k, v := range in.Endpoints {
		if s.endpoints[k] != v {
			changed = true
		}
	}
	s.endpoints = in.Endpoints
	s.epMu.Unlock()
	if changed {
		log.Printf("endpoints: %d peers observed by %s", len(in.Endpoints), r.Header.Get("X-Portti-Agent"))
	}
	w.WriteHeader(http.StatusNoContent)
}

// observed: copies of the endpoints and of the devices' fresh path reports.
func (s *server) observed() (policy.Endpoints, policy.Paths, map[string]pathReport) {
	s.epMu.Lock()
	defer s.epMu.Unlock()
	eps := policy.Endpoints{}
	maps.Copy(eps, s.endpoints)
	paths := policy.Paths{}
	reps := map[string]pathReport{}
	for key, rep := range s.reports {
		if time.Since(rep.At) > reportTTL {
			continue
		}
		reps[key] = rep
		for peer, pp := range rep.Peers {
			paths[policy.MappingKey(key, peer)] = policy.PathSeen{Path: pp.Path, At: rep.At.Unix()}
		}
	}
	return eps, paths, reps
}

// deviceConfig: X-Portti-Channel is set by the gateway's portal relay from the
// requester's WireGuard channel (the agent token proves it is the gateway).
// POST carries the requester's path report: {"peers": {key: {path, ...}}}.
func (s *server) deviceConfig(w http.ResponseWriter, r *http.Request) {
	key, ok := strings.CutPrefix(r.Header.Get("X-Portti-Channel"), "wg:")
	if !ok || key == "" {
		httpx.Error(w, http.StatusForbidden, "direct configuration is only for WireGuard devices and connectors")
		return
	}
	if r.Method == http.MethodPost {
		var in struct {
			Peers map[string]peerPath `json:"peers"`
		}
		if !httpx.Decode(w, r, &in) {
			return
		}
		rep := pathReport{At: time.Now(), Peers: map[string]peerPath{}}
		for k, pp := range in.Peers {
			switch pp.Path {
			case "direct", "relay":
			default:
				continue
			}
			if len(rep.Peers) < 256 && len(k) <= 64 && len(pp.Endpoint) <= 64 {
				rep.Peers[k] = pp
			}
		}
		s.epMu.Lock()
		if s.reports == nil {
			s.reports = map[string]pathReport{}
		}
		prev := s.reports[key]
		s.reports[key] = rep
		s.epMu.Unlock()
		for k, pp := range rep.Peers {
			if old, ok := prev.Peers[k]; !ok || old.Path != pp.Path {
				log.Printf("direct: %s… -> %s…: %s", short(key), short(k), pp.Path)
			}
		}
	}
	eps, paths, _ := s.observed()
	s.mu.RLock()
	cfg := s.pol.Direct(key, eps, paths)
	s.mu.RUnlock()
	httpx.WriteJSON(w, http.StatusOK, cfg)
}

func short(k string) string {
	if len(k) > 8 {
		return k[:8]
	}
	return k
}

// directPair is one device ⇄ connector pair of the direct apps, as both
// sides last reported it.
type directPair struct {
	Device    string   `json:"device"`
	User      string   `json:"user"`
	Connector string   `json:"connector"`
	Apps      []string `json:"apps"`
	Relay     bool     `json:"relay_allowed"`
	// direct | relay (working), down (the device reported no session on its
	// path), unknown (no fresh report from the device)
	Status    string    `json:"status"`
	FromDev   *peerPath `json:"device_view,omitempty"`
	FromCon   *peerPath `json:"connector_view,omitempty"`
	ReportAge *int64    `json:"report_age,omitempty"`
}

// directStatus: GET /api/orgs/{org}/direct/status — every pair the org's
// policy implies.
func (s *server) directStatus(w http.ResponseWriter, r *http.Request) {
	eps, _, reps := s.observed()
	s.readOrg(w, r, func(p *policy.Policy, o *policy.Org) {
		out := []directPair{}
		for i := range o.Devices {
			d := &o.Devices[i]
			if d.WgKey == "" {
				continue
			}
			u := o.User(d.User)
			for _, pr := range p.Direct(d.WgKey, eps, nil).Peers {
				_, con := p.ConnectorByKey(pr.PublicKey)
				if con == nil {
					continue
				}
				dp := directPair{Device: d.IP, User: d.User, Connector: con.Name, Relay: pr.Relay != "", Status: "unknown", Apps: []string{}}
				for _, a := range o.PrivateApps {
					if a.Mode == policy.ModeDirect && a.Connector == con.Name && u != nil && policy.IdentityMatch(a.Users, a.Groups, u) {
						dp.Apps = append(dp.Apps, a.Name)
					}
				}
				if rep, ok := reps[d.WgKey]; ok {
					age := int64(time.Since(rep.At).Seconds())
					dp.ReportAge = &age
					if pp, ok := rep.Peers[con.WgKey]; ok {
						dp.FromDev, dp.Status = &pp, pp.Path
						if !pp.Up {
							dp.Status = "down"
						}
					}
				}
				if rep, ok := reps[con.WgKey]; ok {
					if pp, ok := rep.Peers[d.WgKey]; ok {
						dp.FromCon = &pp
					}
				}
				out = append(out, dp)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Connector+out[i].Device < out[j].Connector+out[j].Device })
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"org": o.ID, "pairs": out})
	})
}
