package main

// The gateways' agents: each polls the frame (GET /api/frame) and reports
// what it applied (POST /api/agents/report): the frame version, the
// version of each org's contents in force and the ones it refused, the
// firewall, and the gateway's WireGuard public key per org.

import (
	"net/http"
	"sort"
	"time"

	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
)

type agentInfo struct {
	ID       string    `json:"id"`
	Addr     string    `json:"addr"`
	LastSeen time.Time `json:"last_seen"`
	Report   *report   `json:"report,omitempty"`
	// CANotAfter is when the gateway CA last issued to this agent expires.
	CANotAfter *time.Time `json:"ca_not_after,omitempty"`
}

// report is what an agent says it applied. Rejections carry no reason
// here: that is about the org's contents, shown to the org's admins.
type report struct {
	At            time.Time         `json:"at"`
	FrameApplied  uint64            `json:"frame_applied"`
	Generation    uint64            `json:"generation"` // the merged policy ptproxy runs
	FwGeneration  uint64            `json:"fw_generation"`
	FwError       string            `json:"fw_error,omitempty"`
	FrameError    string            `json:"frame_error,omitempty"` // the newest frame was refused
	Orgs          map[string]uint64 `json:"orgs"`                  // org id -> contents version in force (0: none, blocked)
	Rejected      []rejected        `json:"rejected,omitempty"`
	WgKeys        map[string]string `json:"wg_public_keys,omitempty"` // org id -> the gateway's key on its tunnel
	CatdbVersion  string            `json:"catdb,omitempty"`
	CatdbError    string            `json:"catdb_error,omitempty"`
	Fibs          int               `json:"fibs,omitempty"`           // net.fibs: the gateway can hold orgs in FIBs 1 .. fibs-1
	ContentsError string            `json:"contents_error,omitempty"` // fetching the orgs' contents failed
}

type rejected struct {
	Org     string `json:"org"`
	Version uint64 `json:"version"`
	Kept    uint64 `json:"kept"`
}

// touchAgent records an agent's call. Caller must not hold s.mu.
func (s *server) touchAgent(r *http.Request, f func(a *agentInfo)) {
	id := r.Header.Get("X-Portti-Agent")
	if !agentIDRe.MatchString(id) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.agents[id]
	if a == nil {
		a = &agentInfo{ID: id}
		s.agents[id] = a
	}
	a.Addr = r.RemoteAddr
	a.LastSeen = time.Now()
	if f != nil {
		f(a)
	}
}

// postReport: POST /api/agents/report (an agent's report, as above; the
// rejections' reasons are dropped).
func (s *server) postReport(w http.ResponseWriter, r *http.Request) {
	var in struct {
		report
		Rejected []policy.Rejection `json:"rejected"`
	}
	if !httpx.DecodeLimit(w, r, &in, 1<<20) {
		return
	}
	rep := in.report
	rep.At = time.Now()
	rep.Rejected = nil
	for _, rj := range in.Rejected {
		rep.Rejected = append(rep.Rejected, rejected{Org: rj.Org, Version: rj.Version, Kept: rj.Kept})
	}
	for org, k := range rep.WgKeys {
		if !policy.ValidID(org) || len(k) != 44 {
			delete(rep.WgKeys, org)
		}
	}
	s.touchAgent(r, func(a *agentInfo) { a.Report = &rep })
	w.WriteHeader(http.StatusNoContent)
}

// capacity: the FIBs every gateway can hold (the least net.fibs any agent
// that reported in the last minute has; 0 = none reported). Caller holds s.mu.
func (s *server) capacityLocked() int {
	n := 0
	for _, a := range s.agents {
		if a.Report == nil || a.Report.Fibs == 0 || time.Since(a.LastSeen) > time.Minute {
			continue
		}
		if n == 0 || a.Report.Fibs < n {
			n = a.Report.Fibs
		}
	}
	return n
}

func (s *server) getAgents(w http.ResponseWriter, r *http.Request) {
	type view struct {
		agentInfo
		InSync bool `json:"in_sync"`
		Stale  bool `json:"stale"`
	}
	s.mu.RLock()
	cur := s.frame.Version
	out := make([]view, 0, len(s.agents))
	for _, a := range s.agents {
		in := a.Report != nil && a.Report.FrameApplied == cur && a.Report.FrameError == ""
		out = append(out, view{*a, in, time.Since(a.LastSeen) > 15*time.Second})
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"frame_version": cur, "agents": out})
}
