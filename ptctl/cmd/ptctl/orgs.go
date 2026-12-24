package main

// The org registry (operator): an org's lifecycle only. Creating an org
// allocates its whole frame (FIB, tunnel: interface, a /24 of
// wireguard.pool, port, the gateway as its resolver) and hands out a
// one-time invitation for its first admin; the gateways' agents then build
// it. Nobody types an allocation: there is no endpoint that sets one. What
// lives inside an org (its directory, devices, rules) is the org's (ptorg):
// ptctl holds none of it, and shows only which version of it the gateways
// applied.

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"

	"portti/ptctl/internal/audit"
	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
)

// orgView is an org as the operator sees it: the registry entry, its
// allocations, and what the gateways applied of it.
type orgView struct {
	policy.OrgFrame
	Endpoint string `json:"endpoint,omitempty"`
	// Applied: per gateway agent, the org's contents version in force
	// (0 = none: blocked) and the newest one it refused (not why: that is
	// the org's, shown to its admins).
	Applied map[string]orgApplied `json:"applied"`
	Invite  *time.Time            `json:"invite_expires_at,omitempty"`
}

type orgApplied struct {
	Version  uint64 `json:"version"`
	Rejected uint64 `json:"rejected,omitempty"`
}

// viewOrg. Caller holds s.mu.
func (s *server) viewOrg(of *policy.OrgFrame) orgView {
	v := orgView{OrgFrame: *of, Applied: map[string]orgApplied{}}
	if p, err := s.frame.Policy(); err == nil {
		if o := p.OrgByID(of.ID); o != nil {
			v.Endpoint = o.Endpoint()
		}
	}
	for id, a := range s.agents {
		if a.Report == nil {
			continue
		}
		oa := orgApplied{Version: a.Report.Orgs[of.ID]}
		for _, rj := range a.Report.Rejected {
			if rj.Org == of.ID {
				oa.Rejected = rj.Version
			}
		}
		v.Applied[id] = oa
	}
	if inv, ok := s.invites[of.ID]; ok && time.Now().Before(inv.ExpiresAt) {
		t := inv.ExpiresAt
		v.Invite = &t
	}
	return v
}

func (s *server) listOrgs(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []orgView{}
	for i := range s.frame.Orgs {
		out = append(out, s.viewOrg(&s.frame.Orgs[i]))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (s *server) getOrg(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	of := s.frame.OrgByID(r.PathValue("org"))
	if of == nil {
		httpx.Error(w, http.StatusNotFound, "no such org")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, s.viewOrg(of))
}

// createOrg: {name, login_domain?} -> the org with its allocations, and a
// one-time invitation code for its first admin (shown once).
func (s *server) createOrg(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        string `json:"name"`
		LoginDomain string `json:"login_domain"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	audit.Note(r, "name", in.Name)
	audit.Note(r, "login_domain", in.LoginDomain)
	code, inv := newInvite(r)
	w.Header().Set("Cache-Control", "no-store")
	s.changeFrame(w, r, http.StatusCreated, func(f *policy.Frame) (any, int, error) {
		p, err := f.Policy()
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		of := policy.OrgFrame{ID: policy.NewOrgID(), Name: in.Name, LoginDomain: in.LoginDomain, State: policy.OrgActive, Sites: []policy.Site{}}
		for f.OrgByID(of.ID) != nil {
			of.ID = policy.NewOrgID()
		}
		// a slot every gateway has, or nothing: an org half made (in the
		// registry, without its routing table on a gateway) is refused here
		capacity := s.capacityLocked() // s.mu is held
		if capacity == 0 {
			return nil, http.StatusServiceUnavailable, errors.New("no gateway has reported its capacity (net.fibs) yet")
		}
		if of.FIB = p.NextFIB(); of.FIB < 0 || of.FIB >= capacity {
			return nil, http.StatusConflict, fmt.Errorf("no free routing table: the gateways hold FIBs 1..%d (net.fibs=%d) and every one is taken", capacity-1, capacity)
		}
		if f.WireGuard.Pool != "" {
			t, err := p.NextOrgTunnel()
			if err != nil {
				return nil, http.StatusConflict, err
			}
			of.WireGuard = policy.OrgWireGuard{Ifname: t.Ifname, Net: t.Net, Port: t.Port}
			// the gateway's resolver answers the org's app names
			of.WireGuard.DNS = netip.MustParsePrefix(t.Net).Addr().Next().String()
		}
		f.Orgs = append(f.Orgs, of)
		audit.Note(r, "id", of.ID)
		audit.Note(r, "fib", of.FIB)
		audit.Note(r, "wireguard", of.WireGuard)
		audit.Note(r, "invite_expires_at", inv.ExpiresAt) // the code itself is never recorded
		s.invites[of.ID] = inv                            // s.mu is held; stored with the frame
		if err := s.saveInvitesLocked(); err != nil {
			delete(s.invites, of.ID)
			return nil, http.StatusInternalServerError, err
		}
		return map[string]any{"org": of, "invite": map[string]any{"code": code, "expires_at": inv.ExpiresAt}}, 0, nil
	})
}

// updateOrg: {name?, login_domain?, state?}. Allocations are not
// accepted: they are the platform's.
func (s *server) updateOrg(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        *string `json:"name"`
		LoginDomain *string `json:"login_domain"`
		State       *string `json:"state"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	s.changeFrame(w, r, http.StatusOK, func(f *policy.Frame) (any, int, error) {
		of := f.OrgByID(r.PathValue("org"))
		if of == nil {
			return nil, http.StatusNotFound, errors.New("no such org")
		}
		if in.Name != nil {
			audit.Note(r, "name", audit.Change{From: of.Name, To: *in.Name})
			of.Name = *in.Name
		}
		if in.LoginDomain != nil {
			audit.Note(r, "login_domain", audit.Change{From: of.LoginDomain, To: *in.LoginDomain})
			of.LoginDomain = *in.LoginDomain
		}
		if in.State != nil {
			audit.Note(r, "state", audit.Change{From: of.State, To: *in.State})
			of.State = *in.State
		}
		return *of, 0, nil
	})
}

// deleteOrg removes the org from the registry: the gateways tear it down,
// ptorg drops its contents and its users' credentials.
func (s *server) deleteOrg(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("org")
	s.changeFrame(w, r, http.StatusOK, func(f *policy.Frame) (any, int, error) {
		for i := range f.Orgs {
			if f.Orgs[i].ID == id {
				audit.Note(r, "name", f.Orgs[i].Name)
				f.Orgs = append(f.Orgs[:i], f.Orgs[i+1:]...)
				delete(s.invites, id) // s.mu is held
				if err := s.saveInvitesLocked(); err != nil {
					return nil, http.StatusInternalServerError, err
				}
				return map[string]string{"deleted": id}, 0, nil
			}
		}
		return nil, http.StatusNotFound, errors.New("no such org")
	})
}

// ---- invitations ----

// An invitation lets one person become the first admin of an org that has
// none (ptorg checks that, and the code against its SHA-384). It is how an
// org gets its first admin without the operator ever being one.
type invite struct {
	SHA384    string    `json:"sha384"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedBy string    `json:"created_by"`
}

const inviteTTL = 7 * 24 * time.Hour

func (s *server) invitesPath() string { return filepath.Join(s.dataDir, "invites.json") }

func (s *server) loadInvites() error {
	s.invites = map[string]invite{}
	b, err := os.ReadFile(s.invitesPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, &s.invites)
}

// saveInvitesLocked. Caller holds s.mu.
func (s *server) saveInvitesLocked() error {
	for org, inv := range s.invites {
		if time.Now().After(inv.ExpiresAt) {
			delete(s.invites, org)
		}
	}
	b, _ := json.MarshalIndent(s.invites, "", "  ")
	return httpx.WriteAtomic(s.invitesPath(), b, 0o600)
}

func inviteKey(code string) string {
	h := sha512.Sum384([]byte(code))
	return hex.EncodeToString(h[:])
}

// newInvite makes an invitation code and its record (only the hash is
// kept).
func newInvite(r *http.Request) (string, invite) {
	b := make([]byte, 20)
	rand.Read(b)
	code := "zinv_" + hex.EncodeToString(b)
	return code, invite{SHA384: inviteKey(code), ExpiresAt: time.Now().Add(inviteTTL).UTC().Truncate(time.Second),
		CreatedBy: callerRef(r)}
}

// inviteOrg: POST /api/orgs/{org}/invite -> {code, expires_at} (shown
// once; replaces an open one). ptorg accepts it only while the org has no
// admin.
func (s *server) inviteOrg(w http.ResponseWriter, r *http.Request) {
	org := r.PathValue("org")
	code, inv := newInvite(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.frame.OrgByID(org) == nil {
		httpx.Error(w, http.StatusNotFound, "no such org")
		return
	}
	s.invites[org] = inv
	if err := s.saveInvitesLocked(); err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	audit.Note(r, "expires_at", inv.ExpiresAt) // the code itself is never recorded
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"org_id": org, "code": code, "expires_at": inv.ExpiresAt})
}

// listInvites: GET /api/invites (ptorg): the open invitations' hashes.
func (s *server) listInvites(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]invite{}
	for org, inv := range s.invites {
		if time.Now().Before(inv.ExpiresAt) {
			out[org] = inv
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"invites": out})
}
