package main

// What lives in an org, managed by its admins. Everything is addressed by
// org id (/api/orgs/{org}/...): org names are display text and need not be
// unique. The org's admins manage its directory (users, groups), devices
// and connectors (by enrollment), and its own policy part (ruleset,
// private apps, admins). Which orgs exist and what was allocated to them
// (FIB, tunnel, sites) is the operator's frame, shown here read only.
//
// The directory (ids, names, groups) lives in the org's contents;
// credentials and sessions live in ptauth, keyed by the user's id. Rules and
// devices refer to names within the org; a rename rewrites them, the id
// stays.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"portti/ptctl/internal/audit"
	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
	"portti/ptctl/internal/ptest"
)

// orgView is an org as its admins see it: the frame's entry (read only)
// with its allocations, counts, and what the gateways applied.
type orgView struct {
	policy.OrgFrame
	Endpoint   string         `json:"endpoint,omitempty"`
	Version    uint64         `json:"version"` // of the org's contents
	Users      int            `json:"users"`
	Groups     int            `json:"groups"`
	Devices    int            `json:"devices"`
	Connectors int            `json:"connectors"`
	Apps       int            `json:"private_apps"`
	Applied    map[string]any `json:"applied"` // per gateway: the version in force, the newest refused one and why
}

func (s *server) getOrg(w http.ResponseWriter, r *http.Request) {
	s.readOrg(w, r, func(_ *policy.Policy, o *policy.Org) {
		of := s.frame.OrgByID(o.ID)
		v := orgView{OrgFrame: *of, Endpoint: o.Endpoint(), Users: len(o.Users), Groups: len(o.Groups), Devices: len(o.Devices),
			Connectors: len(o.Connectors), Apps: len(o.PrivateApps), Applied: s.applied(o.ID)}
		if st := s.orgs[o.ID]; st != nil {
			v.Version = st.version()
		}
		httpx.WriteJSON(w, http.StatusOK, v)
	})
}

// ---- the org's policy part ----

// orgPolicy is what PUT /api/orgs/{org}/policy replaces. The directory
// (users, groups), devices and connectors have their own endpoints; the
// id, FIB, tunnel and sites are the frame's: none of them is accepted here.
type orgPolicy struct {
	policy.Ruleset
	PrivateApps []policy.PrivateApp `json:"private_apps"`
	Admins      policy.Admins       `json:"admins"`
}

func (s *server) orgVersion(id string) uint64 {
	if st := s.orgs[id]; st != nil {
		return st.version()
	}
	return 0
}

func (s *server) getOrgPolicy(w http.ResponseWriter, r *http.Request) {
	s.readOrg(w, r, func(p *policy.Policy, o *policy.Org) {
		w.Header().Set("ETag", httpx.ETag(s.orgVersion(o.ID)))
		httpx.WriteJSON(w, http.StatusOK, orgPolicy{Ruleset: o.Ruleset, PrivateApps: o.PrivateApps, Admins: o.Admins})
	})
}

func (s *server) putOrgPolicy(w http.ResponseWriter, r *http.Request) {
	var in orgPolicy
	if !httpx.DecodeLimit(w, r, &in, 1<<20) {
		return
	}
	s.changeOrg(w, r, http.StatusOK, func(p *policy.Policy, o *policy.Org) (any, int, error) {
		if v := s.orgVersion(o.ID); r.Header.Get("If-Match") != "" && r.Header.Get("If-Match") != httpx.ETag(v) {
			return nil, http.StatusPreconditionFailed, fmt.Errorf("the org's policy changed meanwhile (now v%d); reload and retry", v)
		}
		o.Ruleset, o.PrivateApps, o.Admins = in.Ruleset, in.PrivateApps, in.Admins
		return map[string]string{"org": o.ID}, 0, nil
	})
}

// testOrgPolicy: GET /api/orgs/{org}/policy/test?host=&user=&path=&method=&header=n:v&port=&proto=tcp|udp
func (s *server) testOrgPolicy(w http.ResponseWriter, r *http.Request) {
	s.readOrg(w, r, func(p *policy.Policy, o *policy.Org) {
		var u *policy.User
		if name := r.URL.Query().Get("user"); name != "" {
			if u = o.User(name); u == nil {
				httpx.Error(w, http.StatusNotFound, "no such user")
				return
			}
		}
		ptest.Write(w, r, p, o, u, s.cat.Classify)
	})
}

// ---- users ----

type userView struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Groups   []string `json:"groups"`
	Admin    bool     `json:"admin"`
	Methods  []string `json:"methods,omitempty"`  // credential kinds in ptauth
	Sessions int      `json:"sessions,omitempty"` // live ptauth sessions
}

func viewUser(o *policy.Org, u *policy.User) userView {
	return userView{ID: u.ID, Name: u.Name, Groups: u.Groups, Admin: o.IsAdmin(u)}
}

func (s *server) listUsers(w http.ResponseWriter, r *http.Request) {
	var out []userView
	s.readOrg(w, r, func(_ *policy.Policy, o *policy.Org) {
		out = make([]userView, 0, len(o.Users))
		for i := range o.Users {
			out = append(out, viewUser(o, &o.Users[i]))
		}
	})
	if out == nil {
		return // answered (no such org)
	}
	if s.ptauth != nil { // best effort: the directory is still useful without it
		var z struct {
			Users []struct {
				Name     string   `json:"name"`
				Methods  []string `json:"methods"`
				Sessions int      `json:"sessions"`
			} `json:"users"`
		}
		if st, b, err := s.ptauth.Do("GET", "/v1/admin/users", nil); err == nil && st == 200 && json.Unmarshal(b, &z) == nil {
			for _, zu := range z.Users {
				for i := range out {
					if out[i].ID == zu.Name {
						out[i].Methods, out[i].Sessions = zu.Methods, zu.Sessions
					}
				}
			}
		}
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (s *server) createUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name   string   `json:"name"`
		Groups []string `json:"groups"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	audit.Note(r, "name", in.Name)
	audit.Note(r, "groups", in.Groups)
	s.changeOrg(w, r, http.StatusCreated, func(p *policy.Policy, o *policy.Org) (any, int, error) {
		if o.User(in.Name) != nil {
			return nil, http.StatusConflict, fmt.Errorf("user %q exists", in.Name)
		}
		id := policy.NewUserID()
		for u, _ := p.UserByID(id); u != nil; u, _ = p.UserByID(id) {
			id = policy.NewUserID()
		}
		if in.Groups == nil {
			in.Groups = []string{}
		}
		audit.Note(r, "id", id)
		o.Users = append(o.Users, policy.User{ID: id, Name: in.Name, Groups: in.Groups})
		return viewUser(o, &o.Users[len(o.Users)-1]), 0, nil
	})
}

func (s *server) updateUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name   *string  `json:"name"`
		Groups []string `json:"groups"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	name := r.PathValue("name")
	s.changeOrg(w, r, http.StatusOK, func(p *policy.Policy, o *policy.Org) (any, int, error) {
		u := o.User(name)
		if u == nil {
			return nil, http.StatusNotFound, errors.New("no such user")
		}
		audit.Note(r, "id", u.ID)
		if in.Groups != nil {
			audit.Note(r, "groups", audit.Change{From: append([]string{}, u.Groups...), To: in.Groups})
			u.Groups = in.Groups
		}
		if in.Name != nil {
			audit.Note(r, "name", audit.Change{From: u.Name, To: *in.Name})
			id := u.ID
			if err := o.RenameUser(name, *in.Name); err != nil {
				return nil, http.StatusConflict, err
			}
			u = o.UserByID(id)
		}
		return viewUser(o, u), 0, nil
	})
}

func (s *server) deleteUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var id string
	s.changeOrg(w, r, http.StatusOK, func(p *policy.Policy, o *policy.Org) (any, int, error) {
		u, err := o.DeleteUser(name)
		if err != nil {
			if o.User(name) == nil {
				return nil, http.StatusNotFound, err
			}
			return nil, http.StatusConflict, err
		}
		id = u.ID
		audit.Note(r, "id", id)
		return map[string]string{"deleted": name, "id": id}, 0, nil
	})
	if id != "" {
		s.forgetUsers([]string{id})
	}
}

// userID resolves the org's user of the path for the credential endpoints.
func (s *server) userID(w http.ResponseWriter, r *http.Request) (string, bool) {
	if s.ptauth == nil {
		httpx.Error(w, http.StatusServiceUnavailable, "ptauth is not configured")
		return "", false
	}
	id := ""
	s.readOrg(w, r, func(_ *policy.Policy, o *policy.Org) {
		if u := o.User(r.PathValue("name")); u != nil {
			id = u.ID
		} else {
			httpx.Error(w, http.StatusNotFound, "no such user")
		}
	})
	return id, id != ""
}

// relay forwards a ptauth admin answer (status and body) to the caller.
func (s *server) relay(w http.ResponseWriter, method, path string, body any) {
	st, b, err := s.ptauth.Do(method, path, body)
	if err != nil {
		httpx.Error(w, http.StatusBadGateway, "ptauth: "+err.Error())
		return
	}
	if len(b) == 0 {
		w.WriteHeader(st)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(st)
	w.Write(b)
}

func (s *server) rotateToken(w http.ResponseWriter, r *http.Request) {
	audit.Note(r, "credential", "token") // a new one; its value is never recorded
	if id, ok := s.userID(w, r); ok {
		audit.Note(r, "id", id)
		s.relay(w, "POST", "/v1/admin/users/"+id+"/token", nil)
	}
}

func (s *server) setPassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	audit.Note(r, "credential", "password") // set; its value is never recorded
	if id, ok := s.userID(w, r); ok {
		audit.Note(r, "id", id)
		s.relay(w, "PUT", "/v1/admin/users/"+id+"/password", in)
	}
}

func (s *server) revokeSessions(w http.ResponseWriter, r *http.Request) {
	if id, ok := s.userID(w, r); ok {
		audit.Note(r, "id", id)
		s.relay(w, "POST", "/v1/admin/users/"+id+"/revoke", nil)
	}
}

// ---- groups ----

type groupView struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Members     []string `json:"members"`
	UsedBy      []string `json:"used_by"`
}

func viewGroup(o *policy.Org, g *policy.Group) groupView {
	used := o.GroupRefs(g.Name)
	if used == nil {
		used = []string{}
	}
	return groupView{ID: g.ID, Name: g.Name, Description: g.Description, Members: o.Members(g.Name), UsedBy: used}
}

func (s *server) listGroups(w http.ResponseWriter, r *http.Request) {
	s.readOrg(w, r, func(_ *policy.Policy, o *policy.Org) {
		out := make([]groupView, 0, len(o.Groups))
		for i := range o.Groups {
			out = append(out, viewGroup(o, &o.Groups[i]))
		}
		httpx.WriteJSON(w, http.StatusOK, out)
	})
}

// createGroup: {name, description?, members?} (members: user names of the org).
func (s *server) createGroup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Members     []string `json:"members"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	audit.Note(r, "name", in.Name)
	audit.Note(r, "members", in.Members)
	s.changeOrg(w, r, http.StatusCreated, func(p *policy.Policy, o *policy.Org) (any, int, error) {
		if o.Group(in.Name) != nil {
			return nil, http.StatusConflict, fmt.Errorf("group %q exists", in.Name)
		}
		id := policy.NewGroupID()
		for i := 0; groupIDUsed(p, id); i++ {
			id = policy.NewGroupID()
		}
		audit.Note(r, "id", id)
		o.Groups = append(o.Groups, policy.Group{ID: id, Name: in.Name, Description: in.Description})
		if err := setMembers(o, in.Name, in.Members); err != nil {
			return nil, http.StatusUnprocessableEntity, err
		}
		return viewGroup(o, o.Group(in.Name)), 0, nil
	})
}

func groupIDUsed(p *policy.Policy, id string) bool {
	for i := range p.Orgs {
		if p.Orgs[i].GroupByID(id) != nil {
			return true
		}
	}
	return false
}

// setMembers makes exactly these users (names) the group's members.
func setMembers(o *policy.Org, group string, members []string) error {
	want := map[string]bool{}
	for _, m := range members {
		if o.User(m) == nil {
			return fmt.Errorf("no user %q in this org", m)
		}
		want[m] = true
	}
	for i := range o.Users {
		u := &o.Users[i]
		in := false
		out := u.Groups[:0:0]
		for _, g := range u.Groups {
			if g == group {
				in = true
				if !want[u.Name] {
					continue
				}
			}
			out = append(out, g)
		}
		if !in && want[u.Name] {
			out = append(out, group)
		}
		u.Groups = out
	}
	return nil
}

// updateGroup: {name?, description?, members?}.
func (s *server) updateGroup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        *string  `json:"name"`
		Description *string  `json:"description"`
		Members     []string `json:"members"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	name := r.PathValue("name")
	s.changeOrg(w, r, http.StatusOK, func(p *policy.Policy, o *policy.Org) (any, int, error) {
		g := o.Group(name)
		if g == nil {
			return nil, http.StatusNotFound, errors.New("no such group")
		}
		id := g.ID
		audit.Note(r, "id", id)
		if in.Description != nil {
			audit.Note(r, "description", audit.Change{From: g.Description, To: *in.Description})
			g.Description = *in.Description
		}
		if in.Name != nil {
			audit.Note(r, "name", audit.Change{From: name, To: *in.Name})
			if err := o.RenameGroup(name, *in.Name); err != nil {
				return nil, http.StatusConflict, err
			}
		}
		g = o.GroupByID(id)
		if in.Members != nil {
			audit.Note(r, "members", audit.Change{From: o.Members(g.Name), To: in.Members})
			if err := setMembers(o, g.Name, in.Members); err != nil {
				return nil, http.StatusUnprocessableEntity, err
			}
		}
		return viewGroup(o, g), 0, nil
	})
}

func (s *server) deleteGroup(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.changeOrg(w, r, http.StatusOK, func(p *policy.Policy, o *policy.Org) (any, int, error) {
		if o.Group(name) == nil {
			return nil, http.StatusNotFound, errors.New("no such group")
		}
		audit.Note(r, "id", o.Group(name).ID)
		if err := o.DeleteGroup(name); err != nil {
			return nil, http.StatusConflict, err
		}
		return map[string]string{"deleted": name}, 0, nil
	})
}

// ---- history ----

func (s *server) listOrgHistory(w http.ResponseWriter, r *http.Request) {
	s.readOrg(w, r, func(_ *policy.Policy, o *policy.Org) {
		type item struct {
			Version uint64    `json:"version"`
			Stored  time.Time `json:"stored"`
		}
		out := []item{}
		if st := s.orgs[o.ID]; st != nil {
			ents, _ := os.ReadDir(filepath.Join(st.dir, "history"))
			for _, e := range ents {
				name, ok := strings.CutSuffix(strings.TrimPrefix(e.Name(), "v"), ".json")
				v, err := strconv.ParseUint(name, 10, 64)
				if !ok || err != nil {
					continue
				}
				it := item{Version: v}
				if fi, err := e.Info(); err == nil {
					it.Stored = fi.ModTime()
				}
				out = append(out, it)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Version > out[j].Version })
		httpx.WriteJSON(w, http.StatusOK, out)
	})
}

func (s *server) getOrgHistory(w http.ResponseWriter, r *http.Request) {
	v, ok := versionParam(r)
	if !ok {
		httpx.Error(w, http.StatusBadRequest, "bad version")
		return
	}
	s.readOrg(w, r, func(_ *policy.Policy, o *policy.Org) {
		st := s.orgs[o.ID]
		if st == nil {
			httpx.Error(w, http.StatusNotFound, "no such version")
			return
		}
		b, err := os.ReadFile(filepath.Join(st.dir, "history", fmt.Sprintf("v%d.json", v)))
		if err != nil {
			httpx.Error(w, http.StatusNotFound, "no such version")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(b)
	})
}

// ---- devices ----

func (s *server) listDevices(w http.ResponseWriter, r *http.Request) {
	s.readOrg(w, r, func(_ *policy.Policy, o *policy.Org) { httpx.WriteJSON(w, http.StatusOK, o.Devices) })
}

// deleteDevice removes a device (by its tunnel address): its key no longer
// opens the org's tunnel.
func (s *server) deleteDevice(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	s.changeOrg(w, r, http.StatusOK, func(p *policy.Policy, o *policy.Org) (any, int, error) {
		for i, d := range o.Devices {
			if d.IP == ip {
				audit.Note(r, "user", d.User)
				o.Devices = append(o.Devices[:i], o.Devices[i+1:]...)
				return map[string]string{"deleted": ip}, 0, nil
			}
		}
		return nil, http.StatusNotFound, fmt.Errorf("no device %s", ip)
	})
}
