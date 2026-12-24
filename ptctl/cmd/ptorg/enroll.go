package main

// Device and connector enrollment (WireGuard), per org.
//
//  1. An admin of the org issues a one-time code for a user
//     (POST /api/orgs/{org}/users/{name}/enroll) or a connector
//     (POST /api/orgs/{org}/connectors/{name}/enroll).
//  2. The device makes its own key pair and sends only the public key with
//     the code (POST /api/enroll; from corp it goes through the gateway's
//     portal, https://login.portti/v1/enroll, which relays it here over a
//     broker route, with ptorg's agent token). A client installed for one org (its org id fixed at
//     install) sends that id too, and a code of another org is refused.
//  3. ptorg allocates an address in the org's tunnel net, registers the
//     device for that user in the org's contents (new version), and answers with
//     what the device needs to bring the tunnel up — including the org id,
//     which is what ties the device to the org from then on. ptagent then
//     adds the peer on the org's tunnel.
//
// The private key never leaves the device; the code is single-use and short-lived.

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"portti/ptctl/internal/audit"
	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
)

const enrollTTL = 15 * time.Minute

type enrollCode struct {
	Org     string // org id
	UserID  string // device: owner
	Expires time.Time
	// connector enrollment instead of a device
	Connector string
	Routes    []string
	// site-to-site link (a wg site) instead of a device
	Site    string
	Sources []string
}

func codeKey(code string) string {
	h := sha512.Sum384([]byte(strings.TrimSpace(code)))
	return hex.EncodeToString(h[:])
}

func (s *server) issueCode(c enrollCode) (string, time.Time) {
	b := make([]byte, 16)
	rand.Read(b)
	code := hex.EncodeToString(b)
	c.Expires = time.Now().Add(enrollTTL)
	s.enrollMu.Lock()
	defer s.enrollMu.Unlock()
	if s.enroll == nil {
		s.enroll = map[string]enrollCode{}
	}
	for k, old := range s.enroll {
		if time.Now().After(old.Expires) {
			delete(s.enroll, k)
		}
	}
	s.enroll[codeKey(code)] = c
	return code, c.Expires
}

func (s *server) newEnrollment(w http.ResponseWriter, r *http.Request) {
	var u *policy.User
	var org string
	s.readOrg(w, r, func(_ *policy.Policy, o *policy.Org) {
		switch {
		case o.User(r.PathValue("name")) == nil:
			httpx.Error(w, http.StatusNotFound, "no such user")
		case o.WireGuard.Net == "":
			httpx.Error(w, http.StatusConflict, "the org has no tunnel (wireguard.net)")
		default:
			uu := *o.User(r.PathValue("name"))
			u, org = &uu, o.ID
		}
	})
	if u == nil {
		return
	}
	code, exp := s.issueCode(enrollCode{Org: org, UserID: u.ID})
	audit.Note(r, "id", u.ID)
	audit.Note(r, "expires_at", exp.UTC()) // the code itself is never recorded
	log.Printf("enroll: code issued for %s (%s) of org %s by %s, expires %s", u.Name, u.ID, org, httpx.RemoteHost(r), exp.Format(time.RFC3339))
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"org_id": org, "user": u.Name, "code": code, "expires_at": exp.UTC()})
}

// newConnectorEnrollment issues a one-time code for an app connector of the
// org serving `routes`. Re-enrolling an existing connector name replaces its
// key and address.
func (s *server) newConnectorEnrollment(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var in struct {
		Routes []string `json:"routes"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	// validate name and routes now, against a copy of the policy
	s.mu.RLock()
	p := s.clonePolicy()
	frame := s.frame
	s.mu.RUnlock()
	o := p.OrgByID(r.PathValue("org"))
	if o == nil {
		httpx.Error(w, http.StatusNotFound, "no such org")
		return
	}
	if o.WireGuard.Net == "" {
		httpx.Error(w, http.StatusConflict, "the org has no tunnel (wireguard.net)")
		return
	}
	probe, err := o.NextWgAddress()
	if err != nil {
		httpx.Error(w, http.StatusConflict, err.Error())
		return
	}
	o.Connectors = append(withoutConnector(o.Connectors, name), policy.Connector{Name: name, IP: probe.String(), WgKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Routes: in.Routes})
	if err := p.Normalize(); err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, forOrg(frame, o.ID, err))
		return
	}
	o = p.OrgByID(o.ID)
	routes := o.Connector(name).Routes
	code, exp := s.issueCode(enrollCode{Org: o.ID, Connector: name, Routes: routes})
	audit.Note(r, "routes", routes)
	audit.Note(r, "expires_at", exp.UTC()) // the code itself is never recorded
	log.Printf("enroll: connector code issued for %s/%s %v by %s", o.ID, name, routes, httpx.RemoteHost(r))
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"org_id": o.ID, "connector": name, "routes": routes, "code": code, "expires_at": exp.UTC()})
}

func withoutConnector(cs []policy.Connector, name string) []policy.Connector {
	out := []policy.Connector{}
	for _, c := range cs {
		if c.Name != name {
			out = append(out, c)
		}
	}
	return out
}

func (s *server) listConnectors(w http.ResponseWriter, r *http.Request) {
	s.readOrg(w, r, func(_ *policy.Policy, o *policy.Org) { httpx.WriteJSON(w, http.StatusOK, o.Connectors) })
}

func (s *server) deleteConnector(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.changeOrg(w, r, http.StatusOK, func(p *policy.Policy, o *policy.Org) (any, int, error) {
		if o.Connector(name) == nil {
			return nil, http.StatusNotFound, fmt.Errorf("no connector %q", name)
		}
		audit.Note(r, "routes", o.Connector(name).Routes)
		o.Connectors = withoutConnector(o.Connectors, name)
		return map[string]string{"deleted": name}, 0, nil
	})
}

// takeCode consumes a code (single use, even when the rest of enrollment fails).
func (s *server) takeCode(code string) (enrollCode, bool) {
	s.enrollMu.Lock()
	defer s.enrollMu.Unlock()
	k := codeKey(code)
	c, ok := s.enroll[k]
	delete(s.enroll, k)
	return c, ok && time.Now().Before(c.Expires)
}

var errOtherOrg = errors.New("this enrollment code is for another org than this client's")

func (s *server) enrollDevice(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code      string `json:"code"`
		PublicKey string `json:"public_key"`
		// The org the client is installed for ("" = not fixed).
		OrgID string `json:"org_id"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.PublicKey))
	if err != nil || len(raw) != 32 {
		httpx.Error(w, http.StatusBadRequest, "public_key must be a base64 WireGuard public key")
		return
	}
	key := base64.StdEncoding.EncodeToString(raw)
	c, ok := s.takeCode(in.Code)
	if !ok {
		log.Printf("enroll: rejected code from %s", httpx.RemoteHost(r))
		httpx.Error(w, http.StatusForbidden, "invalid or expired enrollment code")
		return
	}
	if in.OrgID != "" && in.OrgID != c.Org {
		log.Printf("enroll: code of org %s presented by a client of org %s (%s)", c.Org, in.OrgID, httpx.RemoteHost(r))
		httpx.Error(w, http.StatusForbidden, errOtherOrg.Error())
		return
	}

	s.freshFrame()
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.clonePolicy()
	o := p.OrgByID(c.Org)
	if o == nil {
		httpx.Error(w, http.StatusGone, "the org of this code no longer exists")
		return
	}
	if of := s.frame.OrgByID(c.Org); of == nil || of.State != policy.OrgActive {
		httpx.Error(w, http.StatusConflict, errSuspended.Error())
		return
	}
	var u *policy.User
	if c.Connector == "" && c.Site == "" {
		if u = o.UserByID(c.UserID); u == nil {
			httpx.Error(w, http.StatusGone, "the user of this code no longer exists")
			return
		}
	}
	gwKey := s.gatewayKey(o.ID)
	if gwKey == "" {
		httpx.Error(w, http.StatusServiceUnavailable, "the gateway has not reported a WireGuard key for this org yet")
		return
	}
	if p.KeyInUse(key) {
		httpx.Error(w, http.StatusConflict, "this public key is already enrolled")
		return
	}
	if c.Connector != "" {
		o.Connectors = withoutConnector(o.Connectors, c.Connector) // re-enrollment frees the old address and key
	}
	if c.Site != "" {
		o.Sites = withoutSite(o.Sites, c.Site)
	}
	addr, err := o.NextWgAddress()
	if err != nil {
		httpx.Error(w, http.StatusConflict, err.Error())
		return
	}
	who := ""
	switch {
	case c.Connector != "":
		o.Connectors = append(o.Connectors, policy.Connector{Name: c.Connector, IP: addr.String(), WgKey: key, Routes: c.Routes})
		who = "connector " + c.Connector
	case c.Site != "":
		o.Sites = append(o.Sites, policy.Site{Name: c.Site, Kind: policy.SiteWG, IP: addr.String(), WgKey: key, Sources: c.Sources})
		who = "site " + c.Site
	default:
		o.Devices = append(o.Devices, policy.Device{IP: addr.String(), User: u.Name, WgKey: key})
		who = u.Name
	}
	if err := p.Normalize(); err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, forOrg(s.frame, c.Org, err))
		return
	}
	next := p.NormalizedContents(c.Org, s.orgVersion(c.Org)+1)
	if err := s.frame.Check(c.Org, next, s.contentsMap()); err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, forOrg(s.frame, c.Org, err))
		return
	}
	v0, j0 := s.orgVersion(c.Org), s.orgs[c.Org].jsonOrNil()
	if err := s.storeOrg(c.Org, next); err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Printf("org %s v%d: %s enrolled as %s (key %s…)", c.Org, next.Version, who, addr, key[:8])
	// the org's audit log: who enrolled what (the code was issued by an admin, recorded then)
	st := s.orgs[c.Org]
	rec := audit.Record{Time: time.Now().UTC(), Actor: audit.Actor{Kind: "enrollment", Org: c.Org, User: c.UserID}, From: httpx.RemoteHost(r),
		Org: c.Org, Action: r.Pattern, Status: http.StatusOK,
		Version: &audit.VersionChange{From: v0, To: next.Version, Changed: audit.Sections(j0, st.json)},
		Detail:  map[string]any{"address": addr.String(), "key": key[:8] + "…", "what": who}}
	if err := st.audit.Append(rec); err != nil {
		log.Printf("audit: enrollment in %s not recorded: %v", c.Org, err)
	}

	o = p.OrgByID(c.Org)
	out := map[string]any{
		"org_id":            o.ID,
		"org_name":          o.Name,
		"address":           fmt.Sprintf("%s/%d", addr, o.Prefix().Bits()),
		"gateway":           o.Gateway().String(),
		"endpoint":          o.Endpoint(),
		"server_public_key": gwKey,
		"dns":               o.WireGuard.DNS,
		"allowed_ips":       "0.0.0.0/0",
		"default_route":     true,
	}
	switch {
	case c.Connector != "":
		// a connector keeps its own default route: only the tunnel net goes to
		// the gateway, and it reaches it from outside corp
		out["user"] = ""
		out["connector"] = c.Connector
		out["allowed_ips"] = o.WireGuard.Net
		out["default_route"] = false
		out["dns"] = ""
		out["endpoint"] = o.ConnectorEndpoint()
	case c.Site != "":
		// a site's router sends its networks' traffic (and its own) through
		// the gateway; it reaches it from outside corp. What its networks
		// are is fixed by the enrollment: the gateway takes only those
		// sources from this key.
		out["user"] = ""
		out["site"] = c.Site
		out["sources"] = strings.Join(c.Sources, ",")
		out["endpoint"] = o.ConnectorEndpoint()
	default:
		out["user"] = u.Name
	}
	if strings.Contains(r.Header.Get("Accept"), "text/plain") {
		// shell-friendly KEY=value lines (values are addresses, ids and base64: no quoting needed)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		keys := make([]string, 0, len(out))
		for k := range out {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if k == "org_name" {
				continue // free text
			}
			fmt.Fprintf(w, "%s=%v\n", strings.ToUpper(k), out[k])
		}
		return
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func withoutSite(ss []policy.Site, name string) []policy.Site {
	out := []policy.Site{}
	for _, st := range ss {
		if st.Name != name || st.Kind != policy.SiteWG {
			out = append(out, st)
		}
	}
	return out
}

// listSites: GET /api/orgs/{org}/sites — the org's sites: its own links
// (kind wg) and those on networks the operator set up (read only).
func (s *server) listSites(w http.ResponseWriter, r *http.Request) {
	s.readOrg(w, r, func(_ *policy.Policy, o *policy.Org) {
		type view struct {
			policy.Site
			Operator bool `json:"operator"` // the operator's (the frame's): not the org's to change
		}
		out := []view{}
		for _, st := range o.Sites {
			out = append(out, view{st, st.Kind != policy.SiteWG})
		}
		httpx.WriteJSON(w, http.StatusOK, out)
	})
}

// newSiteEnrollment: POST /api/orgs/{org}/sites/{name}/enroll {sources} —
// a one-time code for a site's router: a WireGuard link on the org's tunnel
// carrying these networks. Re-enrolling a site replaces its key and address.
func (s *server) newSiteEnrollment(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var in struct {
		Sources []string `json:"sources"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	s.freshFrame()
	// check name and networks now, against a copy (as the enrollment will)
	s.mu.RLock()
	p := s.clonePolicy()
	others := s.contentsMap()
	frame := s.frame
	s.mu.RUnlock()
	o := p.OrgByID(r.PathValue("org"))
	if o == nil {
		httpx.Error(w, http.StatusNotFound, "no such org")
		return
	}
	if of := frame.OrgByID(o.ID); of == nil || of.State != policy.OrgActive {
		httpx.Error(w, http.StatusConflict, errSuspended.Error())
		return
	}
	for _, st := range o.Sites {
		if st.Name == name && st.Kind != policy.SiteWG {
			httpx.Error(w, http.StatusConflict, fmt.Sprintf("site %q is the operator's", name))
			return
		}
	}
	probe, err := o.NextWgAddress()
	if err != nil {
		httpx.Error(w, http.StatusConflict, err.Error())
		return
	}
	o.Sites = append(withoutSite(o.Sites, name), policy.Site{Name: name, Kind: policy.SiteWG, IP: probe.String(),
		WgKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Sources: in.Sources})
	if err := p.Normalize(); err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, forOrg(frame, o.ID, err))
		return
	}
	if err := frame.Check(o.ID, p.NormalizedContents(o.ID, 0), others); err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, forOrg(frame, o.ID, err))
		return
	}
	var sources []string
	for _, st := range p.OrgByID(o.ID).Sites {
		if st.Name == name && st.Kind == policy.SiteWG {
			sources = st.Sources
		}
	}
	code, exp := s.issueCode(enrollCode{Org: o.ID, Site: name, Sources: sources})
	audit.Note(r, "sources", sources)
	audit.Note(r, "expires_at", exp.UTC()) // the code itself is never recorded
	log.Printf("enroll: site code issued for %s/%s %v", o.ID, name, sources)
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"org_id": o.ID, "site": name, "sources": sources, "code": code, "expires_at": exp.UTC()})
}

// deleteSite: DELETE /api/orgs/{org}/sites/{name} — the link goes from
// the gateways (peer, routes, pf sources).
func (s *server) deleteSite(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.changeOrg(w, r, http.StatusOK, func(p *policy.Policy, o *policy.Org) (any, int, error) {
		for _, st := range o.Sites {
			if st.Name == name {
				if st.Kind != policy.SiteWG {
					return nil, http.StatusConflict, fmt.Errorf("site %q is the operator's", name)
				}
				audit.Note(r, "sources", st.Sources)
				o.Sites = withoutSite(o.Sites, name)
				return map[string]string{"deleted": name}, 0, nil
			}
		}
		return nil, http.StatusNotFound, fmt.Errorf("no site %q", name)
	})
}
