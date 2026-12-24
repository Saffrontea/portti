package main

// URL categories, for the org's admins: the taxonomy and database in use
// (ptctl's, read only), the org's custom categories, and lookups of a host
// under the org's ruleset.

import (
	"net/http"

	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
)

// GET /api/orgs/{org}/categories
func (s *server) getCategories(w http.ResponseWriter, r *http.Request) {
	s.readOrg(w, r, func(_ *policy.Policy, o *policy.Org) {
		out := s.cat.Info()
		out["custom_categories"] = o.CustomCategories
		httpx.WriteJSON(w, http.StatusOK, out)
	})
}

// GET /api/orgs/{org}/categories/lookup?host=
func (s *server) lookupCategories(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if host == "" {
		httpx.Error(w, http.StatusBadRequest, "host is required")
		return
	}
	s.readOrg(w, r, func(p *policy.Policy, o *policy.Org) {
		hc, err := s.cat.Classify(p, &o.Ruleset, host)
		if err != nil {
			httpx.Error(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"host": policy.NormalizeHost(host), "categories": hc.IDs, "missing": hc.Missing,
			"names": hc.Names, "catdb": s.cat.Version()})
	})
}
