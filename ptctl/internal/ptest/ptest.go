// Package ptest answers policy tests (GET .../policy/test): what the
// policy decides for a host, path, method, headers, port and user.
package ptest

import (
	"fmt"
	"net/http"
	"strings"

	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
)

// Classify finds a host's categories under a ruleset of p.
type Classify func(p *policy.Policy, rs *policy.Ruleset, host string) (policy.HostCats, error)

// Write answers a policy test for org o (nil = traffic of no org) and user
// u (nil = none). ?host=&path=&method=&header=n:v&port=&proto=tcp|udp
func Write(w http.ResponseWriter, r *http.Request, p *policy.Policy, o *policy.Org, u *policy.User, classify Classify) {
	host := r.URL.Query().Get("host")
	if host == "" {
		httpx.Error(w, http.StatusBadRequest, "host is required")
		return
	}
	path := r.URL.Query().Get("path")
	if path != "" {
		// as ptproxy evaluates it: canonical, query kept; refused paths are 400 there
		raw, q, hasQ := strings.Cut(path, "?")
		c, err := policy.CanonicalPath(raw)
		if err != nil {
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"host": policy.NormalizeHost(host), "path": path,
				"action": "block", "rule": "bad-path", "error": err.Error(), "policy_version": p.Version})
			return
		}
		if hasQ {
			c += "?" + q
		}
		path = c
	}
	method := strings.ToUpper(r.URL.Query().Get("method"))
	// Optional repeated header=name:value params, for testing request-header rules.
	var headers map[string][]string
	for _, h := range r.URL.Query()["header"] {
		n, v, ok := strings.Cut(h, ":")
		if !ok {
			httpx.Error(w, http.StatusBadRequest, "header must be name:value")
			return
		}
		if headers == nil {
			headers = map[string][]string{}
		}
		k := strings.ToLower(strings.TrimSpace(n))
		headers[k] = append(headers[k], strings.TrimSpace(v)) // repeated: one field line each
	}
	if headers == nil && (path != "" || method != "") {
		headers = map[string][]string{} // a request: its headers are visible (none given)
	}
	rs := p.Scope(o)
	req := policy.Req{Path: path, Method: method, Headers: headers}
	hc, err := classify(p, rs, host)
	if err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	proto := r.URL.Query().Get("proto")
	if proto == "" {
		proto = "tcp"
	}
	if proto != "tcp" && proto != "udp" {
		httpx.Error(w, http.StatusBadRequest, "proto must be tcp or udp")
		return
	}
	var a any
	var rule string
	var d policy.Decision
	if act, rl, ok := policy.EvaluateApp(o, host, proto, portOf(r), u); ok {
		a, rule = act, rl
	} else {
		d = rs.Evaluate(host, hc, req, u)
		a, rule = d.Action, d.Rule
	}
	if o == nil && p.RequireAuth {
		a, rule = "auth", "require_auth"
	}
	org := ""
	if o != nil {
		org = o.ID
	}
	user := ""
	if u != nil {
		user = u.Name
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"org": org, "host": policy.NormalizeHost(host), "path": path, "method": method, "user": user,
		"action": a, "rule": rule, "require": rs.Requirement(rule), "tls": rs.TLSModeFor(host, hc), "policy_version": p.Version,
		"categories": hc.IDs, "categories_missing": hc.Missing, "inner": d.Inner, "warn_ttl": d.WarnTTL, "unavailable": d.Unavailable})
}

// portOf: the test's port (default 443).
func portOf(r *http.Request) int {
	var n int
	if _, err := fmt.Sscan(r.URL.Query().Get("port"), &n); err != nil || n < 1 || n > 65535 {
		return 443
	}
	return n
}
