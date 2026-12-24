package main

// What an org sees of its logs (docs/org-plane.md): ptorg asks ptquery for
// the org's records only (ptquery scopes the query by org) and rebuilds
// each record from a whitelist: what the org's admins may know about their
// own traffic, never the gateway's internals (raw error text, key shares,
// connection ids, gateway addresses, other orgs). No SQL for orgs:
// filters are structured, and per-org limits keep one org from loading the
// shared ptquery.

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/ptq"
)

const (
	orgLogMaxRange = 24 * time.Hour
	orgLogMaxRows  = 200
	orgLogPerMin   = 30 // queries per org and minute
)

// orgLimits: queries per org in the current minute.
type orgLimits struct {
	mu     sync.Mutex
	minute int64
	n      map[string]int
}

var logLimits orgLimits

func (l *orgLimits) admit(org string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if m := now.Unix() / 60; m != l.minute || l.n == nil {
		l.minute, l.n = m, map[string]int{}
	}
	if l.n[org] >= orgLogPerMin {
		return false
	}
	l.n[org]++
	return true
}

// accessView is an access record as its org sees it.
type accessView struct {
	TS         int64    `json:"ts_ms"`
	Kind       string   `json:"kind"`
	Phase      string   `json:"phase,omitempty"`
	Duration   int64    `json:"duration_ms"`
	User       string   `json:"user,omitempty"`
	UserID     string   `json:"user_id,omitempty"`
	Device     string   `json:"device,omitempty"` // the client's address (a device's tunnel address)
	Method     string   `json:"method,omitempty"`
	Host       string   `json:"host,omitempty"`
	Path       string   `json:"path,omitempty"`
	Decision   string   `json:"decision,omitempty"`
	Rule       string   `json:"rule,omitempty"`
	Categories []string `json:"categories,omitempty"`
	Status     *int     `json:"status,omitempty"`
	BytesUp    int64    `json:"bytes_up"`
	BytesDown  int64    `json:"bytes_down"`
	Inspected  bool     `json:"inspected"`
	// Problem: a coarse reason when it did not work, never the message.
	Problem string `json:"problem,omitempty"`
}

// accessRecord: the fields read from ptquery's access row (the rest is
// never decoded).
type accessRecord struct {
	TS         int64  `json:"ts_ms"`
	Kind       string `json:"kind"`
	Phase      string `json:"phase"`
	Duration   int64  `json:"duration_ms"`
	User       string `json:"user"`
	ClientAddr string `json:"client_addr"`
	Host       string `json:"host"`
	Path       string `json:"path"`
	Decision   string `json:"decision"`
	Status     *int   `json:"status"`
	BytesUp    int64  `json:"bytes_up"`
	BytesDown  int64  `json:"bytes_down"`
	Client     struct {
		UserID string `json:"user_id"`
		Method string `json:"method"`
	} `json:"client"`
	Proxy struct {
		Rule       string   `json:"rule"`
		Categories []string `json:"categories"`
		TLS        string   `json:"tls"`
		Response   string   `json:"response"`
		Cut        string   `json:"cut"`
	} `json:"proxy"`
	Origin struct {
		Connect string `json:"connect"`
	} `json:"origin"`
}

// problem: what a person can act on, from the origin connect outcome
// (ptproxy/LOGGING.md, Connect values).
func problem(a *accessRecord) string {
	switch a.Origin.Connect {
	case "dns":
		return "name did not resolve"
	case "refused", "unreachable", "timeout":
		return "origin unreachable"
	case "tls_verify", "tls":
		return "TLS to origin failed"
	case "denied":
		return "refused by policy"
	case "internal":
		return "gateway error"
	}
	if a.Proxy.Cut != "" {
		return "cut short by the gateway"
	}
	return ""
}

func viewAccess(raw json.RawMessage) (accessView, bool) {
	var a accessRecord
	if json.Unmarshal(raw, &a) != nil || a.Kind == "upstream" || a.Kind == "conn" {
		return accessView{}, false
	}
	return accessView{TS: a.TS, Kind: a.Kind, Phase: a.Phase, Duration: a.Duration, User: a.User, UserID: a.Client.UserID,
		Device: a.ClientAddr, Method: a.Client.Method, Host: a.Host, Path: a.Path, Decision: a.Decision, Rule: a.Proxy.Rule,
		Categories: a.Proxy.Categories, Status: a.Status, BytesUp: a.BytesUp, BytesDown: a.BytesDown,
		Inspected: a.Proxy.TLS == "inspected", Problem: problem(&a)}, true
}

// fwView is a firewall record as its org sees it.
type fwView struct {
	TS     int64  `json:"ts_ms"`
	Source string `json:"source"`
	User   string `json:"user,omitempty"`
	Proto  string `json:"proto"`
	Dest   string `json:"destination"`
	Port   int    `json:"port,omitempty"`
	Action string `json:"action"`
	Rule   string `json:"rule"`
}

func viewFw(raw json.RawMessage) (fwView, bool) {
	var f struct {
		TS     int64  `json:"ts_ms"`
		Client string `json:"client"`
		User   string `json:"user"`
		Method string `json:"method"`
		Host   string `json:"host"`
		Port   int    `json:"port"`
		Action string `json:"action"`
		Rule   string `json:"rule"`
	}
	if json.Unmarshal(raw, &f) != nil {
		return fwView{}, false
	}
	return fwView{TS: f.TS, Source: f.Client, User: f.User, Proto: f.Method, Dest: f.Host, Port: f.Port, Action: f.Action, Rule: f.Rule}, true
}

// getOrgLogs: GET /api/orgs/{org}/logs?type=access|fw&decision=&q=&from_ms=&to_ms=&limit=
// (q: a substring of the host or user; decision: allow, block, warn,
// auth; at most 24 h and 200 records).
func (s *server) getOrgLogs(w http.ResponseWriter, r *http.Request) {
	org := r.PathValue("org")
	s.mu.RLock()
	known := s.frame.OrgByID(org) != nil
	s.mu.RUnlock()
	if !known {
		httpx.Error(w, http.StatusNotFound, "no such org")
		return
	}
	if s.ptquery == nil {
		httpx.Error(w, http.StatusServiceUnavailable, "no log platform configured")
		return
	}
	q := r.URL.Query()
	limit := 100
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > orgLogMaxRows {
			httpx.Error(w, http.StatusBadRequest, "limit: 1..200")
			return
		}
		limit = n
	}
	to := time.Now().UnixMilli() + 60_000
	from := to - time.Hour.Milliseconds()
	for _, p := range []struct {
		name string
		v    *int64
	}{{"to_ms", &to}, {"from_ms", &from}} {
		if s := q.Get(p.name); s != "" {
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				httpx.Error(w, http.StatusBadRequest, p.name+": milliseconds")
				return
			}
			*p.v = n
		}
	}
	if q.Get("from_ms") == "" && q.Get("to_ms") != "" {
		from = to - time.Hour.Milliseconds()
	}
	if to <= from || to-from > orgLogMaxRange.Milliseconds() {
		httpx.Error(w, http.StatusBadRequest, "the range must be positive and at most 24 h")
		return
	}
	typ := q.Get("type")
	if typ == "" {
		typ = "access"
	}
	var table string
	var conds []string
	var params []any
	bind := func(c string, v any) {
		params = append(params, v)
		conds = append(conds, strings.Replace(c, "?", "$"+strconv.Itoa(len(params)), 1))
	}
	switch typ {
	case "access":
		table = "access"
		conds = append(conds, "(kind = 'request' OR kind = 'flow')")
		if d := q.Get("decision"); d != "" {
			switch d {
			case "allow", "block", "warn", "auth":
			default:
				httpx.Error(w, http.StatusBadRequest, "decision: allow, block, warn or auth")
				return
			}
			bind("decision = ?", d)
		}
	case "fw":
		table = "fw"
		if d := q.Get("decision"); d != "" {
			if d != "allow" && d != "block" {
				httpx.Error(w, http.StatusBadRequest, "decision: allow or block")
				return
			}
			bind("action = ?", d)
		}
	default:
		httpx.Error(w, http.StatusBadRequest, "type: access or fw")
		return
	}
	if text := strings.ToLower(q.Get("q")); text != "" {
		if len(text) > 128 {
			httpx.Error(w, http.StatusBadRequest, "q: at most 128 characters")
			return
		}
		like := "%" + text + "%"
		params = append(params, like, like)
		conds = append(conds, `(host LIKE $`+strconv.Itoa(len(params)-1)+` OR "user" LIKE $`+strconv.Itoa(len(params))+`)`)
	}
	if !logLimits.admit(org, time.Now()) {
		httpx.Error(w, http.StatusTooManyRequests, "too many log queries for this org; wait a minute")
		return
	}
	sql := "SELECT * FROM " + table
	if len(conds) > 0 {
		sql += " WHERE " + strings.Join(conds, " AND ")
	}
	sql += " ORDER BY ts_ms DESC LIMIT " + strconv.Itoa(limit)
	res, err := s.ptquery.Query(ptq.Request{SQL: sql, Params: params, FromMS: &from, ToMS: &to, Org: org})
	if err != nil {
		var qe *ptq.QueryError
		if errors.As(err, &qe) {
			httpx.Error(w, http.StatusBadRequest, "the log query was refused")
			return
		}
		httpx.Error(w, http.StatusBadGateway, "the log platform did not answer")
		return
	}
	out := []any{}
	for _, row := range res.Rows {
		switch typ {
		case "access":
			if v, ok := viewAccess(row); ok {
				out = append(out, v)
			}
		case "fw":
			if v, ok := viewFw(row); ok {
				out = append(out, v)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return tsOf(out[i]) > tsOf(out[j]) })
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"type": typ, "records": out, "truncated": res.Truncated, "from_ms": from, "to_ms": to})
}

func tsOf(v any) int64 {
	switch x := v.(type) {
	case accessView:
		return x.TS
	case fwView:
		return x.TS
	}
	return 0
}
