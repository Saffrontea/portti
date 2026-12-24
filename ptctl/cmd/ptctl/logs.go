package main

// Logs live in the log platform (docs/log-platform.md): logpush ships them,
// ptcollect stores them, ptquery answers SQL over them. ptctl keeps none; its
// log list, statistics and SQL endpoints (the operator's) ask ptquery. The
// orgs' own view of their records is ptorg's.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
	"portti/ptctl/internal/ptq"
)

// The verdict views ptquery computes for access records (ptproxy/LOGGING.md).
var viewNames = []string{"proxy_fault", "origin_fault", "enforced", "client_abandoned", "client_broken", "user_impact"}

var accessKinds = []string{"conn", "request", "flow", "upstream"}

// ptqFail answers for a failed ptquery call.
func ptqFail(w http.ResponseWriter, err error) {
	var qe *ptq.QueryError
	if errors.As(err, &qe) {
		httpx.Error(w, http.StatusBadRequest, qe.Msg)
		return
	}
	httpx.Error(w, http.StatusBadGateway, err.Error())
}

func (s *server) ptq(w http.ResponseWriter) *ptq.Client {
	if s.ptquery == nil {
		httpx.Error(w, http.StatusServiceUnavailable, "no log platform configured (ptquery)")
	}
	return s.ptquery
}

// rangeParams: from_ms / to_ms of the request, or the last `def`.
func rangeParams(r *http.Request, def time.Duration) (from, to int64, err error) {
	q := r.URL.Query()
	to = time.Now().UnixMilli() + 60_000
	from = to - def.Milliseconds()
	if v := q.Get("to_ms"); v != "" {
		if to, err = strconv.ParseInt(v, 10, 64); err != nil {
			return 0, 0, fmt.Errorf("to_ms: %w", err)
		}
		from = to - def.Milliseconds()
	}
	if v := q.Get("from_ms"); v != "" {
		if from, err = strconv.ParseInt(v, 10, 64); err != nil {
			return 0, 0, fmt.Errorf("from_ms: %w", err)
		}
	}
	return from, to, nil
}

// sqlQuery builds a WHERE clause with bound parameters.
type sqlQuery struct {
	conds  []string
	params []any
}

// cond adds a condition; each "?" in it binds the next of args.
func (q *sqlQuery) cond(c string, args ...any) {
	for _, a := range args {
		q.params = append(q.params, a)
		c = strings.Replace(c, "?", "$"+strconv.Itoa(len(q.params)), 1)
	}
	q.conds = append(q.conds, c)
}

func (q *sqlQuery) where() string {
	if len(q.conds) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(q.conds, " AND ")
}

// logQueries: the ptquery statements behind one log listing, per table.
// type: access (default) | event | fw | all; kind: "" (requests and flows) |
// all | one kind; view: one of viewNames; action: the decision; text: a
// substring of host, client address or user.
func logQueries(typ, kind, view, action, text string, limit int) ([]ptq.Request, error) {
	if typ == "" {
		typ = "access"
	}
	if !slices.Contains([]string{"access", "event", "fw", "all"}, typ) {
		return nil, fmt.Errorf("type: access, event, fw or all")
	}
	if kind != "" && kind != "all" && !slices.Contains(accessKinds, kind) {
		return nil, fmt.Errorf("kind: all or one of %v", accessKinds)
	}
	if view != "" && !slices.Contains(viewNames, view) {
		return nil, fmt.Errorf("view: one of %v", viewNames)
	}
	like := "%" + text + "%"
	var out []ptq.Request
	add := func(table string, q sqlQuery) {
		out = append(out, ptq.Request{
			SQL:    "SELECT * FROM " + table + q.where() + " ORDER BY recv_ms DESC, ts_ms DESC LIMIT " + strconv.Itoa(limit),
			Params: q.params,
		})
	}
	if typ == "access" || typ == "all" {
		var q sqlQuery
		switch {
		case view != "":
			q.cond("view['" + view + "'] = TRUE") // a name from viewNames
		case kind == "":
			q.cond("(kind = 'request' OR kind = 'flow')")
		case kind != "all":
			q.cond("kind = ?", kind)
		}
		if action != "" {
			q.cond("decision = ?", action)
		}
		if text != "" {
			q.cond(`(host LIKE ? OR client_addr LIKE ? OR "user" LIKE ?)`, like, like, like)
		}
		add("access", q)
	}
	// views and kinds are about access records only; events have no decision,
	// host, client or user
	if (typ == "fw" || typ == "all") && view == "" && (kind == "" || kind == "all") {
		var q sqlQuery
		if action != "" {
			q.cond("action = ?", action)
		}
		if text != "" {
			q.cond(`(host LIKE ? OR client LIKE ? OR "user" LIKE ?)`, like, like, like)
		}
		add("fw", q)
	}
	if (typ == "event" || typ == "all") && view == "" && (kind == "" || kind == "all") && action == "" && text == "" {
		add("events", sqlQuery{})
	}
	return out, nil
}

// serveLogs answers a log listing; org != "" keeps that org's records only.
func (s *server) serveLogs(w http.ResponseWriter, r *http.Request, org string) {
	z := s.ptq(w)
	if z == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, 1000)
	from, to, err := rangeParams(r, time.Hour)
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	reqs, err := logQueries(q.Get("type"), q.Get("kind"), q.Get("view"), q.Get("action"), strings.ToLower(q.Get("q")), limit)
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	type rec struct {
		raw      json.RawMessage
		recv, ts int64
	}
	var all []rec
	for _, zr := range reqs {
		zr.FromMS, zr.ToMS, zr.Org = &from, &to, org
		res, err := z.Query(zr)
		if err != nil {
			ptqFail(w, err)
			return
		}
		for _, row := range res.Rows {
			var t struct {
				Recv int64 `json:"recv_ms"`
				TS   int64 `json:"ts_ms"`
			}
			_ = json.Unmarshal(row, &t)
			all = append(all, rec{row, t.Recv, t.TS})
		}
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].recv != all[j].recv {
			return all[i].recv > all[j].recv
		}
		return all[i].ts > all[j].ts
	})
	out := make([]json.RawMessage, 0, min(len(all), limit))
	for _, x := range all[:min(len(all), limit)] {
		out = append(out, x.raw)
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (s *server) getLogs(w http.ResponseWriter, r *http.Request) {
	org := r.URL.Query().Get("org")
	if org != "" && !policy.ValidID(org) {
		httpx.Error(w, http.StatusBadRequest, "org: not an id")
		return
	}
	s.serveLogs(w, r, org)
}

// counted: the record stands for one exchange or flow (connections and
// upstream connections are detail; a flow is counted once, when it opens or
// is refused).
const countedSQL = "(kind = 'request' OR (kind = 'flow' AND (phase = 'open' OR phase = 'refused')))"

type count struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// rowsOf decodes ptquery's [[...], ...] rows.
func rowsOf(res *ptq.Result) ([][]any, error) {
	out := make([][]any, 0, len(res.Rows))
	for _, r := range res.Rows {
		var row []any
		if err := json.Unmarshal(r, &row); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, nil
}

func num(v any) int {
	f, _ := v.(float64)
	return int(f)
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func (s *server) getStats(w http.ResponseWriter, r *http.Request) {
	z := s.ptq(w)
	if z == nil {
		return
	}
	from, to, err := rangeParams(r, time.Hour)
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	run := func(sql string, params ...any) ([][]any, error) {
		res, err := z.Query(ptq.Request{SQL: sql, Params: params, FromMS: &from, ToMS: &to})
		if err != nil {
			return nil, err
		}
		return rowsOf(res)
	}
	byDecision := map[string]int{}
	total := 0
	rows, err := run("SELECT decision, COUNT(*) FROM access WHERE " + countedSQL + " GROUP BY decision")
	if err != nil {
		ptqFail(w, err)
		return
	}
	for _, row := range rows {
		total += num(row[1])
		if d := str(row[0]); d != "" {
			byDecision[d] += num(row[1])
		}
	}
	sums := make([]string, len(viewNames))
	for i, v := range viewNames {
		sums[i] = "SUM(CASE WHEN view['" + v + "'] THEN 1 ELSE 0 END)"
	}
	byView := map[string]int{}
	rows, err = run("SELECT " + strings.Join(sums, ", ") + " FROM access")
	if err != nil {
		ptqFail(w, err)
		return
	}
	for i, v := range viewNames {
		byView[v] = 0
		if len(rows) == 1 {
			byView[v] = num(rows[0][i])
		}
	}
	top := func(col, cond string) ([]count, error) {
		rows, err := run("SELECT " + col + ", COUNT(*) FROM access WHERE " + cond + " GROUP BY " + col + " ORDER BY COUNT(*) DESC, " + col + " LIMIT 10")
		if err != nil {
			return nil, err
		}
		out := make([]count, 0, len(rows))
		for _, row := range rows {
			out = append(out, count{str(row[0]), num(row[1])})
		}
		return out, nil
	}
	stats := map[string]any{"window_entries": total, "since_ts_ms": from, "by_decision": byDecision, "views": byView}
	for _, t := range []struct{ key, col, cond string }{
		{"top_origin_fault_hosts", "host", "view['origin_fault'] = TRUE"},
		{"top_hosts", "host", countedSQL},
		{"top_blocked_hosts", "host", countedSQL + " AND decision = 'block'"},
		{"top_clients", "client_addr", countedSQL},
		{"top_users", `"user"`, countedSQL + ` AND "user" IS NOT NULL`}, // unquoted, user is the SQL function USER
	} {
		c, err := top(t.col, t.cond)
		if err != nil {
			ptqFail(w, err)
			return
		}
		stats[t.key] = c
	}
	httpx.WriteJSON(w, http.StatusOK, stats)
}

// postQuery passes an operator's SQL query to ptquery: over all logs, or
// one org's with "org".
func (s *server) postQuery(w http.ResponseWriter, r *http.Request) {
	z := s.ptq(w)
	if z == nil {
		return
	}
	var in ptq.Request
	b, err := httpx.ReadAllLimit(w, r, 64<<10)
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		err = dec.Decode(&in)
	}
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Org != "" && !policy.ValidID(in.Org) {
		httpx.Error(w, http.StatusBadRequest, "org: not an id")
		return
	}
	res, err := z.Query(in)
	if err != nil {
		ptqFail(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}
