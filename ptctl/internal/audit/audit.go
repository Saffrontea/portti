// Package audit is the audit log ptctl and ptorg keep: who changed what
// through their APIs. Every call that is not a read (GET/HEAD) is recorded
// after it is answered: who (by id), from where, the route and the path
// values it named, the org, the status, and the version of what it changes
// before and after when it changed. Request bodies are never recorded (they
// carry passwords and policies; a change is in the history under the
// version it names). What changed is recorded beside it: the sections that
// differ between the two versions (`changed`), and what the handler notes
// (`detail`: ids it created, a field's value before and after, the
// credential kind; never a secret).
//
// One JSON record per line, appended and synced before the next call is let
// through. Refused calls are recorded too (rate limited per source).
package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"portti/ptctl/internal/httpx"
)

// Actor is who made a call.
type Actor struct {
	// "token" (an API token: TokenID, Name, Role), "org_admin" (a console
	// token of an admin of the org), "support" (an operator in a support
	// session the org granted); on refused calls also "console" (a valid
	// console token, not an admin here), "unknown" (no token that could be
	// told), "none" (no token); "login" (a console login attempt);
	// "session" (whoever holds a refresh token); "host" (a token issued or
	// revoked on the host); "gateway" (the gateway agent)
	Kind    string `json:"kind"`
	TokenID string `json:"token_id,omitempty"`
	Role    string `json:"role,omitempty"` // the API token's
	Org     string `json:"org,omitempty"`
	User    string `json:"user,omitempty"`  // id
	Name    string `json:"name,omitempty"`  // display, as it was then
	Login   string `json:"login,omitempty"` // what was typed at a login (capped)
	// TokenSHA384: the first 12 hex digits of an unknown token's SHA-384, to
	// tie repeated attempts together (never the token)
	TokenSHA384 string `json:"token_sha384,omitempty"`
}

type Record struct {
	Seq    uint64            `json:"seq"`
	Time   time.Time         `json:"time"`
	Actor  Actor             `json:"actor"`
	From   string            `json:"from,omitempty"`
	Org    string            `json:"org,omitempty"`
	Action string            `json:"action"` // the route, e.g. "PUT /api/orgs/{org}/policy"
	Target map[string]string `json:"target,omitempty"`
	Status int               `json:"status,omitempty"` // 0: not an API call (a host change)
	// Refused: why the call was not let through (it changed nothing)
	Refused string         `json:"refused,omitempty"`
	Version *VersionChange `json:"version,omitempty"`
	Detail  map[string]any `json:"detail,omitempty"`
}

type VersionChange struct {
	From    uint64   `json:"from"`
	To      uint64   `json:"to"`
	Changed []string `json:"changed,omitempty"` // "rules", "orgs[o…]", "users[u…].groups", …
}

// Change: a value before and after, for detail.
type Change struct {
	From any `json:"from"`
	To   any `json:"to"`
}

type actorKey struct{}
type notesKey struct{}

type notes struct {
	mu sync.Mutex
	m  map[string]any
}

// Caller is who is making an audited call.
func Caller(r *http.Request) Actor {
	a, _ := r.Context().Value(actorKey{}).(Actor)
	return a
}

// WithCaller puts who into r's context (Caller reads it).
func WithCaller(r *http.Request, who Actor) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), actorKey{}, who))
}

// Note adds what a handler changed to its audit record (no-op outside
// one). Never pass a secret.
func Note(r *http.Request, key string, v any) {
	n, ok := r.Context().Value(notesKey{}).(*notes)
	if !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m == nil {
		n.m = map[string]any{}
	}
	n.m[key] = v
}

// Noted is what was noted under key so far (nil outside an audited call).
func Noted(r *http.Request, key string) any {
	n, ok := r.Context().Value(notesKey{}).(*notes)
	if !ok {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.m[key]
}

func withNotes(r *http.Request) (*http.Request, *notes) {
	n := &notes{}
	return r.WithContext(context.WithValue(r.Context(), notesKey{}, n)), n
}

func (n *notes) take() map[string]any {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.m
}

// Sections lists what differs between two stored JSON documents: top-level
// keys, and for a list of objects with an "id" (orgs, users, groups) the
// entries added or removed and the keys of an entry that changed.
func Sections(before, after []byte) []string {
	var a, b map[string]json.RawMessage
	if json.Unmarshal(before, &a) != nil || json.Unmarshal(after, &b) != nil {
		return nil
	}
	var out []string
	for _, k := range unionKeys(a, b) {
		if k == "version" || bytes.Equal(a[k], b[k]) {
			continue
		}
		ea, okA := byID(a[k])
		eb, okB := byID(b[k])
		if !okA || !okB {
			out = append(out, k)
			continue
		}
		ids := map[string]bool{}
		for id := range ea {
			ids[id] = true
		}
		for id := range eb {
			ids[id] = true
		}
		sorted := make([]string, 0, len(ids))
		for id := range ids {
			sorted = append(sorted, id)
		}
		sort.Strings(sorted)
		n := len(out)
		for _, id := range sorted {
			x, inA := ea[id]
			y, inB := eb[id]
			switch {
			case !inA:
				out = append(out, k+"["+id+"] added")
			case !inB:
				out = append(out, k+"["+id+"] removed")
			default:
				for _, f := range unionKeys(x, y) {
					if !bytes.Equal(x[f], y[f]) {
						out = append(out, k+"["+id+"]."+f)
					}
				}
			}
		}
		if len(out) == n { // only the order changed
			out = append(out, k)
		}
	}
	return out
}

// byID reads a list of objects that all have a string "id" (missing: an
// empty list); ok false for anything else.
func byID(raw json.RawMessage) (map[string]map[string]json.RawMessage, bool) {
	if raw == nil {
		return map[string]map[string]json.RawMessage{}, true
	}
	var list []map[string]json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		return nil, false
	}
	m := map[string]map[string]json.RawMessage{}
	for _, o := range list {
		var id string
		if json.Unmarshal(o["id"], &id) != nil || id == "" {
			return nil, false
		}
		m[id] = o
	}
	return m, true
}

func unionKeys(a, b map[string]json.RawMessage) []string {
	seen := map[string]bool{}
	for k := range a {
		seen[k] = true
	}
	for k := range b {
		seen[k] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Log is one audit log file.
type Log struct {
	mu   sync.Mutex
	path string
	f    *os.File
	seq  uint64

	// refused calls (anyone can make them): at most RefusedPerMinute records
	// per source and minute; the rest are counted into the next one
	limMu sync.Mutex
	lim   map[string]*refusals
}

type refusals struct {
	minute     int64
	n          int
	suppressed int
}

const (
	RefusedPerMinute = 20
	refusedSources   = 10000 // sources tracked before the table starts over
)

// Admit says whether a refused call from src gets a record now, and how
// many before it did not.
func (a *Log) Admit(src string, now time.Time) (bool, int) {
	a.limMu.Lock()
	defer a.limMu.Unlock()
	if a.lim == nil || len(a.lim) >= refusedSources {
		a.lim = map[string]*refusals{}
	}
	m := now.Unix() / 60
	b := a.lim[src]
	if b == nil {
		b = &refusals{minute: m}
		a.lim[src] = b
	}
	if b.minute != m {
		b.minute, b.n = m, 0
	}
	if b.n >= RefusedPerMinute {
		b.suppressed++
		return false, 0
	}
	b.n++
	skipped := b.suppressed
	b.suppressed = 0
	return true, skipped
}

func Open(path string) (*Log, error) {
	a := &Log{path: path}
	if b, err := os.ReadFile(path); err == nil {
		// a torn last line (a crash mid-write) is cut off, so the next
		// record starts a line of its own
		if keep := bytes.LastIndexByte(b, '\n') + 1; keep < len(b) {
			if err := os.Truncate(path, int64(keep)); err != nil {
				return nil, err
			}
			b = b[:keep]
		}
		lines := bytes.Split(bytes.TrimRight(b, "\n"), []byte("\n"))
		for i := len(lines) - 1; i >= 0; i-- {
			var r Record
			if json.Unmarshal(lines[i], &r) == nil {
				a.seq = r.Seq
				break
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return nil, err
	}
	a.f = f
	return a, nil
}

func (a *Log) Close() error { return a.f.Close() }

func (a *Log) Append(r Record) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seq++
	r.Seq = a.seq
	b, _ := json.Marshal(r)
	if _, err := a.f.Write(append(b, '\n')); err != nil {
		return err
	}
	return a.f.Sync()
}

// List: newest first, records with seq < before (0: from the newest), that
// keep() takes, at most limit.
func (a *Log) List(before uint64, limit int, keep func(*Record) bool) ([]Record, error) {
	a.mu.Lock()
	b, err := os.ReadFile(a.path)
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 1<<20)
	var all, out []Record
	for sc.Scan() {
		var r Record
		if json.Unmarshal(sc.Bytes(), &r) == nil {
			all = append(all, r)
		}
	}
	for i := len(all) - 1; i >= 0 && len(out) < limit; i-- {
		r := &all[i]
		if (before == 0 || r.Seq < before) && keep(r) {
			out = append(out, *r)
		}
	}
	return out, nil
}

// StatusWriter remembers the status a handler answered.
type StatusWriter struct {
	http.ResponseWriter
	Status int
}

func (w *StatusWriter) WriteHeader(code int) {
	if w.Status == 0 {
		w.Status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *StatusWriter) Write(b []byte) (int, error) {
	if w.Status == 0 {
		w.Status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *StatusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *StatusWriter) status() int {
	if w.Status == 0 {
		return http.StatusOK
	}
	return w.Status
}

func reads(r *http.Request) bool { return r.Method == http.MethodGet || r.Method == http.MethodHead }

// Recorder runs audited calls into one log.
type Recorder struct {
	Log *Log // nil: nothing recorded
	// LogFor, if set, picks the log of a call by its org ("" = none; nil
	// result: not recorded) instead of Log.
	LogFor func(org string) *Log
	// Snapshot is the version and stored JSON of what the call may change
	// (for the record's version change); nil: none.
	Snapshot func(r *http.Request) (uint64, []byte)

	mutates sync.Mutex // one audited change at a time, so its record names its own version
}

func (rc *Recorder) logOf(org string) *Log {
	if rc.LogFor != nil {
		return rc.LogFor(org)
	}
	return rc.Log
}

// Run runs h for who and records the call (not reads). A record that
// cannot be written fails loudly in the log; the change has happened.
func (rc *Recorder) Run(who Actor, w http.ResponseWriter, r *http.Request, h http.HandlerFunc) {
	r = WithCaller(r, who)
	org := r.PathValue("org")
	l := rc.logOf(org)
	if reads(r) || l == nil {
		h(w, r)
		return
	}
	rc.mutates.Lock()
	defer rc.mutates.Unlock()
	var v0 uint64
	var j0 []byte
	if rc.Snapshot != nil {
		v0, j0 = rc.Snapshot(r)
	}
	r, n := withNotes(r)
	sw := &StatusWriter{ResponseWriter: w}
	h(sw, r)
	rec := Record{Time: time.Now().UTC(), Actor: who, From: httpx.RemoteHost(r), Org: org, Action: r.Pattern, Status: sw.status()}
	if _, path, ok := strings.Cut(r.Pattern, " "); ok {
		for _, seg := range strings.Split(path, "/") {
			name, ok := strings.CutPrefix(seg, "{")
			if !ok {
				continue
			}
			name = strings.TrimSuffix(strings.TrimSuffix(name, "}"), "...")
			if name == "org" || name == "$" {
				continue
			}
			if rec.Target == nil {
				rec.Target = map[string]string{}
			}
			rec.Target[name] = r.PathValue(name)
		}
	}
	if rc.Snapshot != nil {
		if v1, j1 := rc.Snapshot(r); v1 != v0 {
			rec.Version = &VersionChange{From: v0, To: v1, Changed: Sections(j0, j1)}
		}
	}
	rec.Detail = n.take()
	if l2 := rc.logOf(org); l2 != nil { // an org created by this call has its log now
		l = l2
	}
	if err := l.Append(rec); err != nil {
		log.Printf("audit: %s by %+v not recorded: %v", rec.Action, who, err)
	}
}

// Refuse answers a call that is not let through and records it.
func (rc *Recorder) Refuse(w http.ResponseWriter, r *http.Request, who Actor, status int, msg string) {
	httpx.Error(w, status, msg)
	rc.RecordRefused(r, who, status, msg, nil)
}

// RecordRefused records a refused call (rate limited per source: anyone
// can make these).
func (rc *Recorder) RecordRefused(r *http.Request, who Actor, status int, why string, detail map[string]any) {
	l := rc.logOf(r.PathValue("org"))
	if l == nil {
		return
	}
	src := httpx.RemoteHost(r)
	ok, skipped := l.Admit(src, time.Now())
	if !ok {
		return
	}
	if skipped > 0 {
		if detail == nil {
			detail = map[string]any{}
		}
		detail["suppressed_before"] = skipped // refused calls from src not recorded (over the limit)
	}
	rec := Record{Time: time.Now().UTC(), Actor: who, From: src, Org: r.PathValue("org"), Action: r.Pattern, Status: status, Refused: why, Detail: detail}
	if rec.Action == "" {
		rec.Action = r.Method + " " + r.URL.Path
	}
	if err := l.Append(rec); err != nil {
		log.Printf("audit: refused %s from %s not recorded: %v", rec.Action, src, err)
	}
}

// Logins records console logins and logouts (every outcome) and, with
// failuresOnly, only failed calls (a successful refresh is routine). The
// handler names who it was with Note(r, "actor", Actor{...}) and why it
// refused with Note(r, "refused", "...").
func (rc *Recorder) Logins(failuresOnly bool, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r, n := withNotes(r)
		sw := &StatusWriter{ResponseWriter: w}
		h(sw, r)
		st := sw.status()
		if failuresOnly && st < 300 {
			return
		}
		d := n.take()
		who, _ := d["actor"].(Actor)
		delete(d, "actor")
		if who.Kind == "" {
			who.Kind = "login"
		}
		why, _ := d["refused"].(string)
		delete(d, "refused")
		if len(d) == 0 {
			d = nil
		}
		l := rc.logOf(who.Org)
		if l == nil {
			return
		}
		if st >= 300 {
			if why == "" {
				why = http.StatusText(st)
			}
			// a login names its org only once it is known
			rr := r
			if who.Org != "" && r.PathValue("org") == "" {
				rr = r.Clone(r.Context())
				rr.SetPathValue("org", who.Org)
			}
			rc.RecordRefused(rr, who, st, why, d)
			return
		}
		rec := Record{Time: time.Now().UTC(), Actor: who, From: httpx.RemoteHost(r), Org: who.Org, Action: r.Pattern, Status: st, Detail: d}
		if err := l.Append(rec); err != nil {
			log.Printf("audit: %s by %+v not recorded: %v", rec.Action, who, err)
		}
	}
}

// Serve answers a listing: ?before=&limit=, newest first, records keep
// takes.
func Serve(w http.ResponseWriter, r *http.Request, l *Log, keep func(*Record) bool) {
	if l == nil {
		httpx.Error(w, http.StatusServiceUnavailable, "no audit log")
		return
	}
	q := r.URL.Query()
	limit, before := 100, uint64(0)
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			httpx.Error(w, http.StatusBadRequest, "limit must be 1..1000")
			return
		}
		limit = n
	}
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, "before must be a record seq")
			return
		}
		before = n
	}
	recs, err := l.List(before, limit, keep)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	if recs == nil {
		recs = []Record{}
	}
	out := map[string]any{"records": recs}
	if len(recs) == limit {
		out["next_before"] = recs[len(recs)-1].Seq
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}
