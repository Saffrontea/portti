package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"portti/ptctl/internal/ptq"
	"slices"
	"strings"
	"testing"
)

func TestLogQueries(t *testing.T) {
	for _, c := range []struct {
		typ, kind, view, action, text string
		want                          []string // SQL per table
		params                        [][]any
	}{
		{"", "", "", "", "", []string{"SELECT * FROM access WHERE (kind = 'request' OR kind = 'flow') ORDER BY recv_ms DESC, ts_ms DESC LIMIT 50"}, [][]any{nil}},
		{"access", "conn", "", "block", "", []string{"SELECT * FROM access WHERE kind = $1 AND decision = $2 ORDER BY recv_ms DESC, ts_ms DESC LIMIT 50"}, [][]any{{"conn", "block"}}},
		{"access", "", "origin_fault", "", "", []string{"SELECT * FROM access WHERE view['origin_fault'] = TRUE ORDER BY recv_ms DESC, ts_ms DESC LIMIT 50"}, [][]any{nil}},
		{"fw", "", "", "allow", "x'y", []string{"SELECT * FROM fw WHERE action = $1 AND (host LIKE $2 OR client LIKE $3 OR \"user\" LIKE $4) ORDER BY recv_ms DESC, ts_ms DESC LIMIT 50"}, [][]any{{"allow", "%x'y%", "%x'y%", "%x'y%"}}},
		{"all", "all", "", "", "", []string{
			"SELECT * FROM access ORDER BY recv_ms DESC, ts_ms DESC LIMIT 50",
			"SELECT * FROM fw ORDER BY recv_ms DESC, ts_ms DESC LIMIT 50",
			"SELECT * FROM events ORDER BY recv_ms DESC, ts_ms DESC LIMIT 50",
		}, [][]any{nil, nil, nil}},
		// a view or a decision is about access (and fw) records only
		{"all", "", "enforced", "", "", []string{"SELECT * FROM access WHERE view['enforced'] = TRUE ORDER BY recv_ms DESC, ts_ms DESC LIMIT 50"}, [][]any{nil}},
		{"event", "", "", "block", "", nil, nil},
	} {
		got, err := logQueries(c.typ, c.kind, c.view, c.action, c.text, 50)
		if err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		var sqls []string
		var params [][]any
		for _, g := range got {
			sqls = append(sqls, g.SQL)
			params = append(params, g.Params)
		}
		if !slices.Equal(sqls, c.want) {
			t.Errorf("%+v:\n got %q\nwant %q", c, sqls, c.want)
		}
		for i := range params {
			if !slices.Equal(params[i], c.params[i]) {
				t.Errorf("%+v: params %v, want %v", c, params[i], c.params[i])
			}
		}
	}
	for _, bad := range [][3]string{{"nope", "", ""}, {"", "x' OR 1=1", ""}, {"", "", "x'] = 1 OR view['y"}} {
		if _, err := logQueries(bad[0], bad[1], bad[2], "", "", 10); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// fakePtquery answers by table and records what it was asked.
type fakePtquery struct {
	asked []ptq.Request
	rows  map[string][]string // by a substring of the SQL
}

func (f *fakePtquery) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer ptq-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	b, _ := io.ReadAll(r.Body)
	var q ptq.Request
	json.Unmarshal(b, &q)
	f.asked = append(f.asked, q)
	if strings.Contains(q.SQL, "bad") {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error":"Parse error"}`))
		return
	}
	for k, rows := range f.rows {
		if strings.Contains(q.SQL, k) {
			w.Write([]byte(`{"rows":[` + strings.Join(rows, ",") + `]}`))
			return
		}
	}
	w.Write([]byte(`{"rows":[]}`))
}

func ptqServer(t *testing.T, f *fakePtquery) *server {
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	return &server{ptquery: ptq.New(ts.URL, "ptq-token", nil)}
}

func TestServeLogsMergesNewestFirst(t *testing.T) {
	f := &fakePtquery{rows: map[string][]string{
		"FROM access": {`{"type":"access","recv_ms":30,"ts_ms":1}`, `{"type":"access","recv_ms":10,"ts_ms":1}`},
		"FROM fw":     {`{"type":"fw","recv_ms":20,"ts_ms":1}`},
		"FROM events": {`{"type":"event","recv_ms":30,"ts_ms":2}`},
	}}
	s := ptqServer(t, f)
	w := httptest.NewRecorder()
	s.serveLogs(w, httptest.NewRequest("GET", "/api/logs?type=all&kind=all&limit=3&from_ms=5&to_ms=50", nil), "o1")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var got []struct {
		Type string `json:"type"`
	}
	json.Unmarshal(w.Body.Bytes(), &got)
	var types []string
	for _, g := range got {
		types = append(types, g.Type)
	}
	if !slices.Equal(types, []string{"event", "access", "fw"}) {
		t.Errorf("order %v", types)
	}
	for _, q := range f.asked {
		if q.Org != "o1" || *q.FromMS != 5 || *q.ToMS != 50 {
			t.Errorf("asked %+v", q)
		}
	}
}

func TestStats(t *testing.T) {
	f := &fakePtquery{rows: map[string][]string{
		"GROUP BY decision":               {`["allow",3]`, `["block",1]`, `[null,1]`},
		"SUM(CASE":                        {`[0,2,1,0,0,2]`},
		"view['origin_fault'] = TRUE AND": nil,
		"GROUP BY host ORDER BY COUNT(*) DESC, host LIMIT 10": {`["a.example",3]`},
		"GROUP BY client_addr":                                {`["10.2.0.3",5]`},
	}}
	s := ptqServer(t, f)
	w := httptest.NewRecorder()
	s.getStats(w, httptest.NewRequest("GET", "/api/stats", nil))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var st struct {
		Total      int            `json:"window_entries"`
		ByDecision map[string]int `json:"by_decision"`
		Views      map[string]int `json:"views"`
		TopHosts   []count        `json:"top_hosts"`
		TopClients []count        `json:"top_clients"`
	}
	json.Unmarshal(w.Body.Bytes(), &st)
	if st.Total != 5 || st.ByDecision["allow"] != 3 || st.ByDecision["block"] != 1 || len(st.ByDecision) != 2 {
		t.Errorf("decisions %d %v", st.Total, st.ByDecision)
	}
	if st.Views["origin_fault"] != 2 || st.Views["user_impact"] != 2 || st.Views["enforced"] != 1 || len(st.Views) != len(viewNames) {
		t.Errorf("views %v", st.Views)
	}
	if len(st.TopHosts) != 1 || st.TopHosts[0] != (count{"a.example", 3}) || st.TopClients[0] != (count{"10.2.0.3", 5}) {
		t.Errorf("top %v %v", st.TopHosts, st.TopClients)
	}
}

func TestPostQuery(t *testing.T) {
	f := &fakePtquery{rows: map[string][]string{"SELECT host": {`["a"]`}}}
	s := ptqServer(t, f)
	// the operator may pick one org
	w := httptest.NewRecorder()
	s.postQuery(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"sql":"SELECT host FROM access","org":"o022ee48031c2"}`)))
	if w.Code != 200 || f.asked[0].Org != "o022ee48031c2" {
		t.Fatalf("%d %+v", w.Code, f.asked[0])
	}
	// ptquery's refusal is the query's fault: 400, with its message
	w = httptest.NewRecorder()
	s.postQuery(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"sql":"bad"}`)))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "Parse error") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.postQuery(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"sql":"x","unknown":1}`)))
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
	// no log platform
	w = httptest.NewRecorder()
	(&server{}).postQuery(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"sql":"x"}`)))
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
}
