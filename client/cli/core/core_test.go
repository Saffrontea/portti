package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// The Rust core, called through cgo, against a fake portal.
func TestThroughFFI(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/idp/token", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		if in["user"] != "alice" || in["password"] != "pw" {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"authentication failed"}`))
			return
		}
		w.Write([]byte(`{"user":"u1","id_token":"idtok","token_type":"urn:portti:params:oauth:token-type:id_token","expires_in":900,"refresh_token":"rt","refresh_expires_in":3600}`))
	})
	mux.HandleFunc("POST /v1/session", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer idtok" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`{"user":"alice","level":"user","channel":"wg","expires_in":600}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	if Version() == "" {
		t.Fatal("no version")
	}
	if _, err := New(Config{Portal: "x"}); !IsKind(err, "invalid") {
		t.Fatalf("bad config: %v", err)
	}
	c, err := New(Config{Portal: srv.URL, StatePath: filepath.Join(t.TempDir(), "c.json"), AllowPlainHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Call("session", nil, nil); !IsKind(err, "login_needed") {
		t.Fatalf("before login: %v", err)
	}
	if err := c.Call("login", map[string]string{"user": "alice", "password": "nope"}, nil); !IsKind(err, "denied") {
		t.Fatalf("bad password: %v", err)
	}
	if err := c.Call("login", map[string]string{"user": "alice", "password": "pw"}, nil); err != nil {
		t.Fatal(err)
	}
	var s struct{ User, Level string }
	if err := c.Call("session", nil, &s); err != nil || s.User != "alice" || s.Level != "user" {
		t.Fatalf("session: %v %+v", err, s)
	}
}
