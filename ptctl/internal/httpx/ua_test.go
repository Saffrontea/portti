package httpx

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUserAgent(t *testing.T) {
	var got []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.UserAgent())
	}))
	defer ts.Close()
	c := &http.Client{Transport: Transport(nil)}

	if UserAgent() != "portti" {
		t.Fatalf("default: %q", UserAgent())
	}
	SetProduct("ptagent")
	req, _ := http.NewRequest("GET", ts.URL, nil)
	if _, err := c.Do(req); err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("User-Agent") != "" {
		t.Fatal("the caller's request was changed")
	}
	own, _ := http.NewRequest("GET", ts.URL, nil)
	own.Header.Set("User-Agent", "custom/1")
	if _, err := c.Do(own); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "ptagent (portti)" || got[1] != "custom/1" {
		t.Fatalf("user agents: %q", got)
	}
}
