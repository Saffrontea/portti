package audit

import (
	"strings"
	"testing"
	"time"
)

func TestSections(t *testing.T) {
	a := `{"version":1,"rules":[],"default":"allow","orgs":[{"id":"o1","users":[],"rules":[]},{"id":"o2"}],"users":[{"id":"u1","name":"a"}]}`
	b := `{"version":2,"rules":[{"x":1}],"default":"allow","orgs":[{"id":"o1","users":[1],"rules":[]},{"id":"o3"}],"users":[{"id":"u1","name":"b"},{"id":"u2"}]}`
	if got := strings.Join(Sections([]byte(a), []byte(b)), " "); got != "orgs[o1].users orgs[o2] removed orgs[o3] added rules users[u1].name users[u2] added" {
		t.Error(got)
	}
}

func TestRefusedRateLimit(t *testing.T) {
	a := &Log{}
	t0 := time.Unix(1_800_000_000, 0)
	n := 0
	for i := 0; i < RefusedPerMinute+5; i++ {
		if ok, _ := a.Admit("192.0.2.1", t0); ok {
			n++
		}
	}
	if n != RefusedPerMinute {
		t.Errorf("admitted %d in a minute", n)
	}
	if ok, _ := a.Admit("192.0.2.2", t0); !ok {
		t.Error("another source has its own limit")
	}
	if ok, skipped := a.Admit("192.0.2.1", t0.Add(time.Minute)); !ok || skipped != 5 {
		t.Errorf("next minute: %v, %d suppressed", ok, skipped)
	}
}
