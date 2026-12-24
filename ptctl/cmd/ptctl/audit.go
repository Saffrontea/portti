package main

// ptctl's audit log (internal/audit): every call of an operator's API token
// that is not a read, every refused call, and the tokens issued or revoked
// on the host. In <data>/audit.jsonl; GET /api/audit (?org= to narrow).
// The orgs' own audit logs are ptorg's.

import (
	"errors"
	"log"
	"net/http"
	"time"

	"portti/ptctl/internal/apitoken"
	"portti/ptctl/internal/audit"
	"portti/ptctl/internal/httpx"
)

func tokenActor(t apitoken.Token) audit.Actor {
	return audit.Actor{Kind: "token", TokenID: t.ID, Role: t.Role, Name: t.Name}
}

// refuseToken refuses a bearer token that is no API token that works (err
// from Verify): the record names it as far as it can be told (never the
// token), the answer does not say why.
func (s *server) refuseToken(w http.ResponseWriter, r *http.Request, secret string, t apitoken.Token, err error) {
	who := tokenActor(t)
	why := err.Error()
	if errors.Is(err, apitoken.ErrFormat) {
		who, why = audit.Actor{Kind: "unknown", TokenSHA384: apitoken.Fingerprint(secret)}, "token not allowed here"
	}
	httpx.Error(w, http.StatusForbidden, "token not allowed here")
	s.rec.RecordRefused(r, who, http.StatusForbidden, why, nil)
}

// hostTokenChanges records the tokens issued or revoked on the host
// (`ptctl token`), when the store notices.
func (s *server) hostTokenChanges(added, removed []apitoken.Token) {
	rec := func(action string, t apitoken.Token) {
		d := map[string]any{"name": t.Name, "role": t.Role, "created_at": t.CreatedAt}
		if t.ExpiresAt != nil {
			d["expires_at"] = t.ExpiresAt
		}
		r := audit.Record{Time: time.Now().UTC(), Actor: audit.Actor{Kind: "host"}, Action: action, Target: map[string]string{"id": t.ID}, Detail: d}
		if err := s.audit.Append(r); err != nil {
			log.Printf("audit: %s %s not recorded: %v", action, t.ID, err)
		}
	}
	for _, t := range added {
		rec("token issued on the host", t)
	}
	for _, t := range removed {
		rec("token revoked on the host", t)
	}
}

// getAudit: GET /api/audit?org=&before=&limit=
func (s *server) getAudit(w http.ResponseWriter, r *http.Request) {
	org := r.URL.Query().Get("org")
	audit.Serve(w, r, s.audit, func(rec *audit.Record) bool { return org == "" || rec.Org == org })
}
