package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestIdPAndExchange(t *testing.T) {
	svc, now := newSvc(t)
	ctx := context.Background()

	if _, err := svc.IdPLogin(ctx, "password", "alice", "", "wrong", "ip:10.2.0.2"); !errors.Is(err, ErrDenied) {
		t.Fatalf("bad password: %v", err)
	}
	id, err := svc.IdPLogin(ctx, "password", "alice", "", "correct horse", "ip:10.2.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if id.TokenType != TokenTypeNativeID || id.ExpiresIn != int64(DefaultIDTTL/time.Second) || id.RefreshToken == "" {
		t.Fatalf("idp result: %+v", id)
	}
	// an identity token is not an access token, and carries no channel
	if _, err := Verify(id.IDToken, keys(svc), *now); err == nil {
		t.Fatal("identity token accepted as an access token")
	}

	const ch = "wg:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	*now = now.Add(10 * time.Minute)
	r, err := svc.Exchange(ctx, id.IDToken, TokenTypeNativeID, ch)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Verify(r.AccessToken, keys(svc), *now)
	if err != nil || c.Sub != "alice" || c.Channel() != ch || c.Acr != "user" || c.Amr[0] != "password" {
		t.Fatalf("access token: %v %+v", err, c)
	}
	// capped at the identity token's expiry (5 min left), not AccessTTL (10 min)
	if r.ExpiresIn != 300 || r.RefreshToken != "" {
		t.Errorf("exchange result: %+v", r)
	}
	// an access token is not a subject token
	if _, err := svc.Exchange(ctx, r.AccessToken, TokenTypeNativeID, ch); !errors.Is(err, ErrDenied) {
		t.Errorf("access token as subject: %v", err)
	}
	if _, err := svc.Exchange(ctx, id.IDToken, "urn:ietf:params:oauth:token-type:saml2", ch); !errors.Is(err, ErrTokenType) {
		t.Errorf("unknown type: %v", err)
	}
	if _, err := svc.Exchange(ctx, id.IDToken, TokenTypeNativeID, "site:hq"); err == nil {
		t.Error("bad channel accepted")
	}

	// IdP refresh: rotates, keeps the absolute lifetime, new identity token works
	*now = now.Add(5 * time.Minute) // identity token now expired
	if _, err := svc.Exchange(ctx, id.IDToken, TokenTypeNativeID, ch); !errors.Is(err, ErrDenied) {
		t.Errorf("expired identity token: %v", err)
	}
	id2, err := svc.IdPRefresh(id.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if id2.RefreshExpiresIn != int64((DefaultIdPSessionTTL-15*time.Minute)/time.Second) {
		t.Errorf("absolute lifetime not kept: %d", id2.RefreshExpiresIn)
	}
	if _, err := svc.IdPRefresh(id.RefreshToken); !errors.Is(err, ErrDenied) {
		t.Error("rotated IdP refresh token reused")
	}
	if _, err := svc.Exchange(ctx, id2.IDToken, TokenTypeNativeID, ch); err != nil {
		t.Errorf("refreshed identity token: %v", err)
	}

	// portal (channel-bound) and IdP (client) refresh tokens do not cross over
	portal, _ := svc.Login(ctx, "password", "alice", "", "correct horse", "ip:10.1.0.10", true)
	if _, err := svc.IdPRefresh(portal.RefreshToken); !errors.Is(err, ErrDenied) {
		t.Error("portal refresh token accepted by the IdP")
	}
	if _, err := svc.Refresh(id2.RefreshToken, "ip:10.1.0.10"); !errors.Is(err, ErrDenied) {
		t.Error("IdP refresh token accepted by the portal")
	}

	// (both attempts above also burned the presented token: a refresh token
	// shown to the wrong side is treated as leaked)
	if _, err := svc.IdPRefresh(id2.RefreshToken); !errors.Is(err, ErrDenied) {
		t.Error("IdP refresh token survived being shown to the portal")
	}

	// revocation ends a client's IdP session too
	id3, err := svc.IdPLogin(ctx, "password", "alice", "", "correct horse", "ip:10.2.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := svc.Store.Revoke("alice"); n != 1 {
		t.Errorf("revoked %d, want 1", n)
	}
	if _, err := svc.IdPRefresh(id3.RefreshToken); !errors.Is(err, ErrDenied) {
		t.Error("revoked IdP session still refreshes")
	}

}
