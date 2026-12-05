package auth

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestSweep(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()
	db := h.p.db
	day := int64((24 * time.Hour).Seconds())
	now := time.Now().Unix()

	used, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	tr := h.exchange(used, h.authorize(used, redirect, challenge), verifier, redirect)
	abandoned, _ := h.registerPublic()
	fresh, _ := h.registerPublic()
	idle, _ := h.registerPublic()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE oauth2_clients SET created_at = ? WHERE id = ?`, now-2*day, abandoned)
	exec(`UPDATE oauth2_clients SET created_at = ?, last_used_at = ? WHERE id = ?`, now-90*day, now-60*day, idle)
	exec(`INSERT INTO upstream_logins (state_hash, binding_hash, nonce, pkce_verifier, authorize_query, expires_at) VALUES ('old', '', '', '', '', ?)`, now-1)
	exec(`INSERT INTO consent_requests (id_hash, binding_hash, authorize_query, identity_json, expires_at) VALUES ('old', '', '', '{}', ?)`, now-1)
	exec(`INSERT INTO oauth2_tokens (kind, signature, request_id, client_id, request_json, session_json, created_at, expires_at)
		VALUES ('access', 'expired', 'r', ?, '{}', 'null', ?, ?)`, used, now-day, now-1)

	if err := h.p.store.sweep(ctx, 31*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for id, want := range map[string]int{used: 1, abandoned: 0, fresh: 1, idle: 0} {
		if n := count(`SELECT COUNT(*) FROM oauth2_clients WHERE id = ?`, id); n != want {
			t.Errorf("client %s: %d rows, want %d", id, n, want)
		}
	}
	for _, table := range []string{"upstream_logins", "consent_requests"} {
		if n := count(`SELECT COUNT(*) FROM ` + table); n != 0 {
			t.Errorf("%s: %d expired rows left", table, n)
		}
	}
	if n := count(`SELECT COUNT(*) FROM oauth2_tokens WHERE signature = 'expired'`); n != 0 {
		t.Error("expired token row left")
	}
	if resp, _ := h.callMCP(tr.AccessToken); resp.StatusCode != http.StatusOK {
		t.Errorf("a live token stopped working after the sweep: %d", resp.StatusCode)
	}
}

func TestRequestObjectsRefused(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	_, challenge := pkcePair()
	for _, param := range []string{"request", "request_uri"} {
		params := h.authorizeParams(clientID, redirect, challenge)
		params.Set(param, "eyJhbGciOiJub25lIn0.e30.")
		resp := h.get(h.browser(), h.srv.URL+authorizePath+"?"+params.Encode())
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(resp.Body, param+"_not_supported") {
			t.Errorf("%s: %d %s", param, resp.StatusCode, resp.Body)
		}
	}
}
