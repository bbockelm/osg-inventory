package auth

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
)

// registerPublic registers a public DCR client with a loopback redirect URI.
func (h *harness) registerPublic() (clientID, redirect string) {
	h.t.Helper()
	redirect = "http://127.0.0.1:43210/oauth/callback"
	status, out := h.register(map[string]any{
		"client_name":                "DCR Test Client",
		"redirect_uris":              []string{redirect},
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"scope":                      "inventory:read offline_access openid",
	})
	if status != http.StatusCreated {
		h.t.Fatalf("register: %d %v", status, out)
	}
	if _, ok := out["client_secret"]; ok {
		h.t.Fatal("a public client was given a secret")
	}
	return out["client_id"].(string), redirect
}

// mint issues an access token directly, for cases no client could obtain through the endpoints.
func (h *harness) mint(clientID, resource string, scopes, groups []string, exp time.Time) string {
	h.t.Helper()
	ctx := h.t.Context()
	client, err := h.p.store.GetClient(ctx, clientID)
	if err != nil {
		h.t.Fatal(err)
	}
	sess := newSession(Identity{Subject: "minted", Username: "minted", Groups: groups})
	sess.SetExpiresAt(oauth2.AccessToken, exp)
	req := &oauth2.Request{
		ID: randomToken(8), RequestedAt: time.Now().UTC(), Client: client, Form: url.Values{},
		GrantedScope: scopes, GrantedResource: oauth2.Arguments{resource}, Session: sess,
	}
	strategy := hoauth2.NewHMACCoreStrategy(h.p.ocfg, "osginv_%s_")
	tok, sig, err := strategy.GenerateAccessToken(ctx, req)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := h.p.store.CreateAccessTokenSession(ctx, sig, req); err != nil {
		h.t.Fatal(err)
	}
	return tok
}

func wantUnauthorized(t *testing.T, h *harness, token, why string) {
	t.Helper()
	resp, body := h.callMCP(token)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("%s: status %d %v, want 401", why, resp.StatusCode, body)
	}
	ch := resp.Header.Get("WWW-Authenticate")
	if !strings.Contains(ch, `error="invalid_token"`) || !strings.Contains(ch, "resource_metadata=") {
		t.Errorf("%s: challenge %q lacks error=\"invalid_token\" or resource_metadata", why, ch)
	}
}

func TestDCRPublicClientFlow(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	tr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
	if resp, body := h.callMCP(tr.AccessToken); resp.StatusCode != http.StatusOK || body["client_id"] != clientID {
		t.Fatalf("/mcp: %d %v", resp.StatusCode, body)
	}
	// RFC 8252: a native client may use any port on its loopback redirect.
	other := strings.Replace(redirect, "43210", "50000", 1)
	verifier, challenge = pkcePair()
	h.exchange(clientID, h.authorize(clientID, other, challenge), verifier, other)
}

func TestDCRConfidentialClientFlow(t *testing.T) {
	h := newHarness(t)
	redirect := "https://client.example.org/callback"
	status, out := h.register(map[string]any{
		"client_name":                "Confidential",
		"redirect_uris":              []string{redirect},
		"token_endpoint_auth_method": "client_secret_basic",
	})
	if status != http.StatusCreated {
		t.Fatalf("register: %d %v", status, out)
	}
	clientID, secret := out["client_id"].(string), out["client_secret"].(string)
	if out["token_endpoint_auth_method"] != "client_secret_basic" || secret == "" {
		t.Fatalf("registration response %v", out)
	}
	verifier, challenge := pkcePair()
	code := h.authorize(clientID, redirect, challenge)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirect}}

	if status, tr := h.token(form, clientID, "wrong-secret"); status != http.StatusUnauthorized || tr.Error != "invalid_client" {
		t.Errorf("wrong secret: %d %s", status, tr.Error)
	}
	status, tr := h.token(form, clientID, secret)
	if status != http.StatusOK || tr.AccessToken == "" {
		t.Fatalf("token: %d %s %s", status, tr.Error, tr.Description)
	}
	if resp, _ := h.callMCP(tr.AccessToken); resp.StatusCode != http.StatusOK {
		t.Fatalf("/mcp: %d", resp.StatusCode)
	}
}

func TestRefreshRotation(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	first := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)

	refresh := func(rt string) (int, tokenResponse) {
		return h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {clientID}}, "", "")
	}
	status, second := refresh(first.RefreshToken)
	if status != http.StatusOK || second.AccessToken == "" || second.RefreshToken == "" {
		t.Fatalf("refresh: %d %s %s", status, second.Error, second.Description)
	}
	if second.RefreshToken == first.RefreshToken {
		t.Fatal("the refresh token was not rotated")
	}
	if resp, _ := h.callMCP(second.AccessToken); resp.StatusCode != http.StatusOK {
		t.Fatalf("refreshed access token refused: %d", resp.StatusCode)
	}
	// Rotation revokes the access tokens issued before it.
	wantUnauthorized(t, h, first.AccessToken, "access token from before the rotation")

	// Replaying the rotated refresh token is refused and ends the grant.
	if status, tr := refresh(first.RefreshToken); status != http.StatusBadRequest || tr.Error != "invalid_grant" {
		t.Fatalf("replayed refresh token: %d %s", status, tr.Error)
	}
	wantUnauthorized(t, h, second.AccessToken, "access token after refresh token reuse")
	if status, tr := refresh(second.RefreshToken); status != http.StatusBadRequest || tr.Error != "invalid_grant" {
		t.Fatalf("refresh token after reuse detection: %d %s", status, tr.Error)
	}

	// Another client cannot redeem this client's refresh token.
	other, otherRedirect := h.registerPublic()
	verifier, challenge = pkcePair()
	third := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
	_ = otherRedirect
	if status, tr := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {third.RefreshToken}, "client_id": {other}}, "", ""); status == http.StatusOK {
		t.Fatalf("another client redeemed the refresh token: %v", tr)
	}
}

func TestPKCERequired(t *testing.T) {
	h := newHarness(t)
	clientID := h.publicCIMDClient("/client.json", "http://127.0.0.1/callback")
	redirect := "http://127.0.0.1:9999/callback"
	verifier, challenge := pkcePair()

	cases := map[string]url.Values{}
	missing := h.authorizeParams(clientID, redirect, challenge)
	missing.Del("code_challenge")
	missing.Del("code_challenge_method")
	cases["no code_challenge"] = missing
	plain := h.authorizeParams(clientID, redirect, verifier)
	plain.Set("code_challenge_method", "plain")
	cases["plain method"] = plain
	short := h.authorizeParams(clientID, redirect, "abc")
	cases["malformed challenge"] = short

	for name, params := range cases {
		t.Run(name, func(t *testing.T) {
			resp := h.get(h.browser(), h.srv.URL+authorizePath+"?"+params.Encode())
			body := readBody(t, resp)
			if resp.StatusCode < 400 || !strings.Contains(body, "invalid_request") {
				t.Fatalf("status %d, body %s", resp.StatusCode, body)
			}
		})
	}

	// A code obtained with PKCE cannot be redeemed without the verifier, or with the wrong one.
	code := h.authorize(clientID, redirect, challenge)
	for name, v := range map[string]string{"no verifier": "", "wrong verifier": randomToken(48)} {
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID}, "redirect_uri": {redirect}}
		if v != "" {
			form.Set("code_verifier", v)
		}
		if status, tr := h.token(form, "", ""); status == http.StatusOK {
			t.Errorf("%s: token issued: %v", name, tr)
		}
	}
}

func TestResourceBinding(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	_, challenge := pkcePair()

	params := h.authorizeParams(clientID, redirect, challenge)
	params.Set("resource", "https://elsewhere.example.org/mcp")
	resp := h.get(h.browser(), h.srv.URL+authorizePath+"?"+params.Encode())
	if body := readBody(t, resp); resp.StatusCode < 400 || !strings.Contains(body, "invalid_target") {
		t.Errorf("foreign resource at authorize: %d %s", resp.StatusCode, body)
	}

	// A client that names no resource still gets a token bound to /mcp.
	params = h.authorizeParams(clientID, redirect, challenge)
	params.Del("resource")
	verifier, challenge := pkcePair()
	params.Set("code_challenge", challenge)
	b := h.browser()
	back := h.approve(b, h.toConsent(b, h.srv.URL+authorizePath+"?"+params.Encode()))
	status, tr := h.token(url.Values{
		"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")}, "code_verifier": {verifier},
		"client_id": {clientID}, "redirect_uri": {redirect},
	}, "", "")
	if status != http.StatusOK {
		t.Fatalf("token without resource: %d %s %s", status, tr.Error, tr.Description)
	}
	if resp, _ := h.callMCP(tr.AccessToken); resp.StatusCode != http.StatusOK {
		t.Errorf("token issued without a resource indicator refused: %d", resp.StatusCode)
	}

	// A token for another audience is refused, even one this server's own keys produced.
	wantUnauthorized(t, h, h.mint(clientID, "https://elsewhere.example.org/mcp", []string{ScopeRead}, []string{"osg-staff"}, time.Now().Add(time.Hour)), "token for another resource")
}

func TestTokenValidation(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	tr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
	resource := h.srv.URL + "/mcp"

	t.Run("expired", func(t *testing.T) {
		wantUnauthorized(t, h, h.mint(clientID, resource, []string{ScopeRead}, []string{"osg-staff"}, time.Now().Add(-time.Minute)), "expired token")
	})
	t.Run("forged signature", func(t *testing.T) {
		// Same well-formed prefix and key part, signature part altered.
		i := strings.LastIndex(tr.AccessToken, ".")
		sig := []byte(tr.AccessToken[i+1:])
		if sig[0] == 'A' {
			sig[0] = 'B'
		} else {
			sig[0] = 'A'
		}
		wantUnauthorized(t, h, tr.AccessToken[:i+1]+string(sig), "token with an altered signature")
	})
	t.Run("forged token", func(t *testing.T) {
		wantUnauthorized(t, h, "osginv_at_"+randomToken(32)+"."+randomToken(32), "well-formed token never issued")
		wantUnauthorized(t, h, "garbage", "garbage token")
	})
	t.Run("other server's secret", func(t *testing.T) {
		// A token produced with another secret for the same resource and stored in this database:
		// its HMAC does not verify, so it must resolve to nobody.
		other := newHarness(t)
		otherClient, _ := other.registerPublic()
		forged := other.mint(otherClient, resource, []string{ScopeRead}, []string{"osg-staff"}, time.Now().Add(time.Hour))
		wantUnauthorized(t, h, forged, "token signed with another secret")
	})
	t.Run("refresh token as bearer", func(t *testing.T) {
		wantUnauthorized(t, h, tr.RefreshToken, "refresh token presented as an access token")
	})
	t.Run("insufficient scope", func(t *testing.T) {
		resp, body := h.callMCP(h.mint(clientID, resource, []string{scopeOfflineAccess}, []string{"osg-staff"}, time.Now().Add(time.Hour)))
		if resp.StatusCode != http.StatusForbidden || body["error"] != "insufficient_scope" {
			t.Fatalf("status %d %v, want 403 insufficient_scope", resp.StatusCode, body)
		}
		if ch := resp.Header.Get("WWW-Authenticate"); !strings.Contains(ch, `error="insufficient_scope"`) || !strings.Contains(ch, `scope="inventory:read"`) {
			t.Errorf("challenge %q", ch)
		}
	})
	t.Run("not bearer scheme", func(t *testing.T) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, h.srv.URL+"/mcp", http.NoBody)
		req.Header.Set("Authorization", "Basic "+tr.AccessToken)
		resp := h.send(h.api, req)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status %d", resp.StatusCode)
		}
	})
	t.Run("still valid", func(t *testing.T) {
		if resp, _ := h.callMCP(tr.AccessToken); resp.StatusCode != http.StatusOK {
			t.Fatalf("the genuine token stopped working: %d", resp.StatusCode)
		}
	})
}

func TestRevocation(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	revoke := func(token, hint string) {
		t.Helper()
		form := url.Values{"token": {token}, "client_id": {clientID}}
		if hint != "" {
			form.Set("token_type_hint", hint)
		}
		resp := h.postForm(h.api, h.srv.URL+revokePath, form)
		if body := readBody(t, resp); resp.StatusCode != http.StatusOK {
			t.Fatalf("revoke: %d %s", resp.StatusCode, body)
		}
	}

	verifier, challenge := pkcePair()
	tr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
	revoke(tr.AccessToken, "access_token")
	wantUnauthorized(t, h, tr.AccessToken, "revoked access token")

	verifier, challenge = pkcePair()
	tr = h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
	revoke(tr.RefreshToken, "refresh_token")
	if status, out := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tr.RefreshToken}, "client_id": {clientID}}, "", ""); status != http.StatusBadRequest || out.Error != "invalid_grant" {
		t.Fatalf("revoked refresh token: %d %s", status, out.Error)
	}
	wantUnauthorized(t, h, tr.AccessToken, "access token of a revoked grant")
}

func TestRestartPersistence(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	cimdID := h.publicCIMDClient("/client.json", "http://127.0.0.1/callback")
	verifier, challenge := pkcePair()
	dcr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
	verifier, challenge = pkcePair()
	cimdTok := h.exchange(cimdID, h.authorize(cimdID, "http://127.0.0.1:7777/callback", challenge), verifier, "http://127.0.0.1:7777/callback")

	if err := h.p.Close(); err != nil {
		t.Fatal(err)
	}
	h.start()

	for name, tok := range map[string]tokenResponse{"dcr": dcr, "cimd": cimdTok} {
		if resp, body := h.callMCP(tok.AccessToken); resp.StatusCode != http.StatusOK {
			t.Errorf("%s access token after restart: %d %v", name, resp.StatusCode, body)
		}
	}
	status, tr := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {dcr.RefreshToken}, "client_id": {clientID}}, "", "")
	if status != http.StatusOK {
		t.Fatalf("refresh after restart: %d %s %s", status, tr.Error, tr.Description)
	}
	status, tr = h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {cimdTok.RefreshToken}, "client_id": {cimdID}}, "", "")
	if status != http.StatusOK {
		t.Fatalf("CIMD refresh after restart: %d %s %s", status, tr.Error, tr.Description)
	}
}

func TestGroupRemovalEndsGrants(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	tr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)

	if err := h.p.Close(); err != nil {
		t.Fatal(err)
	}
	h.cfg.AllowedGroups = []string{"osg-admins"}
	h.start()

	wantUnauthorized(t, h, tr.AccessToken, "access token of a user whose group was removed")
	if status, out := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tr.RefreshToken}, "client_id": {clientID}}, "", ""); status != http.StatusBadRequest || out.Error != "invalid_grant" {
		t.Fatalf("refresh for a removed group: %d %s", status, out.Error)
	}
	// Putting the group back does not resurrect the revoked grant.
	if err := h.p.Close(); err != nil {
		t.Fatal(err)
	}
	h.cfg.AllowedGroups = []string{"osg-staff"}
	h.start()
	if status, _ := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tr.RefreshToken}, "client_id": {clientID}}, "", ""); status == http.StatusOK {
		t.Fatal("a grant revoked for its groups came back")
	}
}

// Concurrent redemptions of one refresh token: exactly one succeeds, the rest are refused as reuse, and
// none fails with a server error (SQLite serializes the writers).
func TestConcurrentRefresh(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	tr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)

	const n = 8
	type result struct {
		status int
		err    string
	}
	results := make(chan result, n)
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tr.RefreshToken}, "client_id": {clientID}}
	for range n {
		go func() {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.srv.URL+tokenPath, strings.NewReader(form.Encode()))
			if err != nil {
				results <- result{0, err.Error()}
				return
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp, err := h.api.Do(req)
			if err != nil {
				results <- result{0, err.Error()}
				return
			}
			_ = resp.Body.Close()
			results <- result{resp.StatusCode, ""}
		}()
	}
	ok := 0
	for range n {
		r := <-results
		switch r.status {
		case http.StatusOK:
			ok++
		case http.StatusBadRequest:
		default:
			t.Errorf("concurrent refresh: status %d %s", r.status, r.err)
		}
	}
	if ok != 1 {
		t.Errorf("%d concurrent redemptions of one refresh token succeeded, want 1", ok)
	}
}
