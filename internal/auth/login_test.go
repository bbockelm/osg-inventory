package auth

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// startLogin goes from the authorization request to the upstream provider's callback, returning the
// callback response.
func (h *harness) startLogin(b *http.Client, clientID, redirect string) page {
	h.t.Helper()
	_, challenge := pkcePair()
	resp := h.get(b, h.srv.URL+authorizePath+"?"+h.authorizeParams(clientID, redirect, challenge).Encode())
	cb := location(h.t, h.get(b, location(h.t, resp).String()))
	return h.get(b, cb.String())
}

func TestUserNotInGroup(t *testing.T) {
	h := newHarness(t)
	h.idp.setUser(fakeUser{Sub: "mallory", Email: "mallory@example.org", Groups: []string{"some-other-group"}})
	clientID, redirect := h.registerPublic()
	resp := h.startLogin(h.browser(), clientID, redirect)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "Access denied") {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		t.Fatalf("a denied user was redirected to %s", loc)
	}
	if strings.Contains(body, "osg-staff") {
		t.Error("the denial page discloses the allowed groups")
	}
	var n int
	if err := h.p.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM consent_requests`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("consent requests after denial: %d (%v)", n, err)
	}

	// No groups claim at all is a denial too.
	h.idp.setUser(fakeUser{Sub: "nobody", Email: "nobody@example.org"})
	if resp := h.startLogin(h.browser(), clientID, redirect); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("user without groups: status %d", resp.StatusCode)
	}
}

func TestGroupsFromUserinfo(t *testing.T) {
	h := newHarness(t)
	h.idp.setUser(fakeUser{Sub: "bob", Email: "bob@example.org", Groups: []string{"osg-admins"}, GroupsInUserinfo: true})
	clientID, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	tr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
	resp, body := h.callMCP(tr.AccessToken)
	if resp.StatusCode != http.StatusOK || body["sub"] != "bob" {
		t.Fatalf("%d %v", resp.StatusCode, body)
	}
}

func TestUpstreamIDTokenChecked(t *testing.T) {
	for name, tamper := range map[string]func(map[string]any){
		"nonce":    func(c map[string]any) { c["nonce"] = "not-the-nonce" },
		"audience": func(c map[string]any) { c["aud"] = "some-other-client" },
		"issuer":   func(c map[string]any) { c["iss"] = "https://evil.example.org" },
		"expired":  func(c map[string]any) { c["exp"] = int64(1) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.idp.mu.Lock()
			h.idp.tamper = tamper
			h.idp.mu.Unlock()
			clientID, redirect := h.registerPublic()
			resp := h.startLogin(h.browser(), clientID, redirect)
			if body := readBody(t, resp); resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
		})
	}
}

func TestUpstreamRefusal(t *testing.T) {
	h := newHarness(t)
	h.idp.mu.Lock()
	h.idp.refused = "access_denied"
	h.idp.mu.Unlock()
	clientID, redirect := h.registerPublic()
	resp := h.startLogin(h.browser(), clientID, redirect)
	if body := readBody(t, resp); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "access_denied") {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
}

func TestLoginBoundToBrowser(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	_, challenge := pkcePair()
	victim, attacker := h.browser(), h.browser()

	// The attacker starts an authorization and hands the upstream callback link to someone else.
	resp := h.get(attacker, h.srv.URL+authorizePath+"?"+h.authorizeParams(clientID, redirect, challenge).Encode())
	cb := location(t, h.get(attacker, location(t, resp).String()))
	resp = h.get(victim, cb.String())
	if body := readBody(t, resp); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "not started in this browser") {
		t.Fatalf("callback in another browser: %d %s", resp.StatusCode, body)
	}
	// The state was consumed: the attacker cannot finish either.
	if resp := h.get(attacker, cb.String()); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback replay: %d", resp.StatusCode)
	}
}

func TestConsentCSRF(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	_, challenge := pkcePair()
	b := h.browser()
	form := h.toConsent(b, h.srv.URL+authorizePath+"?"+h.authorizeParams(clientID, redirect, challenge).Encode())

	post := func(c *http.Client, f url.Values) page {
		t.Helper()
		return h.postForm(c, h.srv.URL+consentPath, f)
	}
	approve := func(f url.Values) url.Values {
		g := url.Values{}
		for k, v := range f {
			g[k] = v
		}
		g.Set("action", "approve")
		return g
	}

	// A forged form (no or wrong token) is refused and does not consume the request.
	bad := approve(form)
	bad.Set("csrf", strings.Repeat("0", 64))
	if resp := post(b, bad); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong csrf: %d %s", resp.StatusCode, readBody(t, resp))
	}
	bad.Del("csrf")
	if resp := post(b, bad); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing csrf: %d", resp.StatusCode)
	}
	// The genuine form posted from another browser (a cross-site form post carries the victim's form
	// values only if the attacker has them, but not the cookie) is refused.
	if resp := post(h.browser(), approve(form)); resp.StatusCode < 400 {
		t.Fatalf("consent from another browser: %d", resp.StatusCode)
	}
	// A GET cannot approve.
	q := approve(form)
	if resp := h.get(b, h.srv.URL+consentPath+"?"+q.Encode()); resp.StatusCode != http.StatusOK || resp.Header.Get("Location") != "" {
		t.Fatalf("GET with action=approve: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	// The real decision still works, once.
	back := h.approve(b, form)
	if back.Query().Get("code") == "" {
		t.Fatalf("no code in %s", back)
	}
	if resp := post(b, approve(form)); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("consent replay: %d", resp.StatusCode)
	}
}

func TestConsentDeny(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	_, challenge := pkcePair()
	b := h.browser()
	form := h.toConsent(b, h.srv.URL+authorizePath+"?"+h.authorizeParams(clientID, redirect, challenge).Encode())
	form.Set("action", "deny")
	resp := h.postForm(b, h.srv.URL+consentPath, form)
	body := resp.Body
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Location") != "" {
		t.Fatalf("deny: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if !strings.Contains(body, "error=access_denied") || strings.Contains(body, "code=") {
		t.Fatalf("deny page: %s", body)
	}
}

func TestConsentPageShowsClient(t *testing.T) {
	h := newHarness(t)
	clientID := h.publicCIMDClient("/named.json", "http://127.0.0.1/callback")
	_, challenge := pkcePair()
	b := h.browser()
	params := h.authorizeParams(clientID, "http://127.0.0.1:4444/callback", challenge)
	resp := h.get(b, h.srv.URL+authorizePath+"?"+params.Encode())
	cb := location(t, h.get(b, location(t, resp).String()))
	consent := location(t, h.get(b, cb.String()))
	resp = h.get(b, h.srv.URL+consent.RequestURI())
	body := readBody(t, resp)
	for _, want := range []string{"Test MCP Client", clientID, "http://127.0.0.1:4444/callback", "alice@example.org", "Read the inventory"} {
		if !strings.Contains(body, want) {
			t.Errorf("consent page lacks %q", want)
		}
	}
	for _, hdr := range []string{"Content-Security-Policy", "X-Frame-Options", "Referrer-Policy"} {
		if resp.Header.Get(hdr) == "" {
			t.Errorf("consent page lacks %s", hdr)
		}
	}
}

// A client that disappears mid-authorization (deleted registration, withdrawn metadata document) is
// re-checked at each step and the user is told, rather than the step failing obscurely.
func TestClientRemovedDuringAuthorization(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	_, challenge := pkcePair()
	b := h.browser()
	resp := h.get(b, h.srv.URL+authorizePath+"?"+h.authorizeParams(clientID, redirect, challenge).Encode())
	cb := location(t, h.get(b, location(t, resp).String()))
	if err := h.p.store.DeleteClient(t.Context(), clientID); err != nil {
		t.Fatal(err)
	}
	resp = h.get(b, cb.String())
	if resp.StatusCode < 400 || !strings.Contains(resp.Body, "invalid_client") {
		t.Fatalf("callback for a removed client: %d %s", resp.StatusCode, resp.Body)
	}

	clientID, redirect = h.registerPublic()
	form := h.toConsent(b, h.srv.URL+authorizePath+"?"+h.authorizeParams(clientID, redirect, challenge).Encode())
	if err := h.p.store.DeleteClient(t.Context(), clientID); err != nil {
		t.Fatal(err)
	}
	if resp := h.get(b, h.srv.URL+consentPath+"?consent="+url.QueryEscape(form.Get("consent"))); resp.StatusCode < 400 {
		t.Fatalf("consent page for a removed client: %d", resp.StatusCode)
	}
	form.Set("action", "approve")
	if resp := h.postForm(b, h.srv.URL+consentPath, form); resp.StatusCode < 400 || resp.Header.Get("Location") != "" {
		t.Fatalf("approval for a removed client: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}
