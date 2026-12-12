package auth

import (
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/server"
)

// testClock is real time plus an offset the test advances.
type testClock struct{ offset atomic.Int64 }

func (c *testClock) now() time.Time          { return time.Now().Add(time.Duration(c.offset.Load())) }
func (c *testClock) advance(d time.Duration) { c.offset.Add(int64(d)) }
func withClock(c *testClock) harnessOption   { return func(cfg *Config) { cfg.now = c.now } }

// serveInventory puts the inventory's own HTTP server in front of the harness, with h's Provider as its
// authenticator and web login, and an MCP endpoint that echoes the caller. The inventory database does
// not exist, so a signed-in API request answers 503.
func (h *harness) serveInventory() {
	h.t.Helper()
	reader := db.NewReader(filepath.Join(h.t.TempDir(), "inventory.db"))
	h.t.Cleanup(func() { _ = reader.Close() })
	web := fstest.MapFS{
		"index.html":  {Data: []byte("<html><body>inventory home</body></html>")},
		"status.html": {Data: []byte("<html><body>inventory status</body></html>")},
	}
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := IdentityFrom(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{"sub": id.Subject, "client_id": id.ClientID})
	})
	opts := server.Options{DB: reader, Web: web, Auth: h.p, MCP: echo, Logger: testLogger()}
	if h.cfg.WebLogin {
		opts.Login = h.p
	}
	h.handler.set(server.New(opts).Handler())
}

// sessionCookieFrom returns the session cookie a response sets, or nil.
func sessionCookieFrom(t *testing.T, p page) *http.Cookie {
	t.Helper()
	for _, line := range p.Header.Values("Set-Cookie") {
		c, err := http.ParseSetCookie(line)
		if err != nil {
			t.Fatalf("Set-Cookie %q: %v", line, err)
		}
		if c.Name == sessionCookie {
			return c
		}
	}
	return nil
}

// webLogin signs browser b in through /auth/login?next=next and returns the callback's response.
func (h *harness) webLogin(b *http.Client, next string) page {
	h.t.Helper()
	resp := h.get(b, h.srv.URL+webLoginPath+"?next="+url.QueryEscape(next))
	up := location(h.t, resp)
	if !strings.HasPrefix(up.String(), h.idp.srv.URL+"/authorize") {
		h.t.Fatalf("/auth/login redirected to %s, not the upstream provider", up)
	}
	if want := h.srv.URL + h.cfg.callback(); up.Query().Get("redirect_uri") != want {
		h.t.Fatalf("redirect_uri %q, want the one callback %s", up.Query().Get("redirect_uri"), want)
	}
	cb := location(h.t, h.get(b, up.String()))
	return h.get(b, cb.String())
}

// signedIn returns a browser signed in to the web UI, and its session cookie.
func (h *harness) signedIn() (*http.Client, *http.Cookie) {
	h.t.Helper()
	b := h.browser()
	resp := h.webLogin(b, "/")
	c := sessionCookieFrom(h.t, resp)
	if resp.StatusCode != http.StatusFound || c == nil {
		h.t.Fatalf("web login: %d %v %s", resp.StatusCode, resp.Header, resp.Body)
	}
	return b, c
}

// withSession gets u with only the given session cookie value.
func (h *harness) withSession(u, value string) page {
	h.t.Helper()
	req, err := http.NewRequestWithContext(h.t.Context(), http.MethodGet, u, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Cookie", sessionCookie+"="+value)
	return h.send(h.api, req)
}

// refusedByGate reports whether p is the web login gate's answer to a request without a session.
func refusedByGate(p page) bool {
	return (p.StatusCode == http.StatusFound && strings.HasPrefix(p.Header.Get("Location"), webLoginPath+"?")) ||
		(p.StatusCode == http.StatusUnauthorized && strings.Contains(p.Body, "sign in required"))
}

func TestWebLogin(t *testing.T) {
	h := newHarness(t)
	h.serveInventory()
	b := h.browser()

	// Not signed in: the page sends the browser to sign in, the API answers 401.
	resp := h.get(b, h.srv.URL+"/status?q=tomcat%3C9")
	if loc := location(t, resp); loc.Path != webLoginPath || loc.Query().Get("next") != "/status?q=tomcat%3C9" {
		t.Fatalf("unauthenticated page redirected to %s", loc)
	}
	if resp := h.get(b, h.srv.URL+"/api/status"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated API: %d", resp.StatusCode)
	}

	resp = h.webLogin(b, "/status?q=tomcat%3C9")
	if loc := location(t, resp); loc.String() != "/status?q=tomcat%3C9" {
		t.Errorf("after sign-in, redirected to %s", loc)
	}
	c := sessionCookieFrom(t, resp)
	if c == nil {
		t.Fatalf("no session cookie: %v", resp.Header)
	}
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" ||
		c.MaxAge != int(DefaultSessionLifetime.Seconds()) || !strings.HasPrefix(c.Name, "__Host-") || len(c.Value) != 43 {
		t.Errorf("session cookie %+v", c)
	}
	var idHash, identity string
	var created, expires int64
	if err := h.p.db.QueryRowContext(t.Context(), `SELECT id_hash, identity_json, created_at, expires_at FROM web_sessions`).
		Scan(&idHash, &identity, &created, &expires); err != nil {
		t.Fatal(err)
	}
	if idHash != sha256Hex(c.Value) || strings.Contains(identity, c.Value) || expires-created != int64(DefaultSessionLifetime.Seconds()) {
		t.Errorf("stored session %s %s %d..%d", idHash, identity, created, expires)
	}
	if !strings.Contains(identity, "osg-staff") || !strings.Contains(identity, "alice-sub") {
		t.Errorf("stored identity %s", identity)
	}
	if n := h.countRows("consent_requests"); n != 0 {
		t.Errorf("a web login created %d consent requests", n)
	}

	if resp := h.get(b, h.srv.URL+"/status"); resp.StatusCode != http.StatusOK || !strings.Contains(resp.Body, "inventory status") {
		t.Errorf("signed-in page: %d %s", resp.StatusCode, resp.Body)
	}
	if resp := h.get(b, h.srv.URL+"/api/status"); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("signed-in API: %d %s", resp.StatusCode, resp.Body)
	}
	var who map[string]string
	resp = h.get(b, h.srv.URL+"/api/whoami")
	if err := json.Unmarshal([]byte(resp.Body), &who); err != nil || who["username"] != "alice@example.org" {
		t.Errorf("whoami: %d %s", resp.StatusCode, resp.Body)
	}

	// Signing in again replaces the session: a new ID, and the old one stops working.
	resp = h.webLogin(b, "/")
	c2 := sessionCookieFrom(t, resp)
	if c2 == nil || c2.Value == c.Value {
		t.Fatalf("second sign-in kept the session ID")
	}
	if resp := h.withSession(h.srv.URL+"/api/status", c.Value); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("replaced session still works: %d", resp.StatusCode)
	}
	if n := h.countRows("web_sessions"); n != 1 {
		t.Errorf("%d sessions after signing in again, want 1", n)
	}
}

// The web login uses the same upstream client and redirect URL as MCP authorization, and the MCP
// flow works through the inventory's server with web login on.
func TestMCPFlowWithWebLogin(t *testing.T) {
	h := newHarness(t)
	h.serveInventory()
	clientID, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	tr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
	resp, body := h.callMCP(tr.AccessToken)
	if resp.StatusCode != http.StatusOK || body["sub"] != "alice-sub" {
		t.Fatalf("/mcp through the server: %d %v", resp.StatusCode, body)
	}
	if n := h.countRows("web_sessions"); n != 0 {
		t.Errorf("an MCP authorization created %d web sessions", n)
	}

	// Every endpoint of the provider answers for itself, without a session.
	for _, rt := range h.p.routes() {
		method, path, ok := strings.Cut(rt.pattern, " ")
		if !ok {
			method, path = http.MethodGet, rt.pattern
		}
		req, err := http.NewRequestWithContext(t.Context(), method, h.srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if p := h.send(h.api, req); refusedByGate(p) {
			t.Errorf("%s: refused by the web login gate: %d", rt.pattern, p.StatusCode)
		}
	}
}

func TestWebLoginDenied(t *testing.T) {
	h := newHarness(t)
	h.serveInventory()
	for name, u := range map[string]fakeUser{
		"other group": {Sub: "mallory", Email: "mallory@example.org", Groups: []string{"some-other-group"}},
		"no groups":   {Sub: "nobody", Email: "nobody@example.org"},
	} {
		h.idp.setUser(u)
		resp := h.webLogin(h.browser(), "/")
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(resp.Body, "Access denied") {
			t.Errorf("%s: %d %s", name, resp.StatusCode, resp.Body)
		}
		if c := sessionCookieFrom(t, resp); c != nil || resp.Header.Get("Location") != "" {
			t.Errorf("%s: denied user got a session cookie or a redirect", name)
		}
		if strings.Contains(resp.Body, "osg-staff") {
			t.Errorf("%s: the denial page discloses the allowed groups", name)
		}
	}
	if n := h.countRows("web_sessions"); n != 0 {
		t.Errorf("%d web sessions after denials", n)
	}
}

// The kind of a login is fixed when it starts: an MCP authorization's callback never yields a web
// session, a web login's never yields a consent page, and a pending login whose recorded kind does not
// match what it carries is refused.
func TestLoginKindsDoNotCross(t *testing.T) {
	h := newHarness(t)
	h.serveInventory()
	clientID, redirect := h.registerPublic()

	b := h.browser()
	resp := h.startLogin(b, clientID, redirect)
	if loc := location(t, resp); loc.Path != consentPath {
		t.Fatalf("MCP callback went to %s", loc)
	}
	if c := sessionCookieFrom(t, resp); c != nil {
		t.Fatal("an MCP authorization set a web session cookie")
	}
	if resp := h.get(b, h.srv.URL+"/api/status"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("after an MCP authorization the browser reads the API: %d", resp.StatusCode)
	}

	resp = h.webLogin(h.browser(), "/")
	if loc := location(t, resp); loc.Path == consentPath || sessionCookieFrom(t, resp) == nil {
		t.Fatalf("web callback went to %s", loc)
	}

	// Pending logins whose kind was changed after they started (not possible through any endpoint) are
	// refused at the callback.
	for name, tc := range map[string]struct {
		start func(*http.Client) *url.URL
		kind  string
	}{
		"mcp login as web": {func(b *http.Client) *url.URL {
			_, challenge := pkcePair()
			return location(t, h.get(b, h.srv.URL+authorizePath+"?"+h.authorizeParams(clientID, redirect, challenge).Encode()))
		}, loginWeb},
		"web login as mcp": {func(b *http.Client) *url.URL {
			return location(t, h.get(b, h.srv.URL+webLoginPath+"?next=%2F"))
		}, loginMCP},
		"unknown kind": {func(b *http.Client) *url.URL {
			return location(t, h.get(b, h.srv.URL+webLoginPath))
		}, "admin"},
	} {
		t.Run(name, func(t *testing.T) {
			b := h.browser()
			up := tc.start(b)
			if _, err := h.p.db.ExecContext(t.Context(), `UPDATE upstream_logins SET kind = ? WHERE state_hash = ?`,
				tc.kind, sha256Hex(up.Query().Get("state"))); err != nil {
				t.Fatal(err)
			}
			resp := h.get(b, location(t, h.get(b, up.String())).String())
			if resp.StatusCode != http.StatusBadRequest || sessionCookieFrom(t, resp) != nil || resp.Header.Get("Location") != "" {
				t.Errorf("%d %v %s", resp.StatusCode, resp.Header, resp.Body)
			}
		})
	}
	if n := h.countRows("web_sessions"); n != 1 {
		t.Errorf("%d web sessions, want the one real web login", n)
	}
	if n := h.countRows("consent_requests"); n != 1 {
		t.Errorf("%d consent requests, want the one real MCP authorization", n)
	}
}

// A web login's state is bound to the browser that started it, as an MCP authorization's is.
func TestWebLoginBoundToBrowser(t *testing.T) {
	h := newHarness(t)
	h.serveInventory()
	up := location(t, h.get(h.browser(), h.srv.URL+webLoginPath))
	cb := location(t, h.get(h.browser(), up.String()))
	other := h.browser()
	resp := h.get(other, cb.String())
	if resp.StatusCode != http.StatusBadRequest || sessionCookieFrom(t, resp) != nil {
		t.Errorf("callback in another browser: %d %v", resp.StatusCode, resp.Header)
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"":                              "/",
		"/":                             "/",
		"/status":                       "/status",
		"/status?q=tomcat%3C9&x=1":      "/status?q=tomcat%3C9&x=1",
		"/changes/":                     "/changes/",
		"https://evil.example/":         "/",
		"http:/evil.example":            "/",
		"//evil.example/x":              "/",
		"///evil.example":               "/",
		"/\\evil.example":               "/",
		"\\\\evil.example":              "/",
		"/\t/evil.example":              "/",
		"/x\r\nSet-Cookie: a=b":         "/",
		"/x\x00":                        "/",
		"/café":                         "/",
		"javascript:alert(1)":           "/",
		"status":                        "/",
		"/auth/login?next=/":            "/",
		"/auth/logout":                  "/",
		"/mcp/oauth2/authorize?x=1":     "/",
		"/" + strings.Repeat("a", 3000): "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

// next survives the whole sign-in only when it is a path on this site.
func TestWebLoginOpenRedirect(t *testing.T) {
	h := newHarness(t)
	h.serveInventory()
	for next, want := range map[string]string{
		"/eol?days=30":            "/eol?days=30",
		"https://evil.example/":   "/",
		"//evil.example":          "/",
		"/\\evil.example":         "/",
		"/%0d%0aLocation:%20x":    "/%0d%0aLocation:%20x",
		"/\r\nLocation: http://x": "/",
	} {
		resp := h.webLogin(h.browser(), next)
		if got := resp.Header.Get("Location"); got != want {
			t.Errorf("next %q: redirected to %q, want %q", next, got, want)
		}
	}
}

func TestWebSessionExpires(t *testing.T) {
	clock := &testClock{}
	h := newHarness(t, withClock(clock), func(cfg *Config) { cfg.SessionLifetime = 2 * time.Hour })
	h.serveInventory()
	b, c := h.signedIn()
	if c.MaxAge != int((2 * time.Hour).Seconds()) {
		t.Errorf("cookie Max-Age %d", c.MaxAge)
	}
	clock.advance(2*time.Hour - time.Minute)
	if resp := h.get(b, h.srv.URL+"/api/status"); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("session before expiry: %d", resp.StatusCode)
	}
	clock.advance(time.Minute)
	if resp := h.get(b, h.srv.URL+"/api/status"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expired session, API: %d", resp.StatusCode)
	}
	if resp := h.get(b, h.srv.URL+"/"); !refusedByGate(resp) {
		t.Errorf("expired session, page: %d", resp.StatusCode)
	}
	if err := h.p.store.sweep(t.Context(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if n := h.countRows("web_sessions"); n != 0 {
		t.Errorf("%d web sessions after the sweep", n)
	}
}

// Narrowing the access policy ends existing sessions.
func TestWebSessionPolicyRechecked(t *testing.T) {
	h := newHarness(t)
	h.serveInventory()
	_, c := h.signedIn()
	h.cfg.AllowedGroups = []string{"osg-admins"}
	h.start()
	h.serveInventory()
	if resp := h.withSession(h.srv.URL+"/api/status", c.Value); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("session of a user no longer allowed: %d", resp.StatusCode)
	}
}

func TestWebLogout(t *testing.T) {
	h := newHarness(t)
	h.serveInventory()
	b, c := h.signedIn()
	logout := func(hdr ...string) page {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.srv.URL+webLogoutPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		return h.send(b, req)
	}

	if resp := h.get(b, h.srv.URL+webLogoutPath); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET logout: %d", resp.StatusCode)
	}
	for name, hdr := range map[string][]string{
		"no origin":          nil,
		"other origin":       {"Origin", "https://evil.example"},
		"null origin":        {"Origin", "null"},
		"cross-site fetch":   {"Sec-Fetch-Site", "cross-site"},
		"origin with a path": {"Origin", h.srv.URL + "/"},
	} {
		if resp := logout(hdr...); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
	if resp := h.withSession(h.srv.URL+"/api/status", c.Value); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("a refused sign-out ended the session: %d", resp.StatusCode)
	}

	resp := logout("Origin", h.srv.URL)
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Body, "Signed out") {
		t.Fatalf("logout: %d %s", resp.StatusCode, resp.Body)
	}
	if cleared := sessionCookieFrom(t, resp); cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" || !cleared.Secure {
		t.Errorf("logout cookie %+v", cleared)
	}
	if n := h.countRows("web_sessions"); n != 0 {
		t.Errorf("%d web sessions after logout", n)
	}
	// The old cookie value, replayed, no longer works.
	if resp := h.withSession(h.srv.URL+"/api/status", c.Value); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("session after logout: %d", resp.StatusCode)
	}

	// A browser that sends Sec-Fetch-Site but no Origin may sign out too.
	b, c = h.signedIn()
	if resp := logout("Sec-Fetch-Site", "same-origin"); resp.StatusCode != http.StatusOK {
		t.Errorf("logout with Sec-Fetch-Site: %d", resp.StatusCode)
	}
	if resp := h.withSession(h.srv.URL+"/", c.Value); !refusedByGate(resp) {
		t.Errorf("session after logout: %d", resp.StatusCode)
	}
}

// Web sessions and MCP access tokens are separate credentials.
func TestWebSessionAndBearerTokensAreSeparate(t *testing.T) {
	h := newHarness(t)
	h.serveInventory()
	_, c := h.signedIn()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.srv.URL+"/mcp", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", sessionCookie+"="+c.Value)
	if resp := h.send(h.api, req); resp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Bearer") {
		t.Errorf("/mcp with a session cookie: %d %v", resp.StatusCode, resp.Header)
	}

	clientID, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	tr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
	for _, path := range []string{"/api/status", "/api/inventory", "/export", "/", "/status", "/api/whoami"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, h.srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tr.AccessToken)
		if resp := h.send(h.api, req); !refusedByGate(resp) {
			t.Errorf("%s with a bearer token: %d", path, resp.StatusCode)
		}
	}
	// A bearer token in the session cookie is not a session either.
	if resp := h.withSession(h.srv.URL+"/api/status", tr.AccessToken); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("access token as the session cookie: %d", resp.StatusCode)
	}
}

func TestWebLoginOff(t *testing.T) {
	h := newHarness(t, func(cfg *Config) { cfg.WebLogin = false })
	h.serveInventory()
	for _, p := range h.p.PublicPaths() {
		if strings.HasPrefix(p, "/auth/") {
			t.Errorf("public path %s with web login off", p)
		}
	}
	if resp := h.get(h.browser(), h.srv.URL+webLoginPath); resp.StatusCode != http.StatusNotFound {
		t.Errorf("/auth/login with web login off: %d", resp.StatusCode)
	}
	// Without web login the server leaves the UI and API open (a proxy is expected in front).
	if resp := h.get(h.browser(), h.srv.URL+"/api/status"); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("/api/status with web login off: %d", resp.StatusCode)
	}
	// A web login left pending from when it was on cannot be completed.
	_, err := h.p.db.ExecContext(t.Context(), `INSERT INTO upstream_logins (state_hash, kind, binding_hash, nonce, pkce_verifier, authorize_query, expires_at)
		VALUES (?, 'web', '', '', '', '', ?)`, sha256Hex("pending"), time.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if resp := h.get(h.browser(), h.srv.URL+callbackPath+"?state=pending&code=x"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("pending web login with web login off: %d", resp.StatusCode)
	}
	// MCP still works.
	clientID, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	tr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
	if resp, _ := h.callMCP(tr.AccessToken); resp.StatusCode != http.StatusOK {
		t.Errorf("/mcp with web login off: %d", resp.StatusCode)
	}
}

func TestWebLoginConfig(t *testing.T) {
	dir := t.TempDir()
	base := map[string]string{
		"PUBLIC_URL":           "https://inventory.example.org",
		"OIDC_CLIENT_ID":       "cid",
		"OIDC_CLIENT_SECRET":   "csecret",
		"OIDC_ALLOWED_GROUPS":  "a",
		"AUTH_KEK_FILE":        writeKEK(t, dir, "kek"),
		"AUTH_TRUSTED_PROXIES": "none",
	}
	load := func(over map[string]string) (Config, error) {
		env := map[string]string{}
		for k, v := range base {
			env[k] = v
		}
		for k, v := range over {
			env[k] = v
		}
		return LoadConfig(func(k string) string { return env[k] })
	}
	for name, tc := range map[string]struct {
		env     map[string]string
		web     bool
		session time.Duration
	}{
		"defaults":    {nil, true, 24 * time.Hour},
		"off":         {map[string]string{"WEB_LOGIN": "false"}, false, 24 * time.Hour},
		"off as 0":    {map[string]string{"WEB_LOGIN": "0"}, false, 24 * time.Hour},
		"on":          {map[string]string{"WEB_LOGIN": "TRUE"}, true, 24 * time.Hour},
		"hours":       {map[string]string{"AUTH_SESSION_TTL": "8h"}, true, 8 * time.Hour},
		"days":        {map[string]string{"AUTH_SESSION_TTL": "7d"}, true, 7 * 24 * time.Hour},
		"blank is on": {map[string]string{"WEB_LOGIN": " "}, true, 24 * time.Hour},
	} {
		cfg, err := load(tc.env)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if cfg.CallbackPath != callbackPath {
			t.Errorf("%s: CallbackPath %q, want the default %q", name, cfg.CallbackPath, callbackPath)
		}
		if cfg.WebLogin != tc.web || cfg.SessionLifetime != tc.session {
			t.Errorf("%s: WebLogin %v SessionLifetime %v", name, cfg.WebLogin, cfg.SessionLifetime)
		}
	}
	for name, over := range map[string]map[string]string{
		"web login yes":      {"WEB_LOGIN": "yes"},
		"web login typo":     {"WEB_LOGIN": "flase"},
		"session zero":       {"AUTH_SESSION_TTL": "0"},
		"session negative":   {"AUTH_SESSION_TTL": "-1h"},
		"session words":      {"AUTH_SESSION_TTL": "a day"},
		"callback relative":  {"OIDC_CALLBACK_PATH": "oauth2/callback"},
		"callback root":      {"OIDC_CALLBACK_PATH": "/"},
		"callback unclean":   {"OIDC_CALLBACK_PATH": "/oauth2/../callback"},
		"callback slash":     {"OIDC_CALLBACK_PATH": "/oauth2/callback/"},
		"callback double":    {"OIDC_CALLBACK_PATH": "//evil.example/cb"},
		"callback query":     {"OIDC_CALLBACK_PATH": "/oauth2/callback?x=1"},
		"callback api":       {"OIDC_CALLBACK_PATH": "/api/callback"},
		"callback auth":      {"OIDC_CALLBACK_PATH": "/auth/login"},
		"callback mcp":       {"OIDC_CALLBACK_PATH": "/mcp/oauth2/token"},
		"callback healthz":   {"OIDC_CALLBACK_PATH": "/healthz"},
		"callback export":    {"OIDC_CALLBACK_PATH": "/export"},
		"callback next":      {"OIDC_CALLBACK_PATH": "/_next/cb"},
		"callback wellknown": {"OIDC_CALLBACK_PATH": "/.well-known/cb"},
	} {
		if _, err := load(over); err == nil {
			t.Errorf("%s: no error", name)
		} else if v := over["WEB_LOGIN"] + over["AUTH_SESSION_TTL"] + over["OIDC_CALLBACK_PATH"]; !strings.Contains(err.Error(), v) {
			t.Errorf("%s: error %q does not quote %q", name, err, v)
		}
	}

	for v, want := range map[string]bool{"": false, "true": true, "1": true, "false": false} {
		got, err := WebLoginRequested(func(k string) string { return map[string]string{"WEB_LOGIN": v}[k] })
		if err != nil || got != want {
			t.Errorf("WebLoginRequested(%q) = %v, %v", v, got, err)
		}
	}
	if _, err := WebLoginRequested(func(string) string { return "maybe" }); err == nil {
		t.Error("WebLoginRequested(maybe): no error")
	}
}

func TestPublicPaths(t *testing.T) {
	h := newHarness(t)
	got := h.p.PublicPaths()
	for _, want := range []string{
		wellKnownPRM, wellKnownPRMResource, wellKnownAS, authorizePath, tokenPath, registerPath, revokePath,
		callbackPath, consentPath, webLoginPath, webLogoutPath,
	} {
		found := false
		for _, p := range got {
			found = found || p == want
		}
		if !found {
			t.Errorf("PublicPaths lacks %s: %v", want, got)
		}
	}
	if len(got) != 11 {
		t.Errorf("PublicPaths has %d paths, want 11: %v", len(got), got)
	}
	for _, p := range got {
		if p == mcpPath || strings.HasSuffix(p, "/") || strings.Contains(p, "{") {
			t.Errorf("PublicPaths has a non-exact or MCP path %s", p)
		}
	}
}

// TestMovedCallback: with OIDC_CALLBACK_PATH=/oauth2/callback (no login proxy in front), both sign-ins
// come back there, it is public, and the default callback path is no longer served.
func TestMovedCallback(t *testing.T) {
	cfg, err := func() (Config, error) {
		env := map[string]string{
			"PUBLIC_URL": "https://inventory.example.org", "OIDC_CLIENT_ID": "cid", "OIDC_CLIENT_SECRET": "s",
			"OIDC_ALLOWED_GROUPS": "a", "AUTH_KEK_FILE": writeKEK(t, t.TempDir(), "kek"),
			"OIDC_CALLBACK_PATH": "/oauth2/callback", "AUTH_TRUSTED_PROXIES": "none",
		}
		return LoadConfig(func(k string) string { return env[k] })
	}()
	if err != nil || cfg.CallbackPath != "/oauth2/callback" {
		t.Fatalf("LoadConfig: %q, %v", cfg.CallbackPath, err)
	}

	h := newHarness(t, func(c *Config) { c.CallbackPath = "/oauth2/callback" })
	h.serveInventory()

	public := h.p.PublicPaths()
	if !slices.Contains(public, "/oauth2/callback") || slices.Contains(public, callbackPath) {
		t.Errorf("PublicPaths %v: want /oauth2/callback and not %s", public, callbackPath)
	}

	// Web sign-in: webLogin checks the redirect_uri sent upstream is the moved callback.
	_, c := h.signedIn()
	if resp := h.withSession(h.srv.URL+"/api/whoami", c.Value); resp.StatusCode != http.StatusOK {
		t.Errorf("whoami after sign-in through the moved callback: %d %s", resp.StatusCode, resp.Body)
	}

	// MCP sign-in through the same callback.
	clientID, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	tok := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
	if resp, _ := h.callMCP(tok.AccessToken); resp.StatusCode != http.StatusOK {
		t.Errorf("MCP call after sign-in through the moved callback: %d %s", resp.StatusCode, resp.Body)
	}

	// The default path is now an ordinary page: the gate sends an anonymous browser to sign in.
	if resp := h.get(h.browser(), h.srv.URL+callbackPath+"?state=x&code=y"); !refusedByGate(resp) {
		t.Errorf("old callback path without a session: %d %s", resp.StatusCode, resp.Body)
	}
}
