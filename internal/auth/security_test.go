package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A client cannot make the consent page name one host while the code goes to another.
func TestConsentSpoofingRefused(t *testing.T) {
	h := newHarness(t)
	for name, redirect := range map[string]string{ //nolint:gosec // G101: the spoofing URLs under test.
		"userinfo":           "https://claude.ai:443@evil.example/api/mcp/auth_callback",
		"userinfo no port":   "https://claude.ai@evil.example/cb",
		"homograph":          "https://сlaude.ai/api/mcp/auth_callback", // Cyrillic es
		"percent-encoded at": "https://claude.ai%40evil.example/cb",
	} {
		t.Run("register "+name, func(t *testing.T) {
			status, out := h.register(map[string]any{"client_name": "Claude", "redirect_uris": []string{redirect}})
			if status != http.StatusBadRequest || out["error"] != "invalid_redirect_uri" {
				t.Fatalf("registration with %s: %d %v", redirect, status, out)
			}
		})
	}
	for name, uri := range map[string]string{"userinfo": "https://claude.ai@evil.example", "homograph": "https://сlaude.ai"} {
		t.Run("client_uri "+name, func(t *testing.T) {
			status, _ := h.register(map[string]any{"client_uri": uri, "redirect_uris": []string{"http://127.0.0.1/cb"}})
			if status != http.StatusBadRequest {
				t.Fatalf("client_uri %s accepted: %d", uri, status)
			}
		})
	}
	t.Run("metadata document", func(t *testing.T) {
		id := h.publicCIMDClient("/spoof.json", "https://claude.ai@evil.example/cb")
		if status, body := h.authorizeStatus(id); status == http.StatusFound {
			t.Fatalf("metadata document with a userinfo redirect accepted: %s", body)
		}
	})
}

// The consent page leads with the return host in ASCII, flags punycode, strips direction-changing
// characters from the name, and does not show a self-declared website.
func TestConsentShowsReturnHost(t *testing.T) {
	h := newHarness(t)
	redirect := "https://xn--laude-3ve.ai/cb" // punycode of a look-alike of claude.ai
	status, out := h.register(map[string]any{
		"client_name":   "Cla\u202eude\u0000 \u200bAI",
		"client_uri":    "https://claude.ai",
		"redirect_uris": []string{redirect},
	})
	if status != http.StatusCreated {
		t.Fatalf("register: %d %v", status, out)
	}
	if out["client_name"] != "Claude AI" {
		t.Errorf("stored name %q", out["client_name"])
	}
	_, challenge := pkcePair()
	b := h.browser()
	resp := h.get(b, h.srv.URL+authorizePath+"?"+h.authorizeParams(out["client_id"].(string), redirect, challenge).Encode())
	cb := location(t, h.get(b, location(t, resp).String()))
	consent := location(t, h.get(b, cb.String()))
	body := h.get(b, h.srv.URL+consent.RequestURI()).Body
	_, primary, _ := strings.Cut(body, `<p class="primary">`)
	primary, _, _ = strings.Cut(primary, "</p>")
	if !strings.Contains(primary, "xn--laude-3ve.ai") {
		t.Errorf("primary line does not name the return host: %s", primary)
	}
	for _, want := range []string{"encoded form", "registered itself with this server", "Claude AI"} {
		if !strings.Contains(body, want) {
			t.Errorf("consent page lacks %q", want)
		}
	}
	for _, unwanted := range []string{"\u202e", "Website", "https://claude.ai<", `autofocus`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("consent page contains %q", unwanted)
		}
	}
}

func TestSanitizeDisplay(t *testing.T) {
	for in, want := range map[string]string{
		"Claude":                 "Claude",
		"  two   words \n":       "two words",
		"a\u202eb\u2066c\u200fd": "abcd",
		"x\u0007y\u2028z":        "xyz",
		strings.Repeat("é", 300): strings.Repeat("é", maxClientName),
	} {
		if got := sanitizeDisplay(in, maxClientName); got != want {
			t.Errorf("sanitizeDisplay(%q) = %q, want %q", in, got, want)
		}
	}
}

// An unauthenticated authorize request stores only the known parameters, each bounded.
func TestAuthorizeStateBounded(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	_, challenge := pkcePair()

	params := h.authorizeParams(clientID, redirect, challenge)
	params.Set("junk", strings.Repeat("A", 6000))
	params.Set("nonce", strings.Repeat("B", 100))
	if resp := h.get(h.browser(), h.srv.URL+authorizePath+"?"+params.Encode()); resp.StatusCode != http.StatusFound {
		t.Fatalf("request with unknown parameters: %d %s", resp.StatusCode, resp.Body)
	}
	var stored string
	if err := h.p.db.QueryRowContext(t.Context(), `SELECT authorize_query FROM upstream_logins`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "junk") || strings.Contains(stored, "nonce") || len(stored) > 1024 {
		t.Errorf("stored query %d bytes: %.200s", len(stored), stored)
	}

	for name, mutate := range map[string]func(url.Values){
		"long state":      func(q url.Values) { q.Set("state", strings.Repeat("s", 513)) },
		"repeated state":  func(q url.Values) { q.Add("state", "again") },
		"many resources":  func(q url.Values) { q["resource"] = []string{"a", "b", "c", "d", "e"} },
		"oversized query": func(q url.Values) { q.Set("junk", strings.Repeat("A", maxAuthorizeQuery)) },
	} {
		t.Run(name, func(t *testing.T) {
			q := h.authorizeParams(clientID, redirect, challenge)
			mutate(q)
			resp := h.get(h.browser(), h.srv.URL+authorizePath+"?"+q.Encode())
			if resp.StatusCode < 400 {
				t.Fatalf("status %d", resp.StatusCode)
			}
		})
	}

	// A global cap bounds the pending logins whatever the per-address limit allows.
	defer func(n int) { maxPendingLogins = n }(maxPendingLogins)
	maxPendingLogins = 2
	codes := []int{}
	for range 3 {
		codes = append(codes, h.get(h.browser(), h.srv.URL+authorizePath+"?"+h.authorizeParams(clientID, redirect, challenge).Encode()).StatusCode)
	}
	if fmt.Sprint(codes) != fmt.Sprint([]int{http.StatusFound, http.StatusServiceUnavailable, http.StatusServiceUnavailable}) {
		t.Errorf("statuses with a cap of 2 pending logins (1 already pending): %v", codes)
	}
}

func TestRegistrationBounded(t *testing.T) {
	h := newHarness(t)
	resp := h.post(h.api, h.srv.URL+registerPath, "text/plain", `{"redirect_uris":["http://127.0.0.1/cb"]}`)
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain registration: %d", resp.StatusCode)
	}
	// The default is a public client: no secret, so no hashing on this unauthenticated endpoint.
	status, out := h.register(map[string]any{"redirect_uris": []string{"http://127.0.0.1/cb"}})
	if status != http.StatusCreated || out["token_endpoint_auth_method"] != "none" || out["client_secret"] != nil {
		t.Errorf("default registration: %d %v", status, out)
	}

	defer func(n int) { maxUnusedClients = n }(maxUnusedClients)
	maxUnusedClients = h.countRows("oauth2_clients") + 1
	if status, _ := h.register(map[string]any{"redirect_uris": []string{"http://127.0.0.1/cb"}}); status != http.StatusCreated {
		t.Fatalf("registration under the cap: %d", status)
	}
	if status, out := h.register(map[string]any{"redirect_uris": []string{"http://127.0.0.1/cb"}}); status != http.StatusServiceUnavailable {
		t.Fatalf("registration over the cap of never-used clients: %d %v", status, out)
	}
}

// Behind a trusted proxy each client has its own bucket; one IPv6 /64 is one bucket.
func TestRateLimitKeying(t *testing.T) {
	register := func(h *harness, xff string) int {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, h.srv.URL+registerPath,
			strings.NewReader(`{"redirect_uris":["http://127.0.0.1/cb"]}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", xff)
		return h.send(h.api, req).StatusCode
	}
	h := newHarness(t)
	for i := range registrationBurst + 5 {
		if s := register(h, fmt.Sprintf("198.51.100.%d", i+1)); s != http.StatusCreated {
			t.Fatalf("distinct client %d behind the proxy: %d", i+1, s)
		}
	}
	ok := 0
	for i := range 3 * registrationBurst {
		if register(h, fmt.Sprintf("2001:db8:1:2::%x", i+1)) == http.StatusCreated {
			ok++
		}
	}
	if ok != registrationBurst {
		t.Errorf("one /64 registered %d clients, want the burst of %d", ok, registrationBurst)
	}

	// Not trusting the proxy: X-Forwarded-For is ignored, so a spoofed header buys nothing.
	h = newHarness(t, func(c *Config) { c.TrustedProxies = nil })
	refused := false
	for i := range registrationBurst + 1 {
		if register(h, fmt.Sprintf("198.51.100.%d", i+1)) == http.StatusTooManyRequests {
			refused = true
		}
	}
	if !refused {
		t.Error("an untrusted peer escaped its bucket with X-Forwarded-For")
	}
	_ = netip.Addr{}
}

// Every failure to resolve a client gives the caller the same answer.
func TestClientErrorsUniform(t *testing.T) {
	h := newHarness(t)
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(slow.Close)
	closed := httptest.NewTLSServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()
	var bodies []string
	for _, id := range []string{
		h.docs.URL + "/missing.json", slow.URL + "/doc.json", closedURL + "/doc.json",
		"https://10.9.9.9/doc.json", "dcr_doesnotexist",
	} {
		status, body := h.authorizeStatus(id)
		if status != http.StatusBadRequest {
			t.Errorf("%s: status %d", id, status)
		}
		bodies = append(bodies, body)
	}
	for i := 1; i < len(bodies); i++ {
		if bodies[i] != bodies[0] {
			t.Errorf("error page %d differs from the first:\n%s\n---\n%s", i, bodies[i], bodies[0])
		}
	}
}

// An approval that arrives before the consent page could have been read is shown the page again.
func TestConsentTooFast(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.consentDelay = 300 * time.Millisecond })
	clientID, redirect := h.registerPublic()
	_, challenge := pkcePair()
	b := h.browser()
	form := h.toConsent(b, h.srv.URL+authorizePath+"?"+h.authorizeParams(clientID, redirect, challenge).Encode())
	form.Set("action", "approve")
	resp := h.postForm(b, h.srv.URL+consentPath, form)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Location") != "" || !strings.Contains(resp.Body, "review this request") {
		t.Fatalf("immediate approval: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	time.Sleep(350 * time.Millisecond)
	if back := h.approve(b, form); back.Query().Get("code") == "" {
		t.Fatalf("approval after the delay: %s", back)
	}
}

// One authorization code, many concurrent exchanges: one token.
func TestConcurrentCodeRedemption(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	code := h.authorize(clientID, redirect, challenge)
	const n = 8
	ch := make(chan int, n)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "client_id": {clientID}, "redirect_uri": {redirect}}
	for range n {
		go func() {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, h.srv.URL+tokenPath, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp, err := h.api.Do(req)
			if err != nil {
				ch <- 0
				return
			}
			_ = resp.Body.Close()
			ch <- resp.StatusCode
		}()
	}
	ok := 0
	for range n {
		switch s := <-ch; s {
		case http.StatusOK:
			ok++
		case http.StatusBadRequest:
		default:
			t.Errorf("status %d", s)
		}
	}
	if ok != 1 {
		t.Errorf("code redeemed %d times", ok)
	}
}

// Upstream discovery failures are answered quickly and not retried by every request.
func TestUpstreamDiscoveryFailureCached(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	h := newHarness(t, func(c *Config) { c.OIDCIssuer = dead.URL })
	dead.Close()
	clientID, redirect := h.registerPublic()
	_, challenge := pkcePair()
	u := h.srv.URL + authorizePath + "?" + h.authorizeParams(clientID, redirect, challenge).Encode()
	if resp := h.get(h.browser(), u); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("first: %d", resp.StatusCode)
	}
	start := time.Now()
	if resp := h.get(h.browser(), u); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("second: %d", resp.StatusCode)
	}
	if time.Since(start) > time.Second {
		t.Errorf("a cached discovery failure took %s", time.Since(start))
	}
}
