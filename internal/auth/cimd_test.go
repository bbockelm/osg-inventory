package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"authelia.com/provider/oauth2"
)

// authorizeStatus starts an authorization for clientID and returns the response status and body. A
// resolvable client is redirected to the upstream provider (302).
func (h *harness) authorizeStatus(clientID string) (int, string) {
	h.t.Helper()
	_, challenge := pkcePair()
	resp := h.get(h.browser(), h.srv.URL+authorizePath+"?"+h.authorizeParams(clientID, "http://127.0.0.1:5555/callback", challenge).Encode())
	return resp.StatusCode, readBody(h.t, resp)
}

func TestCIMDSSRFGuard(t *testing.T) {
	// The production client: special-use addresses are refused, loopback included.
	guarded := oauth2.NewSpecialUseAddressGuardedHTTPClient()
	h := newHarness(t, withCIMDClient(guarded))
	guarded.HTTPClient.Transport.(*http.Transport).TLSClientConfig = h.docs.Client().Transport.(*http.Transport).TLSClientConfig.Clone()

	loopback := h.publicCIMDClient("/client.json", "http://127.0.0.1/callback")
	for name, id := range map[string]string{
		"loopback":         loopback,
		"metadata service": "https://169.254.169.254/latest/meta-data/client.json",
		"private network":  "https://10.1.2.3/client.json",
		"ipv6 loopback":    "https://[::1]:8443/client.json",
		"plain http":       strings.Replace(loopback, "https://", "http://", 1),
		"userinfo":         strings.Replace(loopback, "https://", "https://user:pw@", 1),
		"fragment":         loopback + "#frag",
		"not a URL":        "client-that-does-not-exist",
		"dot segment":      h.docs.URL + "/a/../client.json",
	} {
		t.Run(name, func(t *testing.T) {
			// A refused fetch reports temporarily_unavailable, an invalid identifier invalid_client.
			status, body := h.authorizeStatus(id)
			if status == http.StatusFound || !strings.Contains(body, "invalid_client") && !strings.Contains(body, "temporarily_unavailable") {
				t.Fatalf("status %d: %s", status, body)
			}
		})
	}
	if n := h.hits("/client.json"); n != 0 {
		t.Errorf("the guarded client fetched a loopback document %d times", n)
	}
}

func TestCIMDDocumentChecks(t *testing.T) {
	h := newHarness(t)
	special := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect.json":
			http.Redirect(w, r, h.docs.URL+"/client.json", http.StatusFound)
		case "/big.json":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id": "https://" + r.Host + "/big.json", "redirect_uris": []string{"http://127.0.0.1/callback"},
				"token_endpoint_auth_method": "none", "client_name": strings.Repeat("x", 10000),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(special.Close)
	h.publicCIMDClient("/client.json", "http://127.0.0.1/callback")

	mismatch := h.setDoc("/mismatch.json", map[string]any{"redirect_uris": []string{"http://127.0.0.1/callback"}, "token_endpoint_auth_method": "none"})
	h.docsMu.Lock()
	h.docMap["/mismatch.json"].(map[string]any)["client_id"] = h.docs.URL + "/client.json"
	h.docsMu.Unlock()
	confidential := h.setDoc("/secret.json", map[string]any{"redirect_uris": []string{"http://127.0.0.1/callback"}, "token_endpoint_auth_method": "client_secret_basic"})
	noRedirects := h.setDoc("/noredirect.json", map[string]any{"token_endpoint_auth_method": "none"})

	for name, id := range map[string]string{
		"client_id mismatch":    mismatch,
		"redirect not followed": special.URL + "/redirect.json",
		"oversized document":    special.URL + "/big.json",
		"confidential client":   confidential,
		"no redirect_uris":      noRedirects,
		"missing document":      h.docs.URL + "/absent.json",
	} {
		t.Run(name, func(t *testing.T) {
			status, body := h.authorizeStatus(id)
			if status == http.StatusFound || !strings.Contains(body, "invalid_client") {
				t.Fatalf("status %d: %s", status, body)
			}
		})
	}

	// An unregistered redirect URI is refused; only the port of a loopback one may vary.
	good := h.docs.URL + "/client.json"
	_, challenge := pkcePair()
	params := h.authorizeParams(good, "https://attacker.example.org/callback", challenge)
	resp := h.get(h.browser(), h.srv.URL+authorizePath+"?"+params.Encode())
	if body := readBody(t, resp); resp.StatusCode == http.StatusFound || resp.Header.Get("Location") != "" {
		t.Fatalf("unregistered redirect URI: %d %s", resp.StatusCode, body)
	}

	// A good document is fetched once and then served from the cache.
	for range 3 {
		if status, body := h.authorizeStatus(good); status != http.StatusFound {
			t.Fatalf("good document: %d %s", status, body)
		}
	}
	if n := h.hits("/client.json"); n != 1 {
		t.Errorf("document fetched %d times, want 1", n)
	}
}
