package auth

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// TestDiscovery follows what an MCP client does first: an unauthenticated request, the challenge, the
// protected resource metadata it names, then the authorization server metadata.
func TestDiscovery(t *testing.T) {
	h := newHarness(t)

	resp, _ := h.callMCP("")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /mcp: status %d, want 401", resp.StatusCode)
	}
	challenge := resp.Header.Get("WWW-Authenticate")
	wantMeta := h.srv.URL + "/.well-known/oauth-protected-resource/mcp"
	if !strings.HasPrefix(challenge, "Bearer ") || !strings.Contains(challenge, `resource_metadata="`+wantMeta+`"`) {
		t.Fatalf("challenge %q does not name %s", challenge, wantMeta)
	}
	if strings.Contains(challenge, "error=") {
		t.Errorf("challenge for a request without a token carries an error: %q", challenge)
	}

	for _, path := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"} {
		var prm map[string]any
		getJSON(t, h, path, &prm)
		if prm["resource"] != h.srv.URL+"/mcp" {
			t.Errorf("%s: resource %v, want %s/mcp", path, prm["resource"], h.srv.URL)
		}
		if as, _ := prm["authorization_servers"].([]any); len(as) != 1 || as[0] != h.srv.URL {
			t.Errorf("%s: authorization_servers %v", path, prm["authorization_servers"])
		}
	}

	var as map[string]any
	getJSON(t, h, "/.well-known/oauth-authorization-server", &as)
	want := map[string]any{
		"issuer":                 h.srv.URL,
		"authorization_endpoint": h.srv.URL + "/mcp/oauth2/authorize",
		"token_endpoint":         h.srv.URL + "/mcp/oauth2/token",
		"registration_endpoint":  h.srv.URL + "/mcp/oauth2/register",
		"revocation_endpoint":    h.srv.URL + "/mcp/oauth2/revoke",
		"authorization_response_iss_parameter_supported": true,
		"client_id_metadata_document_supported":          true,
	}
	for k, v := range want {
		if as[k] != v {
			t.Errorf("metadata %s = %v, want %v", k, as[k], v)
		}
	}
	if m := strs(as["code_challenge_methods_supported"]); !slices.Equal(m, []string{"S256"}) {
		t.Errorf("code_challenge_methods_supported %v, want [S256]", m)
	}
	if m := strs(as["grant_types_supported"]); slices.Contains(m, "implicit") || slices.Contains(m, "password") || !slices.Contains(m, "refresh_token") {
		t.Errorf("grant_types_supported %v", m)
	}
	if m := strs(as["token_endpoint_auth_methods_supported"]); !slices.Contains(m, "none") {
		t.Errorf("token_endpoint_auth_methods_supported %v lacks none", m)
	}
	if m := strs(as["scopes_supported"]); !slices.Contains(m, ScopeRead) {
		t.Errorf("scopes_supported %v lacks %s", m, ScopeRead)
	}
	if m := strs(as["token_endpoint_auth_methods_supported"]); slices.Contains(m, "private_key_jwt") || slices.Contains(m, "client_secret_jwt") {
		t.Errorf("token_endpoint_auth_methods_supported %v advertises JWT client authentication", m)
	}
	for _, k := range []string{"introspection_endpoint", "jwks_uri", "request_object_signing_alg_values_supported", "token_endpoint_auth_signing_alg_values_supported"} {
		if _, ok := as[k]; ok {
			t.Errorf("metadata advertises %s, which is not served", k)
		}
	}
}

// TestCIMDFlow is the full authorization of a client identified by a metadata document, the way current
// MCP clients (Claude Code among them) connect: localhost redirect on an ephemeral port.
func TestCIMDFlow(t *testing.T) {
	h := newHarness(t)
	clientID := h.publicCIMDClient("/client.json", "http://localhost/callback", "http://127.0.0.1/callback")
	redirect := "http://localhost:53682/callback"
	verifier, challenge := pkcePair()

	code := h.authorize(clientID, redirect, challenge)
	tr := h.exchange(clientID, code, verifier, redirect)
	if tr.RefreshToken == "" {
		t.Error("no refresh token issued")
	}
	if !strings.HasPrefix(tr.AccessToken, "osginv_at_") {
		t.Errorf("access token %q lacks the osginv_at_ prefix", tr.AccessToken)
	}

	resp, body := h.callMCP(tr.AccessToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/mcp with token: status %d %v (%s)", resp.StatusCode, body, resp.Header.Get("WWW-Authenticate"))
	}
	if body["sub"] != "alice-sub" || body["email"] != "alice@example.org" || body["client_id"] != clientID {
		t.Errorf("identity %v", body)
	}
	if g := strs(body["groups"]); !slices.Contains(g, "osg-staff") {
		t.Errorf("groups %v", g)
	}
	if s := strs(body["scopes"]); !slices.Contains(s, ScopeRead) {
		t.Errorf("scopes %v", s)
	}

	// The code is single use.
	status, again := h.token(url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
		"client_id": {clientID}, "redirect_uri": {redirect},
	}, "", "")
	if status != http.StatusBadRequest || again.Error != "invalid_grant" {
		t.Errorf("replayed code: %d %s", status, again.Error)
	}
}

func getJSON(t *testing.T, h *harness, path string, v any) {
	t.Helper()
	resp := h.get(h.api, h.srv.URL+path)
	body := resp.Body
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, resp.StatusCode, body)
	}
	if err := json.Unmarshal([]byte(body), v); err != nil {
		t.Fatalf("GET %s: %v: %s", path, err, body)
	}
}

func strs(v any) []string {
	var out []string
	if a, ok := v.([]any); ok {
		for _, e := range a {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}
