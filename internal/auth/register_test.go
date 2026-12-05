package auth

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRegisterValidation(t *testing.T) {
	h := newHarness(t)
	for name, md := range map[string]map[string]any{
		"no redirect":        {"client_name": "x"},
		"http non-loopback":  {"redirect_uris": []string{"http://client.example.org/cb"}},
		"javascript scheme":  {"redirect_uris": []string{"javascript:alert(1)"}},
		"fragment":           {"redirect_uris": []string{"https://client.example.org/cb#x"}},
		"relative":           {"redirect_uris": []string{"/cb"}},
		"implicit grant":     {"redirect_uris": []string{"https://c.example.org/cb"}, "grant_types": []string{"implicit"}},
		"client credentials": {"redirect_uris": []string{"https://c.example.org/cb"}, "grant_types": []string{"client_credentials"}},
		"token response":     {"redirect_uris": []string{"https://c.example.org/cb"}, "response_types": []string{"token"}},
		"private_key_jwt": { //nolint:gosec // G101: an authentication method name, not a credential.
			"redirect_uris": []string{"https://c.example.org/cb"}, "token_endpoint_auth_method": "private_key_jwt"},
		"http client_uri":       {"redirect_uris": []string{"https://c.example.org/cb"}, "client_uri": "http://c.example.org"},
		"overlong name":         {"redirect_uris": []string{"https://c.example.org/cb"}, "client_name": strings.Repeat("n", 300)},
		"bad application_type":  {"redirect_uris": []string{"https://c.example.org/cb"}, "application_type": "desktop"},
		"too many redirect URI": {"redirect_uris": strings.Split(strings.Repeat("https://c.example.org/cb,", 11), ",")[:11]},
	} {
		t.Run(name, func(t *testing.T) {
			status, out := h.register(md)
			if status != http.StatusBadRequest {
				t.Fatalf("status %d %v", status, out)
			}
			if e, _ := out["error"].(string); e != "invalid_client_metadata" && e != "invalid_redirect_uri" {
				t.Fatalf("error %v", out)
			}
		})
	}
	resp := h.post(h.api, h.srv.URL+registerPath, "application/json", "not json")
	if body := readBody(t, resp); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-JSON body: %d %s", resp.StatusCode, body)
	}

	// Private-use schemes of native apps are accepted, and so is a custom scheme with a host.
	for _, uri := range []string{"org.example.app:/oauth/callback", "cursor://anysphere.cursor-retrieval/oauth/callback"} {
		if status, out := h.register(map[string]any{"redirect_uris": []string{uri}, "token_endpoint_auth_method": "none"}); status != http.StatusCreated {
			t.Errorf("%s: %d %v", uri, status, out)
		}
	}
}

func TestRegisterRateLimit(t *testing.T) {
	h := newHarness(t)
	md := map[string]any{"redirect_uris": []string{"http://127.0.0.1/cb"}, "token_endpoint_auth_method": "none"}
	for i := range registrationBurst {
		if status, out := h.register(md); status != http.StatusCreated {
			t.Fatalf("registration %d: %d %v", i, status, out)
		}
	}
	if status, _ := h.register(md); status != http.StatusTooManyRequests {
		t.Fatalf("registration past the burst: %d, want 429", status)
	}
}

func TestClientAddr(t *testing.T) {
	p := &Provider{log: testLogger(), cfg: Config{TrustedProxies: []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8"),
	}}}
	for _, tc := range []struct{ remote, xff, want string }{
		{"192.0.2.1:1234", "198.51.100.7", "192.0.2.1"},                // untrusted peer: header ignored
		{"10.1.1.1:1234", "198.51.100.7", "198.51.100.7"},              // trusted proxy
		{"10.1.1.1:1234", "203.0.113.9, 198.51.100.7", "198.51.100.7"}, // right-most untrusted
		{"10.1.1.1:1234", "198.51.100.7, 10.2.2.2", "198.51.100.7"},    // Traefik then oauth2-proxy
		{"10.1.1.1:1234", "", "10.1.1.1"},
		{"10.1.1.1:1234", "garbage, 10.2.2.2", "10.2.2.2"},                       // unparseable hop stops the walk
		{"[2001:db8:1:2::5]:1234", "", "2001:db8:1:2::/64"},                      // IPv6 keyed on its /64
		{"[fd00::1]:1234", "2001:db8:1:2:aaaa::9, fd00::2", "2001:db8:1:2::/64"}, // through IPv6 proxies
		{"[::ffff:10.1.1.1]:1234", "198.51.100.8", "198.51.100.8"},               // v4-mapped peer
	} {
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
		r.RemoteAddr = tc.remote
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := p.clientAddr(r); got != tc.want {
			t.Errorf("remote %s xff %q: got %s, want %s", tc.remote, tc.xff, got, tc.want)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	kek := writeKEK(t, dir, "kek-a")
	kek2 := writeKEK(t, dir, "kek-b")
	raw := filepath.Join(dir, "kek-raw")
	short := filepath.Join(dir, "short")
	open := filepath.Join(dir, "world-readable")
	clientSecret := filepath.Join(dir, "client-secret")
	for path, v := range map[string]string{raw: strings.Repeat("k", 32), short: "abcd", open: strings.Repeat("ab", 32), clientSecret: "from-file\n"} {
		if err := os.WriteFile(path, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(open, 0o644); err != nil { //nolint:gosec // G302: the permission being refused.
		t.Fatal(err)
	}
	groupRead := writeKEK(t, dir, "group-read")
	if err := os.Chmod(groupRead, 0o440); err != nil { //nolint:gosec // G302: the permission being accepted.
		t.Fatal(err)
	}
	base := map[string]string{
		"PUBLIC_URL":           "https://inventory.example.org/",
		"OIDC_CLIENT_ID":       "cid",
		"OIDC_CLIENT_SECRET":   "csecret",
		"OIDC_ALLOWED_GROUPS":  "a, b,,a",
		"AUTH_KEK_FILE":        kek,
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

	cfg, err := load(nil)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "defaults", map[string]any{
		"PublicURL": cfg.PublicURL, "OIDCIssuer": cfg.OIDCIssuer, "GroupsClaim": cfg.GroupsClaim,
		"UsernameClaim": cfg.UsernameClaim, "AllowedIDPs": len(cfg.AllowedIDPs), "DBPath": cfg.DBPath,
		"AccessTokenLifetime": cfg.AccessTokenLifetime, "RefreshTokenLifetime": cfg.RefreshTokenLifetime,
		"AuthCodeLifetime": cfg.AuthCodeLifetime, "AllowedGroups": strings.Join(cfg.AllowedGroups, ","),
		"OIDCScopes": strings.Join(cfg.OIDCScopes, " "), "KEKs": len(cfg.KEKs), "KEK material": len(cfg.KEKs[0].Material),
		"KEK id": cfg.KEKs[0].ID, "TrustedProxies": len(cfg.TrustedProxies),
	}, map[string]any{
		"PublicURL": "https://inventory.example.org", "OIDCIssuer": DefaultOIDCIssuer, "GroupsClaim": "groups",
		"UsernameClaim": "eppn", "AllowedIDPs": 0, "DBPath": DefaultDBPath,
		"AccessTokenLifetime": time.Hour, "RefreshTokenLifetime": 7 * 24 * time.Hour,
		"AuthCodeLifetime": 10 * time.Minute, "AllowedGroups": "a,b",
		"OIDCScopes": DefaultOIDCScopes, "KEKs": 1, "KEK material": 32,
		"KEK id": "kek-a", "TrustedProxies": 0,
	})
	if cfg.resource() != "https://inventory.example.org/mcp" {
		t.Errorf("resource %s", cfg.resource())
	}

	cfg, err = load(map[string]string{
		"OIDC_CLIENT_SECRET": "", "OIDC_CLIENT_SECRET_FILE": clientSecret, "AUTH_REFRESH_TOKEN_TTL": "30d",
		"AUTH_ACCESS_TOKEN_TTL": "15m", "AUTH_TRUSTED_PROXIES": "10.0.0.0/8, 192.0.2.5",
		"AUTH_KEK_FILE": kek + "," + kek2 + "," + raw + "," + groupRead + "," + kek, "OIDC_GROUPS_CLAIM": "isMemberOf",
		"OIDC_USERNAME_CLAIM": "email", "OIDC_ALLOWED_IDPS": "https://idp.a/shibboleth, https://idp.b",
	})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "overrides", map[string]any{
		"secret": cfg.OIDCClientSecret, "refresh": cfg.RefreshTokenLifetime, "access": cfg.AccessTokenLifetime,
		"proxies": len(cfg.TrustedProxies), "keks": len(cfg.KEKs), "groups claim": cfg.GroupsClaim,
		"username claim": cfg.UsernameClaim, "idps": len(cfg.AllowedIDPs),
	}, map[string]any{
		"secret": "from-file", "refresh": 30 * 24 * time.Hour, "access": 15 * time.Minute,
		"proxies": 2, "keks": 4, "groups claim": "isMemberOf",
		"username claim": "email", "idps": 2,
	})
	if cfg, err = load(map[string]string{"AUTH_TRUSTED_PROXIES": "private"}); err != nil || len(cfg.TrustedProxies) != len(privateNetworks) {
		t.Errorf("private: %v %v", cfg.TrustedProxies, err)
	}

	checkConfigErrors(t, dir, kek, short, open, load)
	if _, err := os.Stat(filepath.Join(dir, "absent")); !os.IsNotExist(err) {
		t.Error("a missing KEK file was created")
	}
}

func checkConfigErrors(t *testing.T, dir, kek, short, open string, load func(map[string]string) (Config, error)) {
	t.Helper()
	for name, over := range map[string]map[string]string{
		"no public url":         {"PUBLIC_URL": ""},
		"http public url":       {"PUBLIC_URL": "http://inventory.example.org"},
		"public url path":       {"PUBLIC_URL": "https://example.org/inventory"},
		"no client id":          {"OIDC_CLIENT_ID": ""},
		"no client secret":      {"OIDC_CLIENT_SECRET": ""},
		"no groups":             {"OIDC_ALLOWED_GROUPS": " , "},
		"no kek":                {"AUTH_KEK_FILE": ""},
		"missing kek":           {"AUTH_KEK_FILE": filepath.Join(dir, "absent")},
		"one of two missing":    {"AUTH_KEK_FILE": kek + "," + filepath.Join(dir, "absent")},
		"short kek":             {"AUTH_KEK_FILE": short},
		"world-readable kek":    {"AUTH_KEK_FILE": open},
		"kek directory":         {"AUTH_KEK_FILE": dir},
		"bad duration":          {"AUTH_ACCESS_TOKEN_TTL": "soon"},
		"long code ttl":         {"AUTH_CODE_TTL": "1h"},
		"refresh < access":      {"AUTH_ACCESS_TOKEN_TTL": "2h", "AUTH_REFRESH_TOKEN_TTL": "1h"},
		"no openid scope":       {"OIDC_SCOPES": "email"},
		"no trusted proxies":    {"AUTH_TRUSTED_PROXIES": ""},
		"bad proxy":             {"AUTH_TRUSTED_PROXIES": "not-an-ip"},
		"none with other proxy": {"AUTH_TRUSTED_PROXIES": "10.0.0.0/8,none"},
	} {
		if _, err := load(over); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func expect(t *testing.T, what string, got, want map[string]any) {
	t.Helper()
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: %s = %v, want %v", what, k, got[k], w)
		}
	}
}
