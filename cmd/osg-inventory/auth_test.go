package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthenticatorFromEnv(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	kek := filepath.Join(dir, "kek")
	if err := os.WriteFile(kek, []byte(hex.EncodeToString(key)), 0o600); err != nil {
		t.Fatal(err)
	}
	configured := map[string]string{
		"PUBLIC_URL":           "https://inventory.example.org",
		"OIDC_CLIENT_ID":       "cid",
		"OIDC_CLIENT_SECRET":   "csecret",
		"OIDC_ALLOWED_GROUPS":  "a",
		"AUTH_KEK_FILE":        kek,
		"AUTH_TRUSTED_PROXIES": "none",
		"AUTH_DB_PATH":         filepath.Join(dir, "auth.db"),
	}
	with := func(over map[string]string) map[string]string {
		env := map[string]string{}
		for k, v := range configured {
			env[k] = v
		}
		for k, v := range over {
			env[k] = v
		}
		return env
	}
	log := slog.New(slog.DiscardHandler)
	for name, tc := range map[string]struct {
		env          map[string]string
		auth, login  bool
		errSubstring string
	}{
		"nothing set":                      {env: nil},
		"web login off, no PUBLIC_URL":     {env: map[string]string{"WEB_LOGIN": "false"}},
		"web login on, no PUBLIC_URL":      {env: map[string]string{"WEB_LOGIN": "true"}, errSubstring: "WEB_LOGIN=true needs PUBLIC_URL"},
		"bad web login, no PUBLIC_URL":     {env: map[string]string{"WEB_LOGIN": "on"}, errSubstring: "WEB_LOGIN"},
		"configured: web login by default": {env: with(nil), auth: true, login: true},
		"configured, web login off":        {env: with(map[string]string{"WEB_LOGIN": "false"}), auth: true},
		"configured, web login on":         {env: with(map[string]string{"WEB_LOGIN": "true"}), auth: true, login: true},
		"configured, bad session ttl":      {env: with(map[string]string{"AUTH_SESSION_TTL": "never"}), errSubstring: "AUTH_SESSION_TTL"},
		"configured, bad web login":        {env: with(map[string]string{"WEB_LOGIN": "sometimes"}), errSubstring: "WEB_LOGIN"},
	} {
		t.Run(name, func(t *testing.T) {
			sa, err := authenticatorFromEnv(t.Context(), func(k string) string { return tc.env[k] }, log)
			if sa.close != nil {
				defer func() { _ = sa.close() }()
			}
			if tc.errSubstring != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errSubstring) {
					t.Fatalf("error %v, want one mentioning %s", err, tc.errSubstring)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if (sa.auth != nil) != tc.auth || (sa.login != nil) != tc.login {
				t.Errorf("auth %v login %v, want %v %v", sa.auth != nil, sa.login != nil, tc.auth, tc.login)
			}
		})
	}
}

// serve says so at startup when nothing authenticates the web UI and API, and refuses to start when
// web login was asked for without the settings it needs.
func TestServeWebLoginStartup(t *testing.T) {
	for _, k := range []string{"PUBLIC_URL", "WEB_LOGIN", "WEB_DIR", "LOG_LEVEL"} {
		t.Setenv(k, "")
	}
	t.Setenv("LISTEN_ADDR", "127.0.0.1:0")
	t.Setenv("DB_PATH", filepath.Join(t.TempDir(), "inventory.db"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // serve stops as soon as it has started.

	var out bytes.Buffer
	if err := runServe(ctx, nil, &out, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "web UI and API are not authenticated") {
		t.Errorf("no warning about the open UI: %s", out.String())
	}

	t.Setenv("WEB_LOGIN", "true")
	out.Reset()
	if err := runServe(ctx, nil, &out, &out); err == nil || !strings.Contains(err.Error(), "PUBLIC_URL") {
		t.Errorf("WEB_LOGIN=true without PUBLIC_URL: %v", err)
	}
}
