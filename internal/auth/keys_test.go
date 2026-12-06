package auth

import (
	"context"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/collections/crypt"
)

func (h *harness) restart() error {
	h.t.Helper()
	if err := h.p.Close(); err != nil {
		h.t.Fatal(err)
	}
	p, err := New(h.t.Context(), h.cfg, testLogger())
	if err != nil {
		return err
	}
	_ = p.Close()
	h.start()
	return nil
}

func (h *harness) countRows(table string) int {
	h.t.Helper()
	var n int
	if err := h.p.db.QueryRowContext(h.t.Context(), `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func kekFrom(t *testing.T, path string) crypt.KEK {
	t.Helper()
	keks, err := loadKEKFiles([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	return keks[0]
}

// A second key file added, the server started once, then the first file removed: the database still
// opens and tokens issued under the first key still work.
func TestKEKRotation(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	tr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
	if n := h.countRows("master_key_wraps"); n != 1 {
		t.Fatalf("%d master key wraps after first start, want 1", n)
	}

	second := kekFrom(t, writeKEK(t, t.TempDir(), "kek-2"))
	h.cfg.KEKs = append(h.cfg.KEKs, second)
	if err := h.restart(); err != nil {
		t.Fatal(err)
	}
	if n := h.countRows("master_key_wraps"); n != 2 {
		t.Fatalf("%d master key wraps after adding a key, want 2", n)
	}

	h.cfg.KEKs = []crypt.KEK{second}
	if err := h.restart(); err != nil {
		t.Fatalf("database does not open with only the second key: %v", err)
	}
	if resp, _ := h.callMCP(tr.AccessToken); resp.StatusCode != http.StatusOK {
		t.Fatalf("token after replacing the key: %d", resp.StatusCode)
	}
	if n := h.countRows("master_key_wraps"); n != 2 {
		t.Fatalf("%d master key wraps, want 2 (rows are not removed)", n)
	}
	// A renamed key file still opens its row: rows are matched by trial decryption.
	second.ID = "renamed"
	h.cfg.KEKs = []crypt.KEK{second}
	if err := h.restart(); err != nil {
		t.Fatalf("renamed key: %v", err)
	}
	if n := h.countRows("master_key_wraps"); n != 2 {
		t.Fatalf("a renamed key got a new wrap: %d rows", n)
	}
}

// A database whose master no configured key opens refuses to start, and nothing is replaced.
func TestWrongKEK(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	tr := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
	original := h.cfg.KEKs

	h.cfg.KEKs = []crypt.KEK{kekFrom(t, writeKEK(t, t.TempDir(), "other"))}
	if err := h.p.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := New(t.Context(), h.cfg, testLogger())
	if err == nil || !strings.Contains(err.Error(), "none of the configured") || !strings.Contains(err.Error(), "kek") {
		t.Fatalf("New with the wrong key: %v", err)
	}

	h.cfg.KEKs = original
	h.start()
	if n := h.countRows("master_key_wraps"); n != 1 {
		t.Errorf("%d master key wraps after a refused start, want 1", n)
	}
	if resp, _ := h.callMCP(tr.AccessToken); resp.StatusCode != http.StatusOK {
		t.Errorf("token after a refused start: %d", resp.StatusCode)
	}
}

func TestTamperedKeyRows(t *testing.T) {
	for name, tamper := range map[string]string{ //nolint:gosec // G101: SQL statements, not credentials.
		"wrapped master": `UPDATE master_key_wraps SET wrapped = zeroblob(length(wrapped))`,
		"sealed secret":  `UPDATE sealed_secrets SET ciphertext = zeroblob(length(ciphertext))`,
		"moved secret":   `UPDATE sealed_secrets SET version = version + 1`,
		"wraps deleted":  `DELETE FROM master_key_wraps`,
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			if _, err := h.p.db.ExecContext(t.Context(), tamper); err != nil {
				t.Fatal(err)
			}
			if err := h.p.Close(); err != nil {
				t.Fatal(err)
			}
			if p, err := New(t.Context(), h.cfg, testLogger()); err == nil {
				_ = p.Close()
				t.Fatal("started on a tampered database")
			}
		})
	}
}

// Rotating the signing secret keeps tokens issued under the previous one valid until they expire, and
// the previous secret is dropped once nothing it signed can still be live.
func TestSecretRotation(t *testing.T) {
	h := newHarness(t)
	clientID, redirect := h.registerPublic()
	verifier, challenge := pkcePair()
	old := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)
	// A second grant under the first secret, never refreshed, to check after the first secret retires.
	verifier, challenge = pkcePair()
	untouched := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)

	if err := h.p.Close(); err != nil {
		t.Fatal(err)
	}
	v, err := RotateSecret(t.Context(), h.cfg, testLogger())
	if err != nil || v != 2 {
		t.Fatalf("RotateSecret: %d %v", v, err)
	}
	h.start()

	if resp, _ := h.callMCP(old.AccessToken); resp.StatusCode != http.StatusOK {
		t.Fatalf("access token from before the rotation: %d", resp.StatusCode)
	}
	status, refreshed := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {old.RefreshToken}, "client_id": {clientID}}, "", "")
	if status != http.StatusOK {
		t.Fatalf("refresh token from before the rotation: %d %s", status, refreshed.Error)
	}
	verifier, challenge = pkcePair()
	fresh := h.exchange(clientID, h.authorize(clientID, redirect, challenge), verifier, redirect)

	// Once the newer secret is older than every token lifetime, the previous one goes.
	if _, err := h.p.db.ExecContext(t.Context(), `UPDATE sealed_secrets SET created_at = ? WHERE version = 2`,
		time.Now().Add(-h.cfg.RefreshTokenLifetime-h.cfg.AccessTokenLifetime-time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := h.restart(); err != nil {
		t.Fatal(err)
	}
	if n := h.countRows("sealed_secrets"); n != 1 {
		t.Errorf("%d sealed secrets after the previous one expired, want 1", n)
	}
	wantUnauthorized(t, h, untouched.AccessToken, "access token signed with the retired secret")
	for _, tok := range []string{refreshed.AccessToken, fresh.AccessToken} {
		if resp, _ := h.callMCP(tok); resp.StatusCode != http.StatusOK {
			t.Errorf("token signed with the current secret: %d", resp.StatusCode)
		}
	}
}

// A database created with sealed secrets but whose wraps vanished is not given a new master.
func TestNoNewMasterOverSealedSecrets(t *testing.T) {
	dir := t.TempDir()
	db, err := openStore(context.Background(), filepath.Join(dir, "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	k := kekFrom(t, writeKEK(t, dir, "kek"))
	if _, err := openMaster(t.Context(), db, []crypt.KEK{k}, nil); err != nil {
		t.Fatal(err)
	}
	master, err := openMaster(t.Context(), db, []crypt.KEK{k}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadSecrets(t.Context(), db, master, secretOAuthGlobal, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `DELETE FROM master_key_wraps`); err != nil {
		t.Fatal(err)
	}
	if _, err := openMaster(t.Context(), db, []crypt.KEK{k}, nil); err == nil {
		t.Fatal("a new master key was created over existing sealed secrets")
	}
}
