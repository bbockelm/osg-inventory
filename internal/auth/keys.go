package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/collections/crypt"
)

// Key hierarchy
//
// The database holds a random 256-bit master key, never in the clear: it is wrapped once per key-encryption
// key (KEK) from AUTH_KEK_FILE, one master_key_wraps row each, so any one KEK opens it. A KEK without a row
// gets one at startup, which is how KEKs rotate: add the new file, start once, remove the old file. Rows
// are matched to KEKs by trying each KEK against each row; the stored name is only for messages, so a key
// file may be renamed or moved.
//
// From the master, purpose subkeys are derived with crypt.Subkey under distinct labels. Long-lived secrets
// that must be rotatable on their own, the OAuth HMAC secret in particular, are random values sealed under
// a subkey in sealed_secrets, with a version per rotation.

// Subkey labels. Each purpose has its own, so no two uses share key material.
const (
	labelCSRF    = "osg-inventory/auth/consent-csrf/v1"
	labelBinding = "osg-inventory/auth/login-binding/v1"
	labelSeal    = "osg-inventory/auth/seal/%s/v1"
)

// Sealed secret purposes.
const (
	secretOAuthGlobal = "oauth2-global" //nolint:gosec // G101: a purpose label, not a credential.
)

const kekBytes = 32

// loadKEKFiles reads AUTH_KEK_FILE's files. Each must exist (a missing file is never created, since a new
// key would orphan everything sealed under the old one), must not be accessible to other users (group read
// is accepted, as Kubernetes secret volumes with fsGroup produce it), and must hold exactly 32 bytes, raw or
// hex. Duplicate material is dropped.
func loadKEKFiles(paths []string) ([]crypt.KEK, error) {
	var keks []crypt.KEK
	for _, path := range paths {
		material, err := readKEKFile(path)
		if err != nil {
			return nil, err
		}
		id := filepath.Base(path)
		dup := false
		for _, k := range keks {
			if bytes.Equal(k.Material, material) {
				dup = true
			}
			if k.ID == id {
				id = path
			}
		}
		if !dup {
			keks = append(keks, crypt.KEK{ID: id, Material: material})
		}
	}
	return keks, nil
}

func readKEKFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the path is the operator's configuration.
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("AUTH_KEK_FILE %s does not exist; it is never created automatically. "+
			"Generate one with `openssl rand -hex 32 > %s && chmod 0600 %s` and keep it in your secret store: "+
			"without it the database's secrets cannot be opened", path, path, path)
	}
	if err != nil {
		return nil, fmt.Errorf("AUTH_KEK_FILE %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("AUTH_KEK_FILE %s: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("AUTH_KEK_FILE %s is a directory; name the key files themselves, comma-separated", path)
	}
	if perm := info.Mode().Perm(); perm&0o007 != 0 {
		return nil, fmt.Errorf("AUTH_KEK_FILE %s is accessible to other users (mode %#o); use 0600, 0400 or 0440", path, perm)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return nil, fmt.Errorf("AUTH_KEK_FILE %s: %w", path, err)
	}
	raw = bytes.TrimRight(raw, "\r\n\t ")
	if len(raw) == kekBytes {
		return raw, nil
	}
	if dec, err := hex.DecodeString(string(raw)); err == nil && len(dec) == kekBytes {
		return dec, nil
	}
	return nil, fmt.Errorf("AUTH_KEK_FILE %s must hold exactly %d raw bytes or %d hex digits", path, kekBytes, 2*kekBytes)
}

type masterWrap struct {
	keyID string
	row   crypt.MasterKeyRow
}

// openMaster recovers the database master key with any of keks, creating it on a database that has none,
// and wraps it under every KEK that has no row yet. A database whose master no available KEK opens is an
// error: replacing the master would make every sealed secret unreadable.
func openMaster(ctx context.Context, db *sql.DB, keks []crypt.KEK, log *slog.Logger) ([]byte, error) {
	if len(keks) == 0 {
		return nil, errors.New("no key-encryption key configured (AUTH_KEK_FILE)")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `SELECT key_id, salt, nonce, wrapped FROM master_key_wraps ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("reading master_key_wraps: %w", err)
	}
	var wraps []masterWrap
	for rows.Next() {
		var w masterWrap
		if err := rows.Scan(&w.keyID, &w.row.Salt, &w.row.Nonce, &w.row.Wrapped); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("reading master_key_wraps: %w", err)
		}
		wraps = append(wraps, w)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading master_key_wraps: %w", err)
	}

	var master []byte
	opened := make([]bool, len(keks))
	for i, k := range keks {
		for _, w := range wraps {
			row := w.row
			row.KeyID = k.ID
			got, err := crypt.OpenMaster([]crypt.MasterKeyRow{row}, []crypt.KEK{k})
			if err != nil || len(got) != crypt.KeySize {
				continue
			}
			if master != nil && !bytes.Equal(master, got) {
				return nil, fmt.Errorf("master_key_wraps holds two different master keys (one opened by %q); refusing to choose", k.ID)
			}
			master = got
			opened[i] = true
		}
	}

	switch {
	case master != nil:
	case len(wraps) > 0:
		return nil, fmt.Errorf("the auth database's master key is wrapped under key(s) %s, but none of the configured "+
			"AUTH_KEK_FILE keys (%s) opens it; restore one of the original key files. Refusing to create a new master "+
			"key, which would make every stored secret unreadable", wrapNames(wraps), kekNames(keks))
	default:
		var sealed int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sealed_secrets`).Scan(&sealed); err != nil {
			return nil, err
		}
		if sealed > 0 {
			return nil, errors.New("the auth database holds sealed secrets but no master key wraps; refusing to create a new master key")
		}
		if master, err = crypt.NewMaster(); err != nil {
			return nil, err
		}
	}

	var added []string
	for i, k := range keks {
		if opened[i] {
			continue
		}
		row, err := crypt.WrapMaster(master, k)
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO master_key_wraps (key_id, salt, nonce, wrapped, created_at) VALUES (?, ?, ?, ?, ?)`,
			k.ID, row.Salt, row.Nonce, row.Wrapped, time.Now().Unix()); err != nil {
			return nil, fmt.Errorf("saving the master key wrapped under %q: %w", k.ID, err)
		}
		added = append(added, k.ID)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if log != nil {
		log.Info("auth_master_key_ready", "keks", kekNames(keks), "wrapped_under", wrapNames(wraps), "wraps_added", strings.Join(added, ", "))
	}
	return master, nil
}

func kekNames(keks []crypt.KEK) string {
	names := make([]string, len(keks))
	for i, k := range keks {
		names[i] = k.ID
	}
	return strings.Join(names, ", ")
}

func wrapNames(wraps []masterWrap) string {
	seen := map[string]bool{}
	var names []string
	for _, w := range wraps {
		if !seen[w.keyID] {
			seen[w.keyID] = true
			names = append(names, w.keyID)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

func subkey(master []byte, label string) ([]byte, error) {
	k, err := crypt.Subkey(master, label)
	if err != nil {
		return nil, fmt.Errorf("deriving %s: %w", label, err)
	}
	return k, nil
}

// sealedSecretHeader binds a sealed value to its purpose and version, so a row cannot be moved to another
// purpose or version without failing to open.
func sealedSecretHeader(purpose string, version int) []byte {
	return []byte(purpose + "\x00" + strconv.Itoa(version) + "\x00")
}

func sealSecret(master []byte, purpose string, version int, secret []byte) (nonce, ciphertext []byte, err error) {
	key, err := subkey(master, fmt.Sprintf(labelSeal, purpose))
	if err != nil {
		return nil, nil, err
	}
	return crypt.Seal(key, append(sealedSecretHeader(purpose, version), secret...))
}

func openSecret(master []byte, purpose string, version int, nonce, ciphertext []byte) ([]byte, error) {
	key, err := subkey(master, fmt.Sprintf(labelSeal, purpose))
	if err != nil {
		return nil, err
	}
	plain, err := crypt.Open(key, nonce, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("sealed secret %s v%d does not open (tampered, or sealed under another master key): %w", purpose, version, err)
	}
	header := sealedSecretHeader(purpose, version)
	if !bytes.HasPrefix(plain, header) {
		return nil, fmt.Errorf("sealed secret %s v%d is bound to another purpose or version", purpose, version)
	}
	return plain[len(header):], nil
}

type sealedVersion struct {
	version   int
	createdAt int64
	secret    []byte
}

// loadSecrets returns the current value of a sealed secret and the previous values still within retain of
// being superseded, newest first, creating the first value on a database that has none. Older previous
// values are deleted.
func loadSecrets(ctx context.Context, db *sql.DB, master []byte, purpose string, retain time.Duration) (current []byte, previous [][]byte, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()
	versions, err := readSecretVersions(ctx, tx, master, purpose)
	if err != nil {
		return nil, nil, err
	}
	if len(versions) == 0 {
		v, err := insertSecretVersion(ctx, tx, master, purpose, 1)
		if err != nil {
			return nil, nil, err
		}
		versions = []sealedVersion{v}
	}
	// versions is newest first. A version is superseded when the next newer one was created.
	cutoff := time.Now().Add(-retain).Unix()
	for i := 1; i < len(versions); i++ {
		if versions[i-1].createdAt < cutoff {
			if _, err := tx.ExecContext(ctx, `DELETE FROM sealed_secrets WHERE purpose = ? AND version = ?`, purpose, versions[i].version); err != nil {
				return nil, nil, err
			}
			continue
		}
		previous = append(previous, versions[i].secret)
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return versions[0].secret, previous, nil
}

func readSecretVersions(ctx context.Context, q querier, master []byte, purpose string) ([]sealedVersion, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT version, nonce, ciphertext, created_at FROM sealed_secrets WHERE purpose = ? ORDER BY version DESC`, purpose)
	if err != nil {
		return nil, fmt.Errorf("reading sealed_secrets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []sealedVersion
	for rows.Next() {
		var v sealedVersion
		var nonce, ct []byte
		if err := rows.Scan(&v.version, &nonce, &ct, &v.createdAt); err != nil {
			return nil, fmt.Errorf("reading sealed_secrets: %w", err)
		}
		if v.secret, err = openSecret(master, purpose, v.version, nonce, ct); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func insertSecretVersion(ctx context.Context, q querier, master []byte, purpose string, version int) (sealedVersion, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return sealedVersion{}, err
	}
	nonce, ct, err := sealSecret(master, purpose, version, secret)
	if err != nil {
		return sealedVersion{}, err
	}
	now := time.Now().Unix()
	if _, err := q.ExecContext(ctx,
		`INSERT INTO sealed_secrets (purpose, version, nonce, ciphertext, created_at) VALUES (?, ?, ?, ?, ?)`,
		purpose, version, nonce, ct, now); err != nil {
		return sealedVersion{}, fmt.Errorf("saving sealed secret %s v%d: %w", purpose, version, err)
	}
	return sealedVersion{version: version, createdAt: now, secret: secret}, nil
}

// RotateSecret replaces the OAuth token-signing secret with a new random one and returns its version.
// Tokens issued under the previous secret stay valid until they expire: a Provider started afterwards
// verifies with the new secret and every previous one superseded less than AUTH_REFRESH_TOKEN_TTL ago.
// Running Providers keep the old secret until restarted, so restart the server after rotating.
func RotateSecret(ctx context.Context, cfg Config, log *slog.Logger) (int, error) {
	db, err := openStore(ctx, cfg.DBPath)
	if err != nil {
		return 0, fmt.Errorf("auth: %w", err)
	}
	defer func() { _ = db.Close() }()
	master, err := openMaster(ctx, db, cfg.KEKs, log)
	if err != nil {
		return 0, fmt.Errorf("auth: %w", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	versions, err := readSecretVersions(ctx, tx, master, secretOAuthGlobal)
	if err != nil {
		return 0, fmt.Errorf("auth: %w", err)
	}
	next := 1
	if len(versions) > 0 {
		next = versions[0].version + 1
	}
	if _, err := insertSecretVersion(ctx, tx, master, secretOAuthGlobal, next); err != nil {
		return 0, fmt.Errorf("auth: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if log != nil {
		log.Info("auth_secret_rotated", "purpose", secretOAuthGlobal, "version", next)
	}
	return next, nil
}
