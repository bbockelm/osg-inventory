package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/rfc7591"
)

// Token kinds stored in oauth2_tokens.
const (
	kindCode    = "code"
	kindAccess  = "access"
	kindRefresh = "refresh"
	kindPKCE    = "pkce"
)

// schema is applied in order; PRAGMA user_version records how many steps have run.
var schema = []string{
	`CREATE TABLE oauth2_clients (
		id            TEXT PRIMARY KEY,
		secret_hash   TEXT NOT NULL DEFAULT '',
		metadata_json TEXT NOT NULL,
		created_at    INTEGER NOT NULL,
		last_used_at  INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE oauth2_tokens (
		kind             TEXT NOT NULL,
		signature        TEXT NOT NULL,
		request_id       TEXT NOT NULL,
		client_id        TEXT NOT NULL,
		subject          TEXT NOT NULL DEFAULT '',
		active           INTEGER NOT NULL DEFAULT 1,
		access_signature TEXT NOT NULL DEFAULT '',
		request_json     TEXT NOT NULL,
		session_json     TEXT NOT NULL,
		created_at       INTEGER NOT NULL,
		expires_at       INTEGER NOT NULL,
		PRIMARY KEY (kind, signature)
	);
	CREATE INDEX oauth2_tokens_request ON oauth2_tokens (kind, request_id);
	CREATE INDEX oauth2_tokens_client ON oauth2_tokens (client_id);
	CREATE INDEX oauth2_tokens_expires ON oauth2_tokens (expires_at);
	CREATE TABLE oauth2_jtis (
		client_id  TEXT NOT NULL,
		jti        TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		PRIMARY KEY (client_id, jti)
	);
	CREATE TABLE oauth2_pkce_challenges (
		client_id  TEXT NOT NULL,
		challenge  TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		PRIMARY KEY (client_id, challenge)
	);
	CREATE TABLE cimd_documents (
		id          TEXT PRIMARY KEY,
		domain      TEXT NOT NULL,
		record_json TEXT NOT NULL,
		expires_at  INTEGER NOT NULL
	);
	CREATE INDEX cimd_documents_domain ON cimd_documents (domain);
	CREATE TABLE upstream_logins (
		state_hash      TEXT PRIMARY KEY,
		binding_hash    TEXT NOT NULL,
		nonce           TEXT NOT NULL,
		pkce_verifier   TEXT NOT NULL,
		authorize_query TEXT NOT NULL,
		expires_at      INTEGER NOT NULL
	);
	CREATE TABLE consent_requests (
		id_hash         TEXT PRIMARY KEY,
		binding_hash    TEXT NOT NULL,
		authorize_query TEXT NOT NULL,
		identity_json   TEXT NOT NULL,
		expires_at      INTEGER NOT NULL
	);
	CREATE TABLE consent_grants (
		subject    TEXT NOT NULL,
		client_id  TEXT NOT NULL,
		scopes     TEXT NOT NULL,
		granted_at INTEGER NOT NULL,
		PRIMARY KEY (subject, client_id)
	);`,
	`CREATE TABLE master_key_wraps (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		key_id     TEXT NOT NULL,
		salt       BLOB NOT NULL,
		nonce      BLOB NOT NULL,
		wrapped    BLOB NOT NULL,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE sealed_secrets (
		purpose    TEXT NOT NULL,
		version    INTEGER NOT NULL,
		nonce      BLOB NOT NULL,
		ciphertext BLOB NOT NULL,
		created_at INTEGER NOT NULL,
		PRIMARY KEY (purpose, version)
	);
	ALTER TABLE consent_requests ADD COLUMN shown_at INTEGER NOT NULL DEFAULT 0;
	CREATE INDEX upstream_logins_expires ON upstream_logins (expires_at);
	CREATE INDEX oauth2_clients_unused ON oauth2_clients (last_used_at);`,
	`ALTER TABLE upstream_logins ADD COLUMN kind TEXT NOT NULL DEFAULT 'mcp';
	ALTER TABLE upstream_logins ADD COLUMN next_path TEXT NOT NULL DEFAULT '';
	CREATE TABLE web_sessions (
		id_hash       TEXT PRIMARY KEY,
		subject       TEXT NOT NULL,
		identity_json TEXT NOT NULL,
		created_at    INTEGER NOT NULL,
		expires_at    INTEGER NOT NULL
	);
	CREATE INDEX web_sessions_expires ON web_sessions (expires_at);`,
}

// Global caps on state an unauthenticated caller can create, whatever the per-address limits allow.
// Variables so tests can lower them.
var (
	maxPendingLogins = 10000
	maxUnusedClients = 2000
)

// errStoreFull reports that a global cap was reached.
var errStoreFull = errors.New("too many pending requests")

// store is the SQLite persistence for the authorization server. It implements the storage interfaces the
// composed oauth2 handlers require (client manager, authorization codes, PKCE, access and refresh tokens,
// revocation, transactions, client ID metadata documents) plus the login and consent state of this
// package.
type store struct {
	db *sql.DB
	// config resolves the client of a persisted request, which for a client ID metadata document client
	// goes through the resolver.
	config *oauth2.Config
	// clientScopes is the scope list every client may request; see requestableScopes.
	clientScopes []string
	// resource is the one resource every client may request.
	resource string
	now      func() time.Time
}

type txKey struct{}

type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// openStore opens (creating if needed) the SQLite database at path and brings its schema up to date.
func openStore(ctx context.Context, path string) (*sql.DB, error) {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("creating directory for %s: %w", path, err)
		}
	}
	// The file holds token signatures and client secret hashes: keep it private to the service user.
	if f, err := os.OpenFile(path, os.O_RDONLY|os.O_CREATE, 0o600); err != nil { //nolint:gosec // G304: AUTH_DB_PATH is the operator's configuration.
		return nil, fmt.Errorf("creating %s: %w", path, err)
	} else if err := f.Close(); err != nil {
		return nil, fmt.Errorf("creating %s: %w", path, err)
	}
	dsn := "file:" + path + "?" + url.Values{
		"_pragma": {"busy_timeout(5000)", "journal_mode(WAL)", "foreign_keys(ON)", "synchronous(NORMAL)"},
		// Writers take the lock when the transaction starts, so a read-then-write transaction (refresh
		// token rotation) cannot fail to upgrade its lock.
		"_txlock": {"immediate"},
	}.Encode()
	db, err := sql.Open(sqliteDriver, dsn)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	db.SetMaxOpenConns(8)
	if err := migrate(ctx, db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrating %s: %w", path, err)
	}
	return db, nil
}

func migrate(ctx context.Context, db *sql.DB) error {
	var version int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version > len(schema) {
		return fmt.Errorf("database schema version %d is newer than this program supports (%d)", version, len(schema))
	}
	for i := version; i < len(schema); i++ {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, schema[i]); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("schema step %d: %w", i+1, err)
		}
		// PRAGMA does not accept bound parameters; i+1 is an integer we control.
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func (s *store) q(ctx context.Context) querier {
	if tx, ok := ctx.Value(txKey{}).(*sql.Tx); ok && tx != nil {
		return tx
	}
	return s.db
}

// BeginTX implements storage.Transactional.
func (s *store) BeginTX(ctx context.Context) (context.Context, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ctx, err
	}
	return context.WithValue(ctx, txKey{}, tx), nil
}

// Commit implements storage.Transactional.
func (s *store) Commit(ctx context.Context) error {
	tx, ok := ctx.Value(txKey{}).(*sql.Tx)
	if !ok || tx == nil {
		return errors.New("commit: no transaction in context")
	}
	return tx.Commit()
}

// Rollback implements storage.Transactional.
func (s *store) Rollback(ctx context.Context) error {
	tx, ok := ctx.Value(txKey{}).(*sql.Tx)
	if !ok || tx == nil {
		return errors.New("rollback: no transaction in context")
	}
	return tx.Rollback()
}

// ---- clients ----

// GetClient implements oauth2.ClientGetter for dynamically registered clients. A client ID metadata document
// client is never in the table: oauth2.GetClient falls back to the resolver when this returns ErrNotFound.
func (s *store) GetClient(ctx context.Context, id string) (oauth2.Client, error) {
	var secretHash, metadataJSON string
	var createdAt int64
	err := s.q(ctx).QueryRowContext(ctx,
		`SELECT secret_hash, metadata_json, created_at FROM oauth2_clients WHERE id = ?`, id).
		Scan(&secretHash, &metadataJSON, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, oauth2.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var md oauth2.ClientRegistrationMetadata
	if err := json.Unmarshal([]byte(metadataJSON), &md); err != nil {
		return nil, fmt.Errorf("client %s: decoding metadata: %w", id, err)
	}
	var secret oauth2.ClientSecret
	if secretHash != "" {
		secret = oauth2.NewBCryptClientSecret(secretHash)
	}
	c, err := rfc7591.NewDefaultClientRegistrationStrategy().NewClient(ctx, id, secret, &md)
	if err != nil {
		return nil, err
	}
	rc, ok := c.(*oauth2.DefaultRegisteredClient)
	if !ok {
		return nil, fmt.Errorf("client %s: unexpected client type %T", id, c)
	}
	rc.ClientIDIssuedAt = time.Unix(createdAt, 0).UTC()
	// The scopes and resource are server policy, recomputed on every lookup rather than frozen at
	// registration, so that a grant's scopes stay requestable across releases.
	rc.Scopes = append([]string(nil), s.clientScopes...)
	rc.Resource = []string{s.resource}
	return rc, nil
}

// createRegisteredClient stores a dynamically registered client, failing with errStoreFull when
// maxUnusedClients registered clients have never obtained a token.
func (s *store) createRegisteredClient(ctx context.Context, id, secretHash string, md *oauth2.ClientRegistrationMetadata) error {
	b, err := json.Marshal(md)
	if err != nil {
		return err
	}
	res, err := s.q(ctx).ExecContext(ctx,
		`INSERT INTO oauth2_clients (id, secret_hash, metadata_json, created_at)
		 SELECT ?, ?, ?, ?
		 WHERE (SELECT COUNT(*) FROM oauth2_clients WHERE last_used_at = 0) < ?`,
		id, secretHash, string(b), s.now().Unix(), maxUnusedClients)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errStoreFull
	}
	return nil
}

// CreateClient implements oauth2.ClientRegistrationManager. Clients are registered by the registration
// endpoint of this package, not through the framework.
func (s *store) CreateClient(context.Context, oauth2.Client) error {
	return errors.New("client registration through the framework is not supported")
}

// UpdateClient implements oauth2.ClientRegistrationManager.
func (s *store) UpdateClient(context.Context, string, oauth2.Client) error {
	return errors.New("client configuration updates are not supported")
}

// DeleteClient implements oauth2.ClientRegistrationManager.
func (s *store) DeleteClient(ctx context.Context, id string) error {
	res, err := s.q(ctx).ExecContext(ctx, `DELETE FROM oauth2_clients WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return oauth2.ErrNotFound
	}
	return nil
}

func (s *store) touchClient(ctx context.Context, id string) {
	_, _ = s.q(ctx).ExecContext(ctx, `UPDATE oauth2_clients SET last_used_at = ? WHERE id = ?`, s.now().Unix(), id)
}

// ClientAssertionJWTValid implements oauth2.ClientManager.
func (s *store) ClientAssertionJWTValid(ctx context.Context, clientID, jti string) error {
	var n int
	if err := s.q(ctx).QueryRowContext(ctx,
		`SELECT COUNT(*) FROM oauth2_jtis WHERE client_id = ? AND jti = ? AND expires_at > ?`,
		clientID, jti, s.now().Unix()).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return oauth2.ErrJTIKnown
	}
	return nil
}

// SetClientAssertionJWT implements oauth2.ClientManager.
func (s *store) SetClientAssertionJWT(ctx context.Context, clientID, jti string, exp time.Time) error {
	return s.setUnexpired(ctx, "oauth2_jtis", "jti", clientID, jti, exp, oauth2.ErrJTIKnown)
}

// SetPKCEChallengeUsed implements pkce.Storage.
func (s *store) SetPKCEChallengeUsed(ctx context.Context, clientID, challenge string, expiresAt time.Time) error {
	return s.setUnexpired(ctx, "oauth2_pkce_challenges", "challenge", clientID, sha256Hex(challenge), expiresAt, oauth2.ErrPKCEChallengeReused)
}

// setUnexpired atomically records (clientID, value) until exp, failing with known when an unexpired record
// exists. table and column come from the two callers above.
func (s *store) setUnexpired(ctx context.Context, table, column, clientID, value string, exp time.Time, known error) error {
	//nolint:gosec // G201: table and column are constants chosen by the callers.
	res, err := s.q(ctx).ExecContext(ctx, fmt.Sprintf(
		`INSERT INTO %[1]s (client_id, %[2]s, expires_at) VALUES (?, ?, ?)
		 ON CONFLICT (client_id, %[2]s) DO UPDATE SET expires_at = excluded.expires_at
		 WHERE %[1]s.expires_at <= ?`, table, column),
		clientID, value, exp.Unix(), s.now().Unix())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return known
	}
	return nil
}

// ---- token sessions ----

// storedRequest is the persisted form of an oauth2.Requester, less its client (stored by ID) and session
// (stored separately so it can be decoded into the caller's session).
type storedRequest struct {
	ID                            string                      `json:"id"`
	RequestedAt                   time.Time                   `json:"requested_at"`
	RequestedScope                oauth2.Arguments            `json:"requested_scope"`
	GrantedScope                  oauth2.Arguments            `json:"granted_scope"`
	RequestedAudience             oauth2.Arguments            `json:"requested_audience"`
	GrantedAudience               oauth2.Arguments            `json:"granted_audience"`
	RequestedResource             oauth2.Arguments            `json:"requested_resource"`
	GrantedResource               oauth2.Arguments            `json:"granted_resource"`
	Form                          url.Values                  `json:"form"`
	RequestedAuthorizationDetails oauth2.AuthorizationDetails `json:"requested_authorization_details,omitempty"`
	GrantedAuthorizationDetails   oauth2.AuthorizationDetails `json:"granted_authorization_details,omitempty"`
	Claims                        *oauth2.ClaimsRequest       `json:"claims,omitempty"`
}

// secretFormFields are never written to disk, whatever the handlers pass in.
var secretFormFields = []string{"client_secret", "code_verifier", "client_assertion", "code", "refresh_token", "access_token", "token"}

func encodeRequest(r oauth2.Requester) (reqJSON, sessJSON string, err error) {
	form := url.Values{}
	for k, v := range r.GetRequestForm() {
		if !slices.Contains(secretFormFields, k) {
			form[k] = v
		}
	}
	sr := storedRequest{
		ID:                            r.GetID(),
		RequestedAt:                   r.GetRequestedAt(),
		RequestedScope:                r.GetRequestedScopes(),
		GrantedScope:                  r.GetGrantedScopes(),
		RequestedAudience:             r.GetRequestedAudience(),
		GrantedAudience:               r.GetGrantedAudience(),
		RequestedResource:             r.GetRequestedResource(),
		GrantedResource:               r.GetGrantedResource(),
		Form:                          form,
		RequestedAuthorizationDetails: r.GetRequestedAuthorizationDetails(),
		GrantedAuthorizationDetails:   r.GetGrantedAuthorizationDetails(),
	}
	if cr, ok := r.(oauth2.ClaimsRequester); ok {
		sr.Claims = cr.GetClaims()
	}
	rb, err := json.Marshal(sr)
	if err != nil {
		return "", "", err
	}
	sb := []byte("null")
	if sess := r.GetSession(); sess != nil {
		if sb, err = json.Marshal(sess); err != nil {
			return "", "", err
		}
	}
	return string(rb), string(sb), nil
}

func (s *store) decodeRequest(ctx context.Context, clientID, reqJSON, sessJSON string, session oauth2.Session) (*oauth2.Request, error) {
	var sr storedRequest
	if err := json.Unmarshal([]byte(reqJSON), &sr); err != nil {
		return nil, fmt.Errorf("decoding stored request: %w", err)
	}
	if session == nil {
		session = &oauth2.DefaultSession{}
	}
	if sessJSON != "" && sessJSON != "null" {
		if err := json.Unmarshal([]byte(sessJSON), session); err != nil {
			return nil, fmt.Errorf("decoding stored session: %w", err)
		}
	}
	client, err := oauth2.GetClient(ctx, s.config, s, clientID)
	if err != nil {
		return nil, err
	}
	nonNil := func(a oauth2.Arguments) oauth2.Arguments {
		if a == nil {
			return oauth2.Arguments{}
		}
		return a
	}
	if sr.Form == nil {
		sr.Form = url.Values{}
	}
	return &oauth2.Request{
		ID:                            sr.ID,
		RequestedAt:                   sr.RequestedAt,
		Client:                        client,
		RequestedScope:                nonNil(sr.RequestedScope),
		GrantedScope:                  nonNil(sr.GrantedScope),
		RequestedAudience:             nonNil(sr.RequestedAudience),
		GrantedAudience:               nonNil(sr.GrantedAudience),
		RequestedResource:             nonNil(sr.RequestedResource),
		GrantedResource:               nonNil(sr.GrantedResource),
		Form:                          sr.Form,
		Session:                       session,
		RequestedAuthorizationDetails: sr.RequestedAuthorizationDetails,
		GrantedAuthorizationDetails:   sr.GrantedAuthorizationDetails,
		Claims:                        sr.Claims,
	}, nil
}

// expiryFor is the row expiry for a token kind: the session's expiry for that token type, or now+fallback.
func (s *store) expiryFor(kind string, r oauth2.Requester, fallback time.Duration) int64 {
	var tt oauth2.TokenType
	switch kind {
	case kindAccess:
		tt = oauth2.AccessToken
	case kindRefresh:
		tt = oauth2.RefreshToken
	default:
		tt = oauth2.AuthorizeCode
	}
	if sess := r.GetSession(); sess != nil {
		if exp := sess.GetExpiresAt(tt); !exp.IsZero() {
			return exp.Unix()
		}
	}
	return s.now().Add(fallback).Unix()
}

func (s *store) createSession(ctx context.Context, kind, signature, accessSignature string, r oauth2.Requester) error {
	reqJSON, sessJSON, err := encodeRequest(r)
	if err != nil {
		return err
	}
	clientID := ""
	if c := r.GetClient(); c != nil {
		clientID = c.GetID()
	}
	subject := ""
	if sess := r.GetSession(); sess != nil {
		subject = sess.GetSubject()
	}
	fallback := s.config.AuthorizeCodeLifespan
	switch kind {
	case kindAccess:
		fallback = s.config.AccessTokenLifespan
	case kindRefresh:
		fallback = s.config.RefreshTokenLifespan
	}
	_, err = s.q(ctx).ExecContext(ctx,
		`INSERT INTO oauth2_tokens (kind, signature, request_id, client_id, subject, active, access_signature,
			request_json, session_json, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)`,
		kind, signature, r.GetID(), clientID, subject, accessSignature, reqJSON, sessJSON,
		s.now().Unix(), s.expiryFor(kind, r, fallback))
	return err
}

// getSession loads a session row. active reports the row's active flag; the caller maps an inactive row
// to the right error while still returning the request.
func (s *store) getSession(ctx context.Context, kind, signature string, session oauth2.Session) (req *oauth2.Request, active bool, err error) {
	var clientID, reqJSON, sessJSON string
	var act int
	err = s.q(ctx).QueryRowContext(ctx,
		`SELECT client_id, request_json, session_json, active FROM oauth2_tokens WHERE kind = ? AND signature = ?`,
		kind, signature).Scan(&clientID, &reqJSON, &sessJSON, &act)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, oauth2.ErrNotFound
	}
	if err != nil {
		return nil, false, err
	}
	req, err = s.decodeRequest(ctx, clientID, reqJSON, sessJSON, session)
	if err != nil {
		return nil, false, err
	}
	return req, act == 1, nil
}

func (s *store) deleteSession(ctx context.Context, kind, signature string) error {
	_, err := s.q(ctx).ExecContext(ctx, `DELETE FROM oauth2_tokens WHERE kind = ? AND signature = ?`, kind, signature)
	return err
}

// CreateAuthorizeCodeSession implements oauth2 AuthorizeCodeStorage.
func (s *store) CreateAuthorizeCodeSession(ctx context.Context, signature string, r oauth2.Requester) error {
	return s.createSession(ctx, kindCode, signature, "", r)
}

// GetAuthorizeCodeSession implements oauth2 AuthorizeCodeStorage.
func (s *store) GetAuthorizeCodeSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.Requester, error) {
	req, active, err := s.getSession(ctx, kindCode, signature, session)
	if err != nil {
		return nil, err
	}
	if !active {
		return req, oauth2.ErrInvalidatedAuthorizeCode
	}
	return req, nil
}

// InvalidateAuthorizeCodeSession implements oauth2 AuthorizeCodeStorage.
func (s *store) InvalidateAuthorizeCodeSession(ctx context.Context, signature string) error {
	res, err := s.q(ctx).ExecContext(ctx,
		`UPDATE oauth2_tokens SET active = 0 WHERE kind = ? AND signature = ? AND active = 1`, kindCode, signature)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var exists int
		if err := s.q(ctx).QueryRowContext(ctx,
			`SELECT COUNT(*) FROM oauth2_tokens WHERE kind = ? AND signature = ?`, kindCode, signature).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return oauth2.ErrNotFound
		}
		return oauth2.ErrInvalidatedAuthorizeCode
	}
	return nil
}

// CreatePKCERequestSession implements pkce.Storage.
func (s *store) CreatePKCERequestSession(ctx context.Context, signature string, r oauth2.Requester) error {
	return s.createSession(ctx, kindPKCE, signature, "", r)
}

// GetPKCERequestSession implements pkce.Storage.
func (s *store) GetPKCERequestSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.Requester, error) {
	req, _, err := s.getSession(ctx, kindPKCE, signature, session)
	if err != nil {
		return nil, err
	}
	return req, nil
}

// DeletePKCERequestSession implements pkce.Storage.
func (s *store) DeletePKCERequestSession(ctx context.Context, signature string) error {
	return s.deleteSession(ctx, kindPKCE, signature)
}

// CreateAccessTokenSession implements oauth2 AccessTokenStorage.
func (s *store) CreateAccessTokenSession(ctx context.Context, signature string, r oauth2.Requester) error {
	return s.createSession(ctx, kindAccess, signature, "", r)
}

// GetAccessTokenSession implements oauth2 AccessTokenStorage. Revoked access tokens are deleted, so a
// revoked token is not found.
func (s *store) GetAccessTokenSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.Requester, error) {
	req, active, err := s.getSession(ctx, kindAccess, signature, session)
	if err != nil {
		return nil, err
	}
	if !active {
		return nil, oauth2.ErrNotFound
	}
	return req, nil
}

// DeleteAccessTokenSession implements oauth2 AccessTokenStorage.
func (s *store) DeleteAccessTokenSession(ctx context.Context, signature string) error {
	return s.deleteSession(ctx, kindAccess, signature)
}

// CreateRefreshTokenSession implements oauth2 RefreshTokenStorage.
func (s *store) CreateRefreshTokenSession(ctx context.Context, signature, accessSignature string, r oauth2.Requester) error {
	return s.createSession(ctx, kindRefresh, signature, accessSignature, r)
}

// GetRefreshTokenSession implements oauth2 RefreshTokenStorage.
func (s *store) GetRefreshTokenSession(ctx context.Context, signature string, session oauth2.Session) (oauth2.Requester, error) {
	req, active, err := s.getSession(ctx, kindRefresh, signature, session)
	if err != nil {
		return nil, err
	}
	if !active {
		return req, oauth2.ErrInactiveToken
	}
	return req, nil
}

// UpdateRefreshTokenSession implements oauth2 RefreshTokenStorage.
func (s *store) UpdateRefreshTokenSession(ctx context.Context, signature string, r oauth2.Requester) error {
	reqJSON, sessJSON, err := encodeRequest(r)
	if err != nil {
		return err
	}
	res, err := s.q(ctx).ExecContext(ctx,
		`UPDATE oauth2_tokens SET request_json = ?, session_json = ? WHERE kind = ? AND signature = ?`,
		reqJSON, sessJSON, kindRefresh, signature)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return oauth2.ErrNotFound
	}
	return nil
}

// DeleteRefreshTokenSession implements oauth2 RefreshTokenStorage.
func (s *store) DeleteRefreshTokenSession(ctx context.Context, signature string) error {
	return s.deleteSession(ctx, kindRefresh, signature)
}

// RotateRefreshToken implements oauth2 RefreshTokenStorage: it deactivates the refresh token and revokes
// the grant's access tokens.
func (s *store) RotateRefreshToken(ctx context.Context, requestID, signature string) error {
	var active int
	err := s.q(ctx).QueryRowContext(ctx,
		`SELECT active FROM oauth2_tokens WHERE kind = ? AND signature = ?`, kindRefresh, signature).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return oauth2.ErrNotFound
	}
	if err != nil {
		return err
	}
	if active == 0 {
		return oauth2.ErrInactiveToken
	}
	if _, err := s.q(ctx).ExecContext(ctx,
		`UPDATE oauth2_tokens SET active = 0 WHERE kind = ? AND signature = ?`, kindRefresh, signature); err != nil {
		return err
	}
	return s.RevokeAccessToken(ctx, requestID)
}

// RevokeRefreshToken implements oauth2 TokenRevocationStorage: every refresh token of the grant.
func (s *store) RevokeRefreshToken(ctx context.Context, requestID string) error {
	_, err := s.q(ctx).ExecContext(ctx,
		`UPDATE oauth2_tokens SET active = 0 WHERE kind = ? AND request_id = ?`, kindRefresh, requestID)
	return err
}

// RevokeAccessToken implements oauth2 TokenRevocationStorage: every access token of the grant.
func (s *store) RevokeAccessToken(ctx context.Context, requestID string) error {
	_, err := s.q(ctx).ExecContext(ctx,
		`DELETE FROM oauth2_tokens WHERE kind = ? AND request_id = ?`, kindAccess, requestID)
	return err
}

// revokeGrant ends a grant: its refresh and access tokens.
func (s *store) revokeGrant(ctx context.Context, requestID string) error {
	if err := s.RevokeRefreshToken(ctx, requestID); err != nil {
		return err
	}
	return s.RevokeAccessToken(ctx, requestID)
}

// ---- client ID metadata documents ----

// GetClientIDMetadataDocument implements oauth2.ClientIDMetadataDocumentStorage.
func (s *store) GetClientIDMetadataDocument(ctx context.Context, id string) (*oauth2.ClientIDMetadataDocumentRecord, error) {
	var b string
	err := s.q(ctx).QueryRowContext(ctx, `SELECT record_json FROM cimd_documents WHERE id = ?`, id).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, oauth2.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var rec oauth2.ClientIDMetadataDocumentRecord
	if err := json.Unmarshal([]byte(b), &rec); err != nil {
		return nil, fmt.Errorf("decoding client metadata document %s: %w", id, err)
	}
	return &rec, nil
}

// SetClientIDMetadataDocument implements oauth2.ClientIDMetadataDocumentStorage.
func (s *store) SetClientIDMetadataDocument(ctx context.Context, rec *oauth2.ClientIDMetadataDocumentRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = s.q(ctx).ExecContext(ctx,
		`INSERT INTO cimd_documents (id, domain, record_json, expires_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT (id) DO UPDATE SET domain = excluded.domain, record_json = excluded.record_json,
		   expires_at = excluded.expires_at`,
		rec.ID, rec.Domain, string(b), rec.ExpiresAt.Unix())
	return err
}

// DeleteClientIDMetadataDocument implements oauth2.ClientIDMetadataDocumentStorage.
func (s *store) DeleteClientIDMetadataDocument(ctx context.Context, id string) error {
	_, err := s.q(ctx).ExecContext(ctx, `DELETE FROM cimd_documents WHERE id = ?`, id)
	return err
}

// DeleteExpiredClientIDMetadataDocuments implements oauth2.ClientIDMetadataDocumentStorage.
func (s *store) DeleteExpiredClientIDMetadataDocuments(ctx context.Context, before time.Time) error {
	_, err := s.q(ctx).ExecContext(ctx, `DELETE FROM cimd_documents WHERE expires_at < ?`, before.Unix())
	return err
}

// RevokeClientIDMetadataDocumentRefreshTokens implements oauth2.ClientIDMetadataDocumentStorage.
func (s *store) RevokeClientIDMetadataDocumentRefreshTokens(ctx context.Context, id string) error {
	_, err := s.q(ctx).ExecContext(ctx,
		`UPDATE oauth2_tokens SET active = 0 WHERE kind = ? AND client_id = ?`, kindRefresh, id)
	return err
}

// CountClientIDMetadataDocuments implements oauth2.ClientIDMetadataDocumentStorage.
func (s *store) CountClientIDMetadataDocuments(ctx context.Context, domain string) (int, error) {
	var n int
	err := s.q(ctx).QueryRowContext(ctx, `SELECT COUNT(*) FROM cimd_documents WHERE domain = ?`, domain).Scan(&n)
	return n, err
}

// ---- upstream login and consent state ----

// Kinds of upstream login. The callback finishes a login according to the kind recorded when it started.
const (
	// loginMCP authorizes an MCP client: the callback leads to the consent page.
	loginMCP = "mcp"
	// loginWeb signs a browser in to the web UI: the callback starts a web session.
	loginWeb = "web"
)

type upstreamLogin struct {
	// Kind is loginMCP or loginWeb.
	Kind         string
	BindingHash  string
	Nonce        string
	PKCEVerifier string
	// AuthorizeQuery is the MCP client's authorization request; empty for a web login.
	AuthorizeQuery string
	// Next is where a web login returns to, a path on this site; empty for an MCP authorization.
	Next string
}

// createUpstreamLogin records a login in progress, failing with errStoreFull when maxPendingLogins are
// already pending.
func (s *store) createUpstreamLogin(ctx context.Context, state string, l upstreamLogin, ttl time.Duration) error {
	now := s.now()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO upstream_logins (state_hash, kind, binding_hash, nonce, pkce_verifier, authorize_query, next_path, expires_at)
		 SELECT ?, ?, ?, ?, ?, ?, ?, ?
		 WHERE (SELECT COUNT(*) FROM upstream_logins WHERE expires_at > ?) < ?`,
		sha256Hex(state), l.Kind, l.BindingHash, l.Nonce, l.PKCEVerifier, l.AuthorizeQuery, l.Next, now.Add(ttl).Unix(),
		now.Unix(), maxPendingLogins)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errStoreFull
	}
	return nil
}

// takeUpstreamLogin returns and deletes the login started with state. A state is good for one callback.
func (s *store) takeUpstreamLogin(ctx context.Context, state string) (upstreamLogin, bool, error) {
	var l upstreamLogin
	err := s.db.QueryRowContext(ctx,
		`DELETE FROM upstream_logins WHERE state_hash = ? AND expires_at > ?
		 RETURNING kind, binding_hash, nonce, pkce_verifier, authorize_query, next_path`,
		sha256Hex(state), s.now().Unix()).Scan(&l.Kind, &l.BindingHash, &l.Nonce, &l.PKCEVerifier, &l.AuthorizeQuery, &l.Next)
	if errors.Is(err, sql.ErrNoRows) {
		return l, false, nil
	}
	return l, err == nil, err
}

type consentRequest struct {
	BindingHash    string
	AuthorizeQuery string
	Identity       Identity
	// ShownAt is when the consent page was first shown, zero if never.
	ShownAt time.Time
}

func (s *store) createConsentRequest(ctx context.Context, id string, c consentRequest, ttl time.Duration) error {
	ib, err := json.Marshal(c.Identity)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO consent_requests (id_hash, binding_hash, authorize_query, identity_json, expires_at)
		 VALUES (?, ?, ?, ?, ?)`,
		sha256Hex(id), c.BindingHash, c.AuthorizeQuery, string(ib), s.now().Add(ttl).Unix())
	return err
}

func scanConsent(row *sql.Row) (consentRequest, bool, error) {
	var c consentRequest
	var ib string
	var shown int64
	err := row.Scan(&c.BindingHash, &c.AuthorizeQuery, &ib, &shown)
	if shown > 0 {
		c.ShownAt = time.UnixMilli(shown)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return c, false, nil
	}
	if err != nil {
		return c, false, err
	}
	if err := json.Unmarshal([]byte(ib), &c.Identity); err != nil {
		return c, false, err
	}
	return c, true, nil
}

func (s *store) getConsentRequest(ctx context.Context, id string) (consentRequest, bool, error) {
	return scanConsent(s.db.QueryRowContext(ctx,
		`SELECT binding_hash, authorize_query, identity_json, shown_at FROM consent_requests WHERE id_hash = ? AND expires_at > ?`,
		sha256Hex(id), s.now().Unix()))
}

// markConsentShown records when the consent page was first shown.
func (s *store) markConsentShown(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE consent_requests SET shown_at = ? WHERE id_hash = ? AND shown_at = 0`,
		s.now().UnixMilli(), sha256Hex(id))
	return err
}

// takeConsentRequest returns and deletes a consent request; a consent decision is made once.
func (s *store) takeConsentRequest(ctx context.Context, id string) (consentRequest, bool, error) {
	return scanConsent(s.db.QueryRowContext(ctx,
		`DELETE FROM consent_requests WHERE id_hash = ? AND expires_at > ?
		 RETURNING binding_hash, authorize_query, identity_json, shown_at`,
		sha256Hex(id), s.now().Unix()))
}

func (s *store) recordConsentGrant(ctx context.Context, subject, clientID string, scopes []string) error {
	b, err := json.Marshal(scopes)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO consent_grants (subject, client_id, scopes, granted_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT (subject, client_id) DO UPDATE SET scopes = excluded.scopes, granted_at = excluded.granted_at`,
		subject, clientID, string(b), s.now().Unix())
	return err
}

// ---- web sessions ----

// createWebSession stores a web session for id, keyed by the hash of its ID, until expires.
func (s *store) createWebSession(ctx context.Context, sessionID string, id Identity, expires time.Time) error {
	ib, err := json.Marshal(id)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO web_sessions (id_hash, subject, identity_json, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		sha256Hex(sessionID), id.Subject, string(ib), s.now().Unix(), expires.Unix())
	return err
}

// getWebSession returns the identity of an unexpired web session.
func (s *store) getWebSession(ctx context.Context, sessionID string) (Identity, bool, error) {
	var id Identity
	var ib string
	err := s.db.QueryRowContext(ctx,
		`SELECT identity_json FROM web_sessions WHERE id_hash = ? AND expires_at > ?`,
		sha256Hex(sessionID), s.now().Unix()).Scan(&ib)
	if errors.Is(err, sql.ErrNoRows) {
		return id, false, nil
	}
	if err != nil {
		return id, false, err
	}
	if err := json.Unmarshal([]byte(ib), &id); err != nil {
		return id, false, fmt.Errorf("decoding web session: %w", err)
	}
	return id, true, nil
}

// deleteWebSession ends a web session.
func (s *store) deleteWebSession(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM web_sessions WHERE id_hash = ?`, sha256Hex(sessionID))
	return err
}

// ---- retention ----

// sweep deletes expired state. Registered clients that never obtained a token are removed after a day, and
// clients unused for longer than idle are removed: neither can hold a live grant.
func (s *store) sweep(ctx context.Context, idle time.Duration) error {
	now := s.now().Unix()
	stmts := []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM oauth2_tokens WHERE expires_at < ?`, []any{now}},
		{`DELETE FROM oauth2_jtis WHERE expires_at < ?`, []any{now}},
		{`DELETE FROM oauth2_pkce_challenges WHERE expires_at < ?`, []any{now}},
		{`DELETE FROM upstream_logins WHERE expires_at < ?`, []any{now}},
		{`DELETE FROM consent_requests WHERE expires_at < ?`, []any{now}},
		{`DELETE FROM web_sessions WHERE expires_at <= ?`, []any{now}},
		{`DELETE FROM oauth2_clients WHERE last_used_at = 0 AND created_at < ?
		    AND NOT EXISTS (SELECT 1 FROM oauth2_tokens t WHERE t.client_id = oauth2_clients.id)`,
			[]any{now - int64((24 * time.Hour).Seconds())}},
		{`DELETE FROM oauth2_clients WHERE last_used_at > 0 AND last_used_at < ?
		    AND NOT EXISTS (SELECT 1 FROM oauth2_tokens t WHERE t.client_id = oauth2_clients.id AND t.active = 1)`,
			[]any{now - int64(idle.Seconds())}},
	}
	var errs []error
	for _, st := range stmts {
		if _, err := s.db.ExecContext(ctx, st.sql, st.args...); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
