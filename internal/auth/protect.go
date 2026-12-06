package auth

import (
	"context"
	"net/http"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
)

// Identity is the user (and client) an access token was issued to.
type Identity struct {
	// Subject is the upstream provider's subject identifier, stable for the user.
	Subject string `json:"sub"`
	// Username is the user's preferred name at the upstream provider (preferred_username, eppn or email).
	Username string `json:"username,omitempty"`
	Email    string `json:"email,omitempty"`
	Name     string `json:"name,omitempty"`
	// IdP is the identity provider the user signed in through (CILogon's idp claim).
	IDP string `json:"idp,omitempty"`
	// Groups are the user's groups at login.
	Groups []string `json:"groups,omitempty"`
	// ClientID identifies the MCP client the token was issued to. Set only on requests through Protect.
	ClientID string `json:"-"`
	// Scopes are the scopes granted to the token. Set only on requests through Protect.
	Scopes []string `json:"-"`
	// ExpiresAt is when the access token expires. Set only on requests through Protect.
	ExpiresAt time.Time `json:"-"`
}

type identityKey struct{}

// IdentityFrom returns the identity Protect attached to a request's context.
func IdentityFrom(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}

// WithIdentity returns ctx carrying id, as Protect does. For tests of handlers behind Protect.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, id)
}

// Session extra claim names.
const (
	extraEmail    = "email"
	extraName     = "name"
	extraUsername = "username"
	extraGroups   = "groups"
	extraIDP      = "idp"
)

func newSession(id Identity) *oauth2.DefaultSession {
	groups := make([]any, len(id.Groups))
	for i, g := range id.Groups {
		groups[i] = g
	}
	return &oauth2.DefaultSession{
		Subject:  id.Subject,
		Username: id.Username,
		Extra: map[string]any{
			extraEmail:    id.Email,
			extraName:     id.Name,
			extraUsername: id.Username,
			extraGroups:   groups,
			extraIDP:      id.IDP,
		},
	}
}

func identityFromSession(s oauth2.Session) Identity {
	id := Identity{}
	if s == nil {
		return id
	}
	id.Subject = s.GetSubject()
	id.Username = s.GetUsername()
	ds, ok := s.(*oauth2.DefaultSession)
	if !ok {
		return id
	}
	str := func(k string) string { v, _ := ds.Extra[k].(string); return v }
	id.Email = str(extraEmail)
	id.Name = str(extraName)
	id.IDP = str(extraIDP)
	if id.Username == "" {
		id.Username = str(extraUsername)
	}
	id.Groups = groupList(ds.Extra[extraGroups])
	return id
}

// groupList reads a groups claim: a JSON array of strings, or one string of whitespace- or comma-separated
// names.
func groupList(v any) []string {
	var out []string
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	switch t := v.(type) {
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok {
				add(s)
			}
		}
	case []string:
		for _, s := range t {
			add(s)
		}
	case string:
		for _, s := range strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
			add(s)
		}
	}
	return out
}

// Protect requires a valid access token for this resource, carrying the inventory:read scope, issued to a
// user whose groups are still allowed. Requests without one get 401 (or 403 for a token lacking the scope)
// with an RFC 6750 / RFC 9728 WWW-Authenticate challenge naming the protected resource metadata. next sees
// the caller's Identity through IdentityFrom.
func (p *Provider) Protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		scheme, token, err := oauth2.AuthorizationCredentialFromRequest(r)
		if err != nil {
			p.challenge(w, r, err, true)
			return
		}
		if token == "" || !strings.EqualFold(scheme, oauth2.BearerAccessToken) {
			// No access token: a challenge without error information (RFC 6750 section 3.1).
			p.challenge(w, r, oauth2.ErrInvalidToken.WithHint("An access token is required."), false)
			return
		}
		session := &oauth2.DefaultSession{}
		use, ar, err := p.oauth.IntrospectToken(ctx, token, oauth2.AccessToken, session)
		if err != nil {
			if rfc := oauth2.ErrorToRFC6749Error(err); rfc.ErrorField == oauth2.ErrServerError.ErrorField {
				p.log.Error("auth_introspect_failed", "error", rfc.DebugField)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
				return
			}
			// Unknown, revoked, expired, or a signature that does not verify: all are invalid_token
			// (RFC 6750 section 3.1), and the client cannot tell them apart.
			err = oauth2.ErrInvalidToken.WithHint("The access token is unknown, expired, revoked or malformed.").WithWrap(err)
		} else if use != oauth2.AccessToken {
			err = oauth2.ErrInvalidToken.WithHint("The credential is not an access token.")
		}
		if err == nil {
			_, err = oauth2.ValidateBearerAuthorization(ctx, p.ocfg, p.store, r, ar, token, oauth2.BearerAuthorization{
				Audiences: []string{p.cfg.resource()},
				Scopes:    []string{ScopeRead},
			})
		}
		var id Identity
		if err == nil {
			id = identityFromSession(ar.GetSession())
			if !p.identityAllowed(id) {
				err = oauth2.ErrInvalidToken.WithHint("The user is no longer authorized.")
			}
		}
		if err != nil {
			p.challenge(w, r, err, true)
			return
		}
		id.ClientID = ar.GetClient().GetID()
		id.Scopes = append([]string(nil), ar.GetGrantedScopes()...)
		id.ExpiresAt = ar.GetSession().GetExpiresAt(oauth2.AccessToken)
		next.ServeHTTP(w, r.WithContext(WithIdentity(ctx, id)))
	})
}

// challenge writes a 401/403 with the WWW-Authenticate header. withBody adds the OAuth error as JSON.
func (p *Provider) challenge(w http.ResponseWriter, r *http.Request, err error, withBody bool) {
	rfc := p.oauth.WriteBearerAuthorizationChallenge(r.Context(), w, r, err)
	w.Header().Set("Cache-Control", "no-store")
	status := rfc.CodeField
	if status != http.StatusForbidden && status != http.StatusBadRequest {
		status = http.StatusUnauthorized
	}
	if !withBody {
		w.WriteHeader(status)
		return
	}
	writeJSON(w, status, map[string]string{"error": rfc.ErrorField, "error_description": rfc.GetDescription()})
}
