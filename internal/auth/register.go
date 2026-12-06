package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"authelia.com/provider/oauth2"
	"golang.org/x/crypto/bcrypt"
)

const (
	maxRedirectURIs = 10
	maxClientName   = 200
	// clientSecretCost is the bcrypt cost of registered client secrets. The secrets are 256-bit random
	// values, so the cost guards nothing a lower one would not; it is kept modest because registration is
	// unauthenticated.
	clientSecretCost = 10
)

// registrationRequest is the RFC 7591 metadata this server honours; everything else is ignored.
type registrationRequest struct {
	RedirectURIs            []string        `json:"redirect_uris"`
	TokenEndpointAuthMethod string          `json:"token_endpoint_auth_method"`
	GrantTypes              []string        `json:"grant_types"`
	ResponseTypes           []string        `json:"response_types"`
	ClientName              string          `json:"client_name"`
	ClientURI               string          `json:"client_uri"`
	Scope                   json.RawMessage `json:"scope"`
	ApplicationType         string          `json:"application_type"`
}

// registrationError is an RFC 7591 section 3.2.2 error.
type registrationError struct{ code, desc string }

func invalidMetadata(desc string) *registrationError {
	return &registrationError{"invalid_client_metadata", desc}
}

// clientMetadata checks a registration request and returns the metadata to store, with defaults applied and
// this server's scope policy.
func clientMetadata(req *registrationRequest) (*oauth2.ClientRegistrationMetadata, *registrationError) {
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > maxRedirectURIs {
		return nil, &registrationError{"invalid_redirect_uri", fmt.Sprintf("between 1 and %d redirect_uris are required", maxRedirectURIs)}
	}
	for _, u := range req.RedirectURIs {
		if err := validateRedirectURI(u); err != nil {
			return nil, &registrationError{"invalid_redirect_uri", err.Error()}
		}
	}
	// RFC 7591 defaults to client_secret_basic. Here the default is a public client: MCP clients are native
	// or browser applications that cannot keep a secret, and a public client costs no secret hashing on
	// this unauthenticated endpoint. A client wanting a secret asks for one, and the response always
	// states the method registered.
	method := req.TokenEndpointAuthMethod
	if method == "" {
		method = "none"
	}
	if !slices.Contains([]string{"none", "client_secret_basic", "client_secret_post"}, method) {
		return nil, invalidMetadata("token_endpoint_auth_method must be none, client_secret_basic or client_secret_post")
	}
	grants := req.GrantTypes
	if len(grants) == 0 {
		grants = []string{"authorization_code", "refresh_token"}
	}
	for _, g := range grants {
		if g != "authorization_code" && g != "refresh_token" {
			return nil, invalidMetadata("grant_types may only contain authorization_code and refresh_token")
		}
	}
	if !slices.Contains(grants, "authorization_code") {
		return nil, invalidMetadata("grant_types must include authorization_code")
	}
	responses := req.ResponseTypes
	if len(responses) == 0 {
		responses = []string{"code"}
	}
	if len(responses) != 1 || responses[0] != "code" {
		return nil, invalidMetadata(`response_types must be ["code"]`)
	}
	if utf8.RuneCountInString(req.ClientName) > maxClientName {
		return nil, invalidMetadata("client_name is too long")
	}
	if req.ClientURI != "" {
		if u, err := url.Parse(req.ClientURI); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || !isASCII(u.Hostname()) {
			return nil, invalidMetadata("client_uri must be an https URL with an ASCII host and no user information")
		}
	}
	if t := req.ApplicationType; t != "" && t != "web" && t != "native" {
		return nil, invalidMetadata("application_type must be web or native")
	}
	return &oauth2.ClientRegistrationMetadata{
		RedirectURIs:            req.RedirectURIs,
		TokenEndpointAuthMethod: method,
		GrantTypes:              grants,
		ResponseTypes:           responses,
		ClientName:              sanitizeDisplay(req.ClientName, maxClientName),
		ClientURI:               req.ClientURI,
		ApplicationType:         inferApplicationType(req.ApplicationType, req.RedirectURIs),
		Scope:                   strings.Join(requestableScopes(), " "),
	}, nil
}

// handleRegister serves RFC 7591 dynamic client registration. Anyone may register a client; what a client
// can obtain still requires a user in an allowed group to sign in and consent. Public clients
// (token_endpoint_auth_method "none") get no secret and must use PKCE, as every client must.
func (p *Provider) handleRegister(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "invalid_client_metadata", "error_description": "the request must be application/json"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req registrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client_metadata", "error_description": "the request body is not a JSON client metadata document"})
		return
	}
	md, rerr := clientMetadata(&req)
	if rerr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": rerr.code, "error_description": rerr.desc})
		return
	}
	method, grants, responses, appType := md.TokenEndpointAuthMethod, md.GrantTypes, md.ResponseTypes, md.ApplicationType
	// Charged only for a registration that would create a client, so a client fixing a rejected request
	// is not locked out by its own mistakes.
	if !p.registerLimit.allow(p.clientAddr(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "temporarily_unavailable", "error_description": "too many client registrations from this address; try again later",
		})
		return
	}
	id := "dcr_" + randomToken(18)
	var secret, secretHash string
	if method != "none" {
		secret = randomToken(32)
		hash, err := bcrypt.GenerateFromPassword([]byte(secret), clientSecretCost)
		if err != nil {
			p.log.Error("auth_register_failed", "error", err.Error())
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
			return
		}
		secretHash = string(hash)
	}
	if err := p.store.createRegisteredClient(ctx, id, secretHash, md); errors.Is(err, errStoreFull) {
		p.log.Warn("auth_unused_clients_full")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable", "error_description": "too many registered clients are waiting to be used; try again later"})
		return
	} else if err != nil {
		p.log.Error("auth_register_failed", "error", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	p.log.Info("auth_client_registered", "client_id", id, "client_name", md.ClientName, "auth_method", method)

	resp := map[string]any{
		"client_id":                  id,
		"client_id_issued_at":        p.store.now().Unix(),
		"redirect_uris":              md.RedirectURIs,
		"token_endpoint_auth_method": method,
		"grant_types":                grants,
		"response_types":             responses,
		"scope":                      md.Scope,
	}
	if md.ClientName != "" {
		resp["client_name"] = md.ClientName
	}
	if req.ClientURI != "" {
		resp["client_uri"] = req.ClientURI
	}
	if appType != "" {
		resp["application_type"] = appType
	}
	if secret != "" {
		resp["client_secret"] = secret
		resp["client_secret_expires_at"] = 0
	}
	writeJSON(w, http.StatusCreated, resp)
}

// validateRedirectURI accepts https URIs, http URIs on the loopback interface (RFC 8252 section 7.3), and
// private-use URI schemes of native apps (RFC 8252 section 7.1). Fragments are never allowed.
func validateRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() {
		return fmt.Errorf("redirect URI %q is not an absolute URI", raw)
	}
	// User information before the host is how https://claude.ai@evil.example/ reads as claude.ai.
	if u.User != nil || strings.Contains(u.Host, "@") {
		return fmt.Errorf("redirect URI %q has user information", raw)
	}
	if !isASCII(raw) {
		return fmt.Errorf("redirect URI %q is not ASCII; use the punycode form of the host", raw)
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("redirect URI %q has a fragment", raw)
	}
	switch scheme := strings.ToLower(u.Scheme); scheme {
	case "https":
		if u.Host == "" {
			return fmt.Errorf("redirect URI %q has no host", raw)
		}
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && !strings.EqualFold(host, "localhost") {
			return fmt.Errorf("redirect URI %q: plain http is only allowed for loopback addresses", raw)
		}
	case "javascript", "data", "file", "vbscript", "blob", "about", "ftp", "ws", "wss":
		return fmt.Errorf("redirect URI %q uses a forbidden scheme", raw)
	}
	return nil
}
