package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/handler/cimd"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/rfc7591"
)

// Paths served by Register. The authorization server endpoints live under /mcp/oauth2/, clear of the
// /oauth2/ of a login proxy in front of the inventory. The upstream callback is callbackPath unless
// OIDC_CALLBACK_PATH moves it (Config.callback).
const (
	mcpPath              = "/mcp"
	oauthPrefix          = "/mcp/oauth2"
	authorizePath        = oauthPrefix + "/authorize"
	tokenPath            = oauthPrefix + "/token"
	registerPath         = oauthPrefix + "/register"
	revokePath           = oauthPrefix + "/revoke"
	callbackPath         = oauthPrefix + "/callback"
	consentPath          = oauthPrefix + "/consent"
	wellKnownPRM         = "/.well-known/oauth-protected-resource"
	wellKnownPRMResource = wellKnownPRM + mcpPath
	wellKnownAS          = "/.well-known/oauth-authorization-server"
	webLoginPath         = "/auth/login"
	webLogoutPath        = "/auth/logout"

	// defaultConsentDelay defeats double-click hijacking: an approval arriving sooner after the consent
	// page was first shown is refused and the page shown again.
	defaultConsentDelay = time.Second
	// loginTTL bounds how long a browser may take from the authorize request through CILogon and the
	// consent page.
	loginTTL = 15 * time.Minute
	// sweepInterval is how often expired state is deleted.
	sweepInterval = 10 * time.Minute
)

// ScopeRead is the one scope the inventory's MCP endpoint requires: read the inventory.
const ScopeRead = "inventory:read"

const scopeOfflineAccess = "offline_access"

// advertisedScopes are published in the metadata documents.
var advertisedScopes = []string{ScopeRead, scopeOfflineAccess}

// deprecatedScopes were advertised once and are not any more. They stay requestable so that a grant still
// carrying one can refresh: a client's allowed scopes are recomputed from this list on every authorize and
// refresh, so dropping a scope from it would fail every live grant that holds it. A scope may leave this
// list once AUTH_REFRESH_TOKEN_TTL has passed since it was last granted, which bounds every grant's
// lifetime.
var deprecatedScopes []string

// requestableScopes is the scope set every client may request.
func requestableScopes() []string {
	return append(slices.Clone(advertisedScopes), deprecatedScopes...)
}

// clientAuthMethods are the token and revocation endpoint authentication methods: "none" for public
// clients, a secret for registered confidential ones.
var clientAuthMethods = []string{"none", "client_secret_basic", "client_secret_post"}

// Provider is the inventory's OAuth 2.1 authorization server and the bearer-token guard for /mcp.
type Provider struct {
	cfg   Config
	log   *slog.Logger
	db    *sql.DB
	store *store
	ocfg  *oauth2.Config
	oauth oauth2.Provider
	up    *upstream

	csrfKey    []byte
	bindingKey []byte
	// consentDelay is how long the consent page must have been shown before an approval counts.
	consentDelay time.Duration

	registerLimit  *limiter
	tokenLimit     *limiter
	authorizeLimit *limiter

	warnUntrustedProxy sync.Once

	cancel    context.CancelFunc
	done      chan struct{}
	closeOnce sync.Once
}

// New opens the authorization server's database, composes the OAuth framework, and starts the background
// sweep of expired state, which runs until ctx is cancelled or Close is called. It does not contact the
// upstream OpenID provider; discovery happens on the first login.
func New(ctx context.Context, cfg Config, logger *slog.Logger) (*Provider, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.PublicURL == "" || len(cfg.KEKs) == 0 || len(cfg.AllowedGroups) == 0 {
		return nil, errors.New("auth: incomplete configuration; build it with LoadConfig")
	}
	db, err := openStore(ctx, cfg.DBPath)
	if err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	keys, err := loadKeys(ctx, db, cfg, logger)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("auth: %w", err)
	}
	consentDelay := cfg.consentDelay
	switch {
	case consentDelay == 0:
		consentDelay = defaultConsentDelay
	case consentDelay < 0:
		consentDelay = 0
	}
	p := &Provider{
		cfg:            cfg,
		log:            logger,
		db:             db,
		csrfKey:        keys.csrf,
		bindingKey:     keys.binding,
		consentDelay:   consentDelay,
		registerLimit:  newLimiter(registrationsPerHour/3600.0, registrationBurst),
		tokenLimit:     newLimiter(tokenRequestsPerMinute/60.0, tokenRequestBurst),
		authorizeLimit: newLimiter(authorizeRequestsPerMinute/60.0, authorizeRequestBurst),
		up:             newUpstream(cfg),
	}
	now := cfg.now
	if now == nil {
		now = time.Now
	}
	p.store = &store{db: db, clientScopes: requestableScopes(), resource: cfg.resource(), now: now}

	ocfg := &oauth2.Config{
		AccessTokenLifespan:   cfg.AccessTokenLifetime,
		RefreshTokenLifespan:  cfg.RefreshTokenLifetime,
		AuthorizeCodeLifespan: cfg.AuthCodeLifetime,
		Issuer:                cfg.PublicURL,
		EndpointURLs: oauth2.EndpointURLs{
			Authorization: cfg.PublicURL + authorizePath,
			Token:         cfg.PublicURL + tokenPath,
			Revocation:    cfg.PublicURL + revokePath,
			Registration:  cfg.PublicURL + registerPath,
		},
		GlobalSecret:         keys.global,
		RotatedGlobalSecrets: keys.previousGlobal,
		ScopeStrategy:        oauth2.ExactScopeStrategy,
		AudienceStrategy:     oauth2.ExactAudienceStrategy,
		ResourceStrategy:     oauth2.ExactResourceStrategy,
		// Every authorization code grant gets a refresh token, whether or not the client asked for
		// offline_access: MCP clients expect one.
		RefreshTokenScopes: []string{},
		ScopesSupported:    advertisedScopes,
		ProtectedResources: []string{cfg.resource()},
		ProtectedResourceMetadataURL: func(context.Context, *http.Request) string {
			return cfg.PublicURL + wellKnownPRMResource
		},
		// Every client here is self-registered (DCR or a metadata document), so its redirect URI is chosen
		// by whoever registered it. Errors are shown to the user rather than redirected.
		AuthorizeErrorRedirectPolicy:        neverRedirectErrors{},
		AuthorizeErrorFieldResponseStrategy: &htmlAuthorizeErrors{p: p},
		ServiceDocumentation:                cfg.PublicURL + "/",
		// Public clients and registered clients with a secret. No client here has keys, so no JWT client
		// authentication.
		TokenEndpointAuthMethods:      clientAuthMethods,
		RevocationEndpointAuthMethods: clientAuthMethods,
	}
	compose.ApplyOAuth21Profile(ocfg)
	// ApplyOAuth21Profile caps the grant's lifetime at the refresh token lifetime: a grant ends that long
	// after the user logged in at the upstream provider, however often it is refreshed, and the user must
	// sign in again. That is what bounds how long a group membership checked at login stays trusted.
	p.ocfg = ocfg
	p.store.config = ocfg

	cimdClient := cfg.cimdHTTPClient
	if cimdClient == nil {
		cimdClient = oauth2.NewSpecialUseAddressGuardedHTTPClient()
	}
	resolver, err := cimd.NewResolver(cimd.Config{
		Storage:    p.store,
		HTTPClient: cimdClient,
		Validators: []oauth2.ClientRegistrationValidator{localhostTolerantValidator{inner: rfc7591.NewLocalMetadataDocumentValidator(ocfg)}},
		Strategy:   cimdClientStrategy{scopes: requestableScopes(), resource: cfg.resource()},
		Filter:     nativeAppFilter{},
		Policy: func(_ context.Context, id *url.URL) error {
			if !isASCII(id.String()) {
				return oauth2.ErrInvalidClient.WithHint("The client identifier URL is not ASCII.")
			}
			return nil
		},
		Scopes:                   requestableScopes(),
		GrantTypes:               []string{"authorization_code", "refresh_token"},
		ResponseTypes:            []string{"code"},
		TokenEndpointAuthMethods: []string{"none"},
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("auth: client metadata document resolver: %w", err)
	}
	ocfg.ClientIDMetadataDocumentResolver = resolver
	ocfg.ClientIDMetadataDocumentHTTPClient = cimdClient

	strategy := hoauth2.NewHMACCoreStrategy(ocfg, "osginv_%s_")
	p.oauth = compose.Compose(ocfg, p.store, strategy,
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OAuth2PKCEFactory,
		compose.OAuth2TokenIntrospectionFactory,
		compose.OAuth2TokenRevocationFactory,
	)
	if err := compose.ValidateOAuth21Profile(ctx, ocfg); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("auth: configuration does not meet OAuth 2.1: %w", err)
	}

	sweepCtx, cancel := context.WithCancel(ctx)
	p.cancel = cancel
	p.done = make(chan struct{})
	go p.sweepLoop(sweepCtx)
	return p, nil
}

// providerKeys are the secrets a Provider runs with, all from the database's key hierarchy.
type providerKeys struct {
	csrf, binding  []byte
	global         []byte
	previousGlobal [][]byte
}

func loadKeys(ctx context.Context, db *sql.DB, cfg Config, log *slog.Logger) (providerKeys, error) {
	var k providerKeys
	master, err := openMaster(ctx, db, cfg.KEKs, log)
	if err != nil {
		return k, err
	}
	if k.csrf, err = subkey(master, labelCSRF); err != nil {
		return k, err
	}
	if k.binding, err = subkey(master, labelBinding); err != nil {
		return k, err
	}
	// A previous signing secret is kept until every token it could have signed has expired.
	k.global, k.previousGlobal, err = loadSecrets(ctx, db, master, secretOAuthGlobal, cfg.RefreshTokenLifetime+cfg.AccessTokenLifetime)
	clear(master)
	return k, err
}

// Close stops the background sweep and closes the database.
func (p *Provider) Close() error {
	var err error
	p.closeOnce.Do(func() {
		p.cancel()
		<-p.done
		err = p.db.Close()
	})
	return err
}

func (p *Provider) sweepLoop(ctx context.Context) {
	defer close(p.done)
	t := time.NewTicker(sweepInterval)
	defer t.Stop()
	for {
		if err := p.store.sweep(ctx, p.cfg.RefreshTokenLifetime+24*time.Hour); err != nil && ctx.Err() == nil {
			p.log.Warn("auth_sweep_failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// route is one endpoint Register adds. Each does its own checks: none needs a web session.
type route struct {
	pattern string
	handler http.HandlerFunc
}

// routes are the endpoints this package serves: the authorization server, its metadata, and, with web
// login on, the web sign-in and sign-out.
func (p *Provider) routes() []route {
	cors := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			// No credentials are involved (no cookies), so any origin may read these: browser-based MCP
			// clients call them from their own origin.
			w.Header().Set("Access-Control-Allow-Origin", "*")
			h(w, r)
		}
	}
	preflight := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, MCP-Protocol-Version")
		w.Header().Set("Access-Control-Max-Age", "86400")
		w.WriteHeader(http.StatusNoContent)
	}
	var rs []route
	add := func(pattern string, h http.HandlerFunc) { rs = append(rs, route{pattern: pattern, handler: h}) }
	for _, path := range []string{wellKnownPRM, wellKnownPRMResource} {
		add("GET "+path, cors(p.handleProtectedResourceMetadata))
		add("OPTIONS "+path, preflight)
	}
	add("GET "+wellKnownAS, cors(p.handleAuthorizationServerMetadata))
	add("OPTIONS "+wellKnownAS, preflight)
	for _, e := range []struct {
		path string
		h    http.HandlerFunc
	}{{tokenPath, p.handleToken}, {registerPath, p.handleRegister}, {revokePath, p.handleRevoke}} {
		add("POST "+e.path, cors(e.h))
		add("OPTIONS "+e.path, preflight)
	}
	add("GET "+authorizePath, p.handleAuthorize)
	add("POST "+authorizePath, p.handleAuthorize)
	add("GET "+p.cfg.callback(), p.handleCallback)
	add("GET "+consentPath, p.handleConsent)
	add("POST "+consentPath, p.handleConsent)
	if p.cfg.WebLogin {
		add("GET "+webLoginPath, p.handleWebLogin)
		// Every method, so that a GET is refused here rather than served by the UI's catch-all.
		add(webLogoutPath, p.handleWebLogout)
	}
	return rs
}

// Register adds the authorization server and metadata endpoints to mux, and with web login on, the web
// sign-in and sign-out. The /mcp endpoint itself is the caller's: wrap it with Protect.
func (p *Provider) Register(mux *http.ServeMux) {
	for _, rt := range p.routes() {
		mux.HandleFunc(rt.pattern, rt.handler)
	}
}

// handleProtectedResourceMetadata serves RFC 9728 metadata for the /mcp resource, at both the bare
// well-known path and the path-specific one.
func (p *Provider) handleProtectedResourceMetadata(w http.ResponseWriter, _ *http.Request) {
	md := oauth2.ProtectedResourceMetadata{
		Resource:               p.cfg.resource(),
		AuthorizationServers:   []string{p.cfg.PublicURL},
		ScopesSupported:        []string{ScopeRead},
		BearerMethodsSupported: []string{"header"},
		ResourceName:           "OSG Inventory",
		ResourceDocumentation:  p.cfg.PublicURL + "/",
	}
	writeJSON(w, http.StatusOK, md)
}

// handleAuthorizationServerMetadata serves RFC 8414 metadata built from the composed handlers.
func (p *Provider) handleAuthorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	md, err := p.oauth.NewOAuth2AuthorizationServerMetadata(r.Context())
	if err != nil {
		p.log.Error("auth_metadata_failed", "error", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	// Registration is served by this package rather than a framework handler, so the builder does not
	// know about it. Introspection is not served at all.
	md.RegistrationEndpoint = p.cfg.PublicURL + registerPath
	// Request objects (RFC 9101) are refused by the authorization endpoint.
	md.RFC9101JWTSecuredAuthorizationRequestMetadata = nil
	md.IntrospectionEndpoint = ""
	md.IntrospectionEndpointAuthMethodsSupported = nil
	md.IntrospectionEndpointAuthSigningAlgValuesSupported = nil
	w.Header().Set("Cache-Control", "public, max-age=3600")
	p.oauth.WriteDiscoveryResponse(r.Context(), w, md)
}

// handleToken serves the token endpoint: authorization code and refresh token grants.
func (p *Provider) handleToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !p.tokenLimit.allow(p.clientAddr(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "temporarily_unavailable", "error_description": "too many token requests; try again later",
		})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	session := &oauth2.DefaultSession{}
	ar, err := p.oauth.NewAccessRequest(ctx, r, session)
	if err != nil {
		p.log.Info("auth_token_refused", "client_id", r.PostFormValue("client_id"), "grant_type", r.PostFormValue("grant_type"), "error", oauth2.ErrorToRFC6749Error(err).ErrorField, "debug", oauth2.ErrorToRFC6749Error(err).DebugField)
		p.oauth.WriteAccessError(ctx, w, ar, err)
		return
	}
	// A refresh replays the grant made at consent. Re-check that the user's groups, recorded then, are
	// still allowed by the current configuration, so removing a group from OIDC_ALLOWED_GROUPS ends the
	// grants it authorized.
	if ar.GetGrantTypes().ExactOne("refresh_token") {
		id := identityFromSession(ar.GetSession())
		if !p.identityAllowed(id) {
			if err := p.store.revokeGrant(ctx, ar.GetID()); err != nil {
				p.log.Error("auth_revoke_failed", "request_id", ar.GetID(), "error", err.Error())
			}
			p.log.Info("auth_refresh_denied_groups", "subject", id.Subject, "client_id", ar.GetClient().GetID())
			p.oauth.WriteAccessError(ctx, w, ar, oauth2.ErrInvalidGrant.WithHint("The grant is no longer authorized; sign in again."))
			return
		}
	}
	resp, err := p.oauth.NewAccessResponse(ctx, ar)
	if err != nil {
		p.log.Warn("auth_token_failed", "client_id", ar.GetClient().GetID(), "error", oauth2.ErrorToRFC6749Error(err).ErrorField, "debug", oauth2.ErrorToRFC6749Error(err).DebugField)
		p.oauth.WriteAccessError(ctx, w, ar, err)
		return
	}
	p.store.touchClient(ctx, ar.GetClient().GetID())
	p.log.Info("auth_token_issued", "client_id", ar.GetClient().GetID(), "subject", ar.GetSession().GetSubject(), "grant_type", r.PostFormValue("grant_type"))
	p.oauth.WriteAccessResponse(ctx, w, ar, resp)
}

// handleRevoke serves RFC 7009 token revocation.
func (p *Provider) handleRevoke(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !p.tokenLimit.allow(p.clientAddr(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "temporarily_unavailable"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	err := p.oauth.NewRevocationRequest(ctx, r)
	p.oauth.WriteRevocationResponse(ctx, w, err)
}

// groupsAllowed reports whether any of groups is in OIDC_ALLOWED_GROUPS.
func (p *Provider) groupsAllowed(groups []string) bool {
	for _, g := range groups {
		if slices.Contains(p.cfg.AllowedGroups, g) {
			return true
		}
	}
	return false
}

// idpAllowed reports whether OIDC_ALLOWED_IDPS admits idp; with none configured, any is.
func (p *Provider) idpAllowed(idp string) bool {
	return len(p.cfg.AllowedIDPs) == 0 || slices.Contains(p.cfg.AllowedIDPs, idp)
}

// identityAllowed is the access policy, applied at login and again on every refresh and request so a
// configuration change takes effect on existing grants.
func (p *Provider) identityAllowed(id Identity) bool {
	return p.idpAllowed(id.IDP) && p.groupsAllowed(id.Groups)
}

// neverRedirectErrors keeps authorization errors on this server's pages: no client's redirect URI is
// trusted enough to receive one automatically.
type neverRedirectErrors struct{}

func (neverRedirectErrors) TrustAuthorizeErrorRedirectURI(context.Context, oauth2.AuthorizeRequester, error) bool {
	return false
}

// cimdClientStrategy builds clients from metadata documents with this server's scope and resource policy.
type cimdClientStrategy struct {
	scopes   []string
	resource string
}

func (s cimdClientStrategy) NewClient(ctx context.Context, rec *oauth2.ClientIDMetadataDocumentRecord) (oauth2.Client, error) {
	c, err := cimd.DefaultClientStrategy{}.NewClient(ctx, rec)
	if err != nil {
		return nil, err
	}
	cc, ok := c.(*cimd.Client)
	if !ok {
		return nil, fmt.Errorf("client metadata document %s: unexpected client type %T", rec.ID, c)
	}
	// A document cannot grant itself a resource, and its scopes are recomputed here on every resolution,
	// so a grant's scopes stay requestable whatever the document says.
	cc.Scopes = slices.Clone(s.scopes)
	cc.Resource = []string{s.resource}
	return cc, nil
}

// nativeAppFilter marks a client whose redirect URIs are all loopback http or private-use schemes as a
// native application when its metadata does not say, as RFC 8252 describes such clients. Without it a
// metadata document that omits application_type is refused for its http://localhost redirect, which is
// what native MCP clients publish.
type nativeAppFilter struct{}

func (nativeAppFilter) FilterClientRegistrationMetadata(_ context.Context, _ oauth2.Client, md *oauth2.ClientRegistrationMetadata) error {
	md.ApplicationType = inferApplicationType(md.ApplicationType, md.RedirectURIs)
	return nil
}

// inferApplicationType returns declared, or "native" when it is empty and no redirect URI is https.
func inferApplicationType(declared string, redirectURIs []string) string {
	if declared != "" || len(redirectURIs) == 0 {
		return declared
	}
	for _, raw := range redirectURIs {
		if u, err := url.Parse(raw); err != nil || strings.EqualFold(u.Scheme, "https") {
			return declared
		}
	}
	return "native"
}

// localhostTolerantValidator refuses redirect URIs with user information or non-ASCII characters (which
// could make the consent page name one host while the code goes to another), and validates a native
// client's http://localhost redirect URIs as if they named 127.0.0.1. RFC 8252 prefers the IP literal and the framework's validator refuses the name, but native MCP
// clients publish http://localhost/callback; the redirect still goes to the user's own machine, and the
// framework matches a requested localhost URI on any port exactly as it does a loopback literal.
type localhostTolerantValidator struct {
	inner oauth2.ClientRegistrationValidator
}

func (v localhostTolerantValidator) ValidateClientRegistrationMetadata(ctx context.Context, client oauth2.Client, md *oauth2.ClientRegistrationMetadata) error {
	for _, raw := range md.RedirectURIs {
		if u, err := url.Parse(raw); err == nil && (u.User != nil || strings.Contains(u.Host, "@")) {
			return oauth2.ErrInvalidRedirectURI.WithHintf("The redirect URI '%s' has user information.", raw)
		}
		if !isASCII(raw) {
			return oauth2.ErrInvalidRedirectURI.WithHintf("The redirect URI '%s' is not ASCII.", raw)
		}
	}
	if md.ApplicationType != "native" {
		return v.inner.ValidateClientRegistrationMetadata(ctx, client, md)
	}
	orig := md.RedirectURIs
	checked := make([]string, len(orig))
	for i, raw := range orig {
		checked[i] = raw
		if u, err := url.Parse(raw); err == nil && u.Scheme == "http" && strings.EqualFold(u.Hostname(), "localhost") {
			u.Host = "127.0.0.1"
			if port := u.Port(); port != "" {
				u.Host += ":" + port
			}
			checked[i] = u.String()
		}
	}
	md.RedirectURIs = checked
	err := v.inner.ValidateClientRegistrationMetadata(ctx, client, md)
	md.RedirectURIs = orig
	return err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
