package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/coreos/go-oidc/v3/oidc"
	xoauth2 "golang.org/x/oauth2"
)

// bindingCookie ties the steps of one browser's authorization together: the authorize request, the
// upstream callback and the consent decision must all come from the browser that started it, so a link
// to any later step cannot be completed by someone else's browser.
const bindingCookie = "__Host-osginv-auth"

// upstream is the upstream OpenID provider (CILogon). Discovery is lazy: one attempt runs at a time, with a
// short timeout, and a failure is remembered briefly so a provider outage does not queue every request
// behind a fresh attempt.
type upstream struct {
	cfg    Config
	client *http.Client

	mu       sync.Mutex
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	// inflight is closed when the running discovery attempt finishes; nil when none runs.
	inflight chan struct{}
	failErr  error
	failedAt time.Time
}

const (
	discoveryTimeout   = 5 * time.Second
	discoveryRetryWait = 30 * time.Second
)

func newUpstream(cfg Config) *upstream {
	c := cfg.upstreamHTTPClient
	if c == nil {
		c = &http.Client{Timeout: 15 * time.Second}
	}
	return &upstream{cfg: cfg, client: c}
}

func (u *upstream) ctx(ctx context.Context) context.Context { return oidc.ClientContext(ctx, u.client) }

func (u *upstream) get(ctx context.Context) (*oidc.Provider, *oidc.IDTokenVerifier, error) {
	for {
		u.mu.Lock()
		if u.provider != nil {
			p, v := u.provider, u.verifier
			u.mu.Unlock()
			return p, v, nil
		}
		if u.failErr != nil && time.Since(u.failedAt) < discoveryRetryWait {
			err := u.failErr
			u.mu.Unlock()
			return nil, nil, err
		}
		if wait := u.inflight; wait != nil {
			u.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
		done := make(chan struct{})
		u.inflight = done
		u.mu.Unlock()

		// Detached from the request: one caller giving up must not fail the attempt for the others.
		dctx, cancel := context.WithTimeout(u.ctx(context.WithoutCancel(ctx)), discoveryTimeout)
		p, err := oidc.NewProvider(dctx, u.cfg.OIDCIssuer)
		cancel()

		u.mu.Lock()
		if err != nil {
			u.failErr, u.failedAt = fmt.Errorf("discovering %s: %w", u.cfg.OIDCIssuer, err), time.Now()
		} else {
			u.provider, u.verifier, u.failErr = p, p.Verifier(&oidc.Config{ClientID: u.cfg.OIDCClientID}), nil
		}
		u.inflight = nil
		close(done)
		u.mu.Unlock()
	}
}

func (u *upstream) oauthConfig(p *oidc.Provider) *xoauth2.Config {
	return &xoauth2.Config{
		ClientID:     u.cfg.OIDCClientID,
		ClientSecret: u.cfg.OIDCClientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  u.cfg.PublicURL + u.cfg.callback(),
		Scopes:       u.cfg.OIDCScopes,
	}
}

// login finishes an upstream login: it redeems the code, verifies the ID token and its nonce, and reads the
// user's claims, consulting userinfo when the ID token lacks the groups claim.
func (u *upstream) login(ctx context.Context, code string, l upstreamLogin) (Identity, error) {
	p, verifier, err := u.get(ctx)
	if err != nil {
		return Identity{}, err
	}
	ctx = u.ctx(ctx)
	tok, err := u.oauthConfig(p).Exchange(ctx, code, xoauth2.VerifierOption(l.PKCEVerifier))
	if err != nil {
		return Identity{}, fmt.Errorf("redeeming the authorization code: %w", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return Identity{}, errors.New("the token response has no id_token")
	}
	idt, err := verifier.Verify(ctx, raw)
	if err != nil {
		return Identity{}, fmt.Errorf("verifying the ID token: %w", err)
	}
	if !hmac.Equal([]byte(idt.Nonce), []byte(l.Nonce)) {
		return Identity{}, errors.New("the ID token nonce does not match the login")
	}
	claims := map[string]any{}
	if err := idt.Claims(&claims); err != nil {
		return Identity{}, fmt.Errorf("reading ID token claims: %w", err)
	}
	_, haveGroups := claims[u.cfg.GroupsClaim]
	_, haveIDP := claims["idp"]
	if !haveGroups || (!haveIDP && len(u.cfg.AllowedIDPs) > 0) {
		ui, err := p.UserInfo(ctx, xoauth2.StaticTokenSource(tok))
		if err != nil {
			return Identity{}, fmt.Errorf("fetching userinfo: %w", err)
		}
		if ui.Subject != idt.Subject {
			return Identity{}, errors.New("userinfo subject does not match the ID token")
		}
		uclaims := map[string]any{}
		if err := ui.Claims(&uclaims); err != nil {
			return Identity{}, fmt.Errorf("reading userinfo claims: %w", err)
		}
		for k, v := range uclaims {
			if _, ok := claims[k]; !ok {
				claims[k] = v
			}
		}
	}
	str := func(k string) string { v, _ := claims[k].(string); return v }
	id := Identity{
		Subject: idt.Subject,
		Email:   str("email"),
		Name:    str("name"),
		IDP:     str("idp"),
		Groups:  groupList(claims[u.cfg.GroupsClaim]),
	}
	for _, k := range []string{u.cfg.UsernameClaim, "email"} {
		if v := str(k); v != "" {
			id.Username = v
			break
		}
	}
	if id.Username == "" {
		id.Username = id.Subject
	}
	return id, nil
}

// ---- authorization endpoint ----

// handleAuthorize validates the client's authorization request and sends the browser to the upstream
// provider to sign in. Every authorization signs in afresh; the upstream provider's own session usually
// makes that a redirect.
func (p *Provider) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pageHeaders(w)
	if !p.authorizeLimit.allow(p.clientAddr(r)) {
		p.renderMessage(w, http.StatusTooManyRequests, messagePage{
			Title: "Too many requests", Message: "Too many authorization requests from your address. Try again in a minute.",
		})
		return
	}
	refuse := func(status int, code string) {
		p.renderMessage(w, status, messagePage{
			Title: "Authorization failed", Message: "The application's authorization request was refused: " + code + ".",
		})
	}
	if len(r.URL.RawQuery) > maxAuthorizeQuery {
		refuse(http.StatusRequestURITooLong, "invalid_request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthorizeQuery)
	if err := r.ParseForm(); err != nil {
		refuse(http.StatusBadRequest, "invalid_request")
		return
	}
	// Request objects and pushed requests are not supported; the authorization request is its query.
	for param, code := range map[string]string{"request": "request_not_supported", "request_uri": "request_uri_not_supported"} {
		if r.Form.Has(param) {
			refuse(http.StatusBadRequest, code)
			return
		}
	}
	q, ok := authorizeQuery(r.Form)
	if !ok {
		refuse(http.StatusBadRequest, "invalid_request")
		return
	}
	query := q.Encode()

	ar, err := p.authorizeRequest(ctx, query)
	if err != nil {
		p.log.Info("auth_authorize_refused", "client_id", q.Get("client_id"), "error", oauth2.ErrorToRFC6749Error(err).ErrorField, "debug", oauth2.ErrorToRFC6749Error(err).DebugField)
		p.authorizeFailed(ctx, w, ar, err)
		return
	}
	if slices.Contains(strings.Fields(q.Get("prompt")), "none") {
		p.oauth.WriteAuthorizeError(ctx, w, ar, oauth2.ErrLoginRequired)
		return
	}

	p.beginUpstreamLogin(w, r, upstreamLogin{Kind: loginMCP, AuthorizeQuery: query})
}

// beginUpstreamLogin records a login of l's kind, bound to this browser, and sends the browser to the
// upstream provider to sign in.
func (p *Provider) beginUpstreamLogin(w http.ResponseWriter, r *http.Request, l upstreamLogin) {
	ctx := r.Context()
	prov, _, err := p.up.get(ctx)
	if err != nil {
		p.log.Error("auth_upstream_discovery_failed", "error", err.Error())
		p.renderMessage(w, http.StatusBadGateway, messagePage{
			Title: "Sign-in unavailable", Message: "The identity provider could not be reached. Try again later.",
		})
		return
	}
	binding := p.ensureBinding(w, r)
	state, nonce, verifier := randomToken(32), randomToken(32), xoauth2.GenerateVerifier()
	l.BindingHash, l.Nonce, l.PKCEVerifier = p.bindingHash(binding), nonce, verifier
	if err := p.store.createUpstreamLogin(ctx, state, l, loginTTL); err != nil {
		if errors.Is(err, errStoreFull) {
			p.log.Warn("auth_pending_logins_full")
			p.renderMessage(w, http.StatusServiceUnavailable, messagePage{Title: "Busy", Message: "Too many sign-ins are in progress. Try again in a few minutes."})
			return
		}
		p.log.Error("auth_store_failed", "error", err.Error())
		p.renderMessage(w, http.StatusInternalServerError, messagePage{Title: "Internal error", Message: "The sign-in could not be started."})
		return
	}
	target := p.up.oauthConfig(prov).AuthCodeURL(state, oidc.Nonce(nonce), xoauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, target, http.StatusFound)
}

// maxAuthorizeQuery bounds an authorization request, query string or form body.
const maxAuthorizeQuery = 8 << 10

// authorizeParams are the authorization request parameters kept, with their longest accepted value and
// how many values each may have. Anything else is dropped (RFC 6749 section 3.1 says to ignore
// unrecognized parameters), so what is stored while the user signs in stays small.
var authorizeParams = map[string]struct{ maxLen, maxCount int }{
	"response_type":         {32, 1},
	"response_mode":         {32, 1},
	"client_id":             {2048, 1},
	"redirect_uri":          {2048, 1},
	"scope":                 {512, 1},
	"state":                 {512, 1},
	"code_challenge":        {128, 1},
	"code_challenge_method": {16, 1},
	"resource":              {2048, 4},
	"prompt":                {64, 1},
}

// authorizeQuery reduces a request's parameters to the canonical authorization request kept while the
// user signs in. Unknown scopes (openid, profile, ...) are dropped rather than refused, and the read scope
// is implied: it is the only thing an authorization here can grant. ok is false when a known parameter is
// too long or repeated too often.
func authorizeQuery(form url.Values) (url.Values, bool) {
	q := url.Values{}
	for name, limit := range authorizeParams {
		vals := form[name]
		if len(vals) > limit.maxCount {
			return nil, false
		}
		for _, v := range vals {
			if len(v) > limit.maxLen {
				return nil, false
			}
		}
		if len(vals) > 0 {
			q[name] = slices.Clone(vals)
		}
	}
	var scopes []string
	for _, s := range strings.Fields(q.Get("scope")) {
		if slices.Contains(requestableScopes(), s) && !slices.Contains(scopes, s) {
			scopes = append(scopes, s)
		}
	}
	if !slices.Contains(scopes, ScopeRead) {
		scopes = append([]string{ScopeRead}, scopes...)
	}
	q.Set("scope", strings.Join(scopes, " "))
	return q, true
}

// authorizeFailed shows an authorization error. The framework needs the parsed request to decide where the
// error goes; without one, the error is shown here.
func (p *Provider) authorizeFailed(ctx context.Context, w http.ResponseWriter, ar oauth2.AuthorizeRequester, err error) {
	if ar == nil || reflect.ValueOf(ar).IsNil() {
		(&htmlAuthorizeErrors{p: p}).WriteErrorFieldResponse(ctx, w, nil, oauth2.ErrorToRFC6749Error(err))
		return
	}
	p.oauth.WriteAuthorizeError(ctx, w, ar, err)
}

// authorizeRequest parses an authorization request from its canonical query string. The query is kept
// while the user signs in and consents, and parsed again at each step so the client is re-checked.
func (p *Provider) authorizeRequest(ctx context.Context, query string) (oauth2.AuthorizeRequester, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, p.cfg.PublicURL+authorizePath+"?"+query, nil)
	if err != nil {
		return nil, err
	}
	return p.oauth.NewAuthorizeRequest(ctx, r)
}

// ensureBinding returns the browser's binding cookie, setting a new one when it has none.
func (p *Provider) ensureBinding(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(bindingCookie); err == nil && len(c.Value) >= 32 && len(c.Value) <= 64 {
		return c.Value
	}
	v := randomToken(32)
	http.SetCookie(w, &http.Cookie{
		Name: bindingCookie, Value: v, Path: "/", MaxAge: int(loginTTL.Seconds()),
		Secure: true, HttpOnly: true,
		// Lax, not Strict: the upstream provider's redirect back to the callback is a cross-site
		// top-level navigation, which must carry the cookie.
		SameSite: http.SameSiteLaxMode,
	})
	return v
}

func (p *Provider) bindingHash(v string) string {
	m := hmac.New(sha256.New, p.bindingKey)
	m.Write([]byte(v))
	return hex.EncodeToString(m.Sum(nil))
}

// boundToBrowser reports whether r carries the binding cookie whose hash is want.
func (p *Provider) boundToBrowser(r *http.Request, want string) bool {
	c, err := r.Cookie(bindingCookie)
	if err != nil || c.Value == "" {
		return false
	}
	return hmac.Equal([]byte(p.bindingHash(c.Value)), []byte(want))
}

// ---- upstream callback ----

// callbackText is the wording of the callback's pages for one kind of login.
type callbackText struct {
	// restart tells the user how to try again.
	restart string
	// what names what the user was signing in to.
	what string
}

var callbackTexts = map[string]callbackText{
	loginMCP: {restart: "Start again from your MCP client.", what: "the OSG Inventory's MCP endpoint"},
	loginWeb: {restart: "Sign in again.", what: "the OSG Inventory"},
}

// handleCallback is where the upstream provider returns the browser. It finishes the login that state
// names, whichever kind it is: an MCP authorization continues to the consent page, a web login starts a
// web session. The kind is the one recorded when the login started; nothing in the callback request
// chooses it.
func (p *Provider) handleCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pageHeaders(w)
	qv := r.URL.Query()
	state := qv.Get("state")
	if state == "" {
		p.renderMessage(w, http.StatusBadRequest, messagePage{Title: "Sign-in failed", Message: "This sign-in link is incomplete. Start again from your MCP client."})
		return
	}
	l, ok, err := p.store.takeUpstreamLogin(ctx, state)
	if err != nil {
		p.log.Error("auth_store_failed", "error", err.Error())
		p.renderMessage(w, http.StatusInternalServerError, messagePage{Title: "Internal error", Message: "The sign-in could not be completed."})
		return
	}
	if !ok {
		page := messagePage{Title: "Sign-in failed", Message: "This sign-in has expired or was already used. Start again from your MCP client."}
		if p.cfg.WebLogin {
			page.Link, page.LinkText = webLoginPath, "Sign in to the OSG Inventory"
		}
		p.renderMessage(w, http.StatusBadRequest, page)
		return
	}
	text, known := callbackTexts[l.Kind]
	// A login carries exactly what its kind needs: an authorization request for MCP, none for the web.
	if !known || (l.Kind == loginMCP) != (l.AuthorizeQuery != "") || (l.Kind == loginWeb && !p.cfg.WebLogin) {
		p.log.Warn("auth_callback_bad_login", "kind", l.Kind)
		p.renderMessage(w, http.StatusBadRequest, messagePage{Title: "Sign-in failed", Message: "This sign-in cannot be completed. Start again."})
		return
	}
	if !p.boundToBrowser(r, l.BindingHash) {
		p.log.Warn("auth_callback_wrong_browser", "kind", l.Kind)
		p.renderMessage(w, http.StatusBadRequest, messagePage{Title: "Sign-in failed", Message: "This sign-in was not started in this browser. " + text.restart})
		return
	}
	if e := qv.Get("error"); e != "" {
		p.log.Info("auth_upstream_refused", "kind", l.Kind, "error", e, "description", qv.Get("error_description"))
		p.renderMessage(w, http.StatusForbidden, messagePage{
			Title: "Sign-in failed", Message: "The identity provider did not complete the sign-in (" + e + ").",
			Detail: qv.Get("error_description"),
		})
		return
	}
	id, err := p.up.login(ctx, qv.Get("code"), l)
	if err != nil {
		p.log.Warn("auth_upstream_login_failed", "kind", l.Kind, "error", err.Error())
		p.renderMessage(w, http.StatusBadGateway, messagePage{Title: "Sign-in failed", Message: "The sign-in with the identity provider could not be verified. " + text.restart})
		return
	}
	if !p.idpAllowed(id.IDP) {
		p.log.Info("auth_login_denied_idp", "kind", l.Kind, "subject", id.Subject, "username", id.Username, "idp", id.IDP)
		p.renderMessage(w, http.StatusForbidden, messagePage{
			Title:   "Access denied",
			Message: "You signed in as " + id.Username + " through an identity provider that may not be used for " + text.what + ".",
			Detail:  "Sign in again and choose your home institution's identity provider.",
		})
		return
	}
	if !p.groupsAllowed(id.Groups) {
		p.log.Info("auth_login_denied_groups", "kind", l.Kind, "subject", id.Subject, "username", id.Username, "groups", id.Groups)
		p.renderMessage(w, http.StatusForbidden, messagePage{
			Title:   "Access denied",
			Message: "You signed in as " + id.Username + ", but your account is not in a group that may use " + text.what + ".",
			Detail:  "If you need access, ask the OSG Inventory administrators to add you to an authorized group.",
		})
		return
	}
	if l.Kind == loginWeb {
		p.startWebSession(w, r, id, l.Next)
		return
	}
	// Re-check the client before asking the user about it.
	if _, err := p.authorizeRequest(ctx, l.AuthorizeQuery); err != nil {
		p.authorizeFailed(ctx, w, nil, err)
		return
	}
	consentID := randomToken(32)
	if err := p.store.createConsentRequest(ctx, consentID, consentRequest{
		BindingHash: l.BindingHash, AuthorizeQuery: l.AuthorizeQuery, Identity: id,
	}, loginTTL); err != nil {
		p.log.Error("auth_store_failed", "error", err.Error())
		p.renderMessage(w, http.StatusInternalServerError, messagePage{Title: "Internal error", Message: "The sign-in could not be completed."})
		return
	}
	p.log.Info("auth_login", "subject", id.Subject, "username", id.Username)
	http.Redirect(w, r, consentPath+"?consent="+url.QueryEscape(consentID), http.StatusFound)
}

// ---- consent ----

func (p *Provider) csrfToken(consentID, binding string) string {
	m := hmac.New(sha256.New, p.csrfKey)
	m.Write([]byte(consentID))
	m.Write([]byte{0})
	m.Write([]byte(binding))
	return hex.EncodeToString(m.Sum(nil))
}

var scopeDescriptions = map[string]string{
	ScopeRead:          "Read the inventory: OSG services, their endpoints and the software versions found in them",
	scopeOfflineAccess: "Stay connected without asking you again, until the grant expires",
}

func (p *Provider) handleConsent(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pageHeaders(w)
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		p.renderMessage(w, http.StatusBadRequest, messagePage{Title: "Bad request", Message: "The request could not be read."})
		return
	}
	consentID := r.Form.Get("consent")
	expired := messagePage{Title: "Request expired", Message: "This authorization request has expired or was already decided. Start again from your MCP client."}
	if consentID == "" {
		p.renderMessage(w, http.StatusBadRequest, expired)
		return
	}
	binding, err := r.Cookie(bindingCookie)
	if err != nil {
		p.renderMessage(w, http.StatusBadRequest, messagePage{Title: "Request refused", Message: "This authorization was not started in this browser. Start again from your MCP client."})
		return
	}

	c, ok, err := p.store.getConsentRequest(ctx, consentID)
	if err != nil {
		p.log.Error("auth_store_failed", "error", err.Error())
		p.renderMessage(w, http.StatusInternalServerError, messagePage{Title: "Internal error", Message: "The request could not be loaded."})
		return
	}
	if !ok {
		p.renderMessage(w, http.StatusBadRequest, expired)
		return
	}
	if !p.boundToBrowser(r, c.BindingHash) {
		p.renderMessage(w, http.StatusBadRequest, messagePage{Title: "Request refused", Message: "This authorization was not started in this browser. Start again from your MCP client."})
		return
	}
	ar, err := p.authorizeRequest(ctx, c.AuthorizeQuery)
	if err != nil {
		p.authorizeFailed(ctx, w, nil, err)
		return
	}

	if r.Method == http.MethodGet {
		if c.ShownAt.IsZero() {
			if err := p.store.markConsentShown(ctx, consentID); err != nil {
				p.log.Warn("auth_store_failed", "error", err.Error())
			}
		}
		p.renderConsent(w, ar, c, consentID, binding.Value, "")
		return
	}

	// POST: the decision. The CSRF token proves the form was rendered for this browser and this request.
	if !hmac.Equal([]byte(r.PostForm.Get("csrf")), []byte(p.csrfToken(consentID, binding.Value))) {
		p.log.Warn("auth_consent_csrf_failed")
		p.renderMessage(w, http.StatusForbidden, messagePage{Title: "Request refused", Message: "The consent form could not be verified. Start again from your MCP client."})
		return
	}
	// An approval faster than a person can read the page is a click meant for something else (a page that
	// swapped this one in under a double click). Show the page again rather than act on it.
	if r.PostForm.Get("action") == "approve" && (c.ShownAt.IsZero() || p.store.now().Sub(c.ShownAt) < p.consentDelay) {
		p.log.Info("auth_consent_too_fast", "subject", c.Identity.Subject, "client_id", ar.GetClient().GetID())
		if c.ShownAt.IsZero() {
			_ = p.store.markConsentShown(ctx, consentID)
		}
		p.renderConsent(w, ar, c, consentID, binding.Value, "Please review this request before allowing it.")
		return
	}
	if c, ok, err = p.store.takeConsentRequest(ctx, consentID); err != nil {
		p.log.Error("auth_store_failed", "error", err.Error())
		p.renderMessage(w, http.StatusInternalServerError, messagePage{Title: "Internal error", Message: "The decision could not be recorded."})
		return
	} else if !ok {
		p.renderMessage(w, http.StatusBadRequest, expired)
		return
	}
	switch r.PostForm.Get("action") {
	case "approve":
	case "deny":
		p.log.Info("auth_consent_denied", "subject", c.Identity.Subject, "client_id", ar.GetClient().GetID())
		p.renderMessage(w, http.StatusOK, messagePage{
			Title:    "Access denied",
			Message:  "You denied the application access to the OSG Inventory. You can close this window.",
			Link:     deniedRedirect(ar, p.cfg.PublicURL),
			LinkText: "Tell the application and return to it",
		})
		return
	default:
		p.renderMessage(w, http.StatusBadRequest, messagePage{Title: "Bad request", Message: "Unknown decision."})
		return
	}

	for _, s := range ar.GetRequestedScopes() {
		if slices.Contains(requestableScopes(), s) {
			ar.GrantScope(s)
		}
	}
	ar.GrantResource(p.cfg.resource())
	resp, err := p.oauth.NewAuthorizeResponse(ctx, ar, newSession(c.Identity))
	if err != nil {
		p.log.Warn("auth_authorize_response_failed", "client_id", ar.GetClient().GetID(), "error", oauth2.ErrorToRFC6749Error(err).ErrorField, "debug", oauth2.ErrorToRFC6749Error(err).DebugField)
		p.oauth.WriteAuthorizeError(ctx, w, ar, err)
		return
	}
	if err := p.store.recordConsentGrant(ctx, c.Identity.Subject, ar.GetClient().GetID(), ar.GetGrantedScopes()); err != nil {
		p.log.Warn("auth_store_failed", "error", err.Error())
	}
	p.log.Info("auth_consent_granted", "subject", c.Identity.Subject, "client_id", ar.GetClient().GetID(), "scopes", ar.GetGrantedScopes())
	p.oauth.WriteAuthorizeResponse(ctx, w, ar, resp)
}

// deniedRedirect is the client's redirect URI carrying access_denied, offered as a link (never followed
// automatically: the URI was chosen by whoever registered the client).
func deniedRedirect(ar oauth2.AuthorizeRequester, issuer string) string {
	u := *ar.GetRedirectURI()
	q := u.Query()
	q.Set("error", "access_denied")
	q.Set("error_description", "The user denied the request.")
	if s := ar.GetState(); s != "" {
		q.Set("state", s)
	}
	q.Set("iss", issuer)
	u.RawQuery = q.Encode()
	return u.String()
}
