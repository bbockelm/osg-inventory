package auth

import (
	"net/http"
	"net/url"
	"strings"
)

// sessionCookie carries a web session's ID. The __Host- prefix makes the browser refuse it unless it is
// Secure, has Path=/ and no Domain, so no other host (a sibling subdomain included) can set or read it.
const sessionCookie = "__Host-osginv-session"

// sessionIDBytes is the size of a session ID before encoding: 256 bits.
const sessionIDBytes = 32

// maxNextLen bounds the path a web login returns to.
const maxNextLen = 2048

// LoginPath is where a browser without a web session is sent to sign in, with the path to return to in
// the next query parameter.
func (p *Provider) LoginPath() string { return webLoginPath }

// PublicPaths are the exact paths of every endpoint Register adds. Each does its own checks, so none
// needs a web session: the authorization server and its metadata, and the web sign-in and sign-out.
func (p *Provider) PublicPaths() []string {
	var out []string
	seen := map[string]bool{}
	for _, rt := range p.routes() {
		path := rt.pattern
		if _, after, ok := strings.Cut(path, " "); ok {
			path = after
		}
		if !seen[path] {
			seen[path] = true
			out = append(out, path)
		}
	}
	return out
}

// WebUser returns the username of r's web session. ok is false when r has no session, or one that is
// unknown, expired, signed out, or whose user the access policy no longer allows. MCP access tokens
// are not web sessions: an Authorization header is ignored.
func (p *Provider) WebUser(r *http.Request) (username string, ok bool, err error) {
	id, ok, err := p.webSession(r)
	return id.Username, ok, err
}

func (p *Provider) webSession(r *http.Request) (Identity, bool, error) {
	if !p.cfg.WebLogin {
		return Identity{}, false, nil
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil || !wellFormedSessionID(c.Value) {
		return Identity{}, false, nil
	}
	id, ok, err := p.store.getWebSession(r.Context(), c.Value)
	if err != nil || !ok {
		return Identity{}, false, err
	}
	// The policy is applied on every request, as for access tokens: narrowing OIDC_ALLOWED_GROUPS or
	// OIDC_ALLOWED_IDPS ends existing sessions.
	if !p.identityAllowed(id) {
		return Identity{}, false, nil
	}
	return id, true, nil
}

// wellFormedSessionID reports whether v looks like an ID randomToken(sessionIDBytes) made, so that
// arbitrary cookie values never reach the database.
func wellFormedSessionID(v string) bool {
	if len(v) != 43 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// safeNext returns next when it is a path on this site, else "/". It accepts only an absolute path of
// printable ASCII: no scheme, no host, no "//" or backslash that a browser could read as another host,
// and nothing under the sign-in endpoints themselves.
func safeNext(next string) string {
	if next == "" || len(next) > maxNextLen || next[0] != '/' || strings.HasPrefix(next, "//") {
		return "/"
	}
	for i := 0; i < len(next); i++ {
		if c := next[i]; c < 0x21 || c > 0x7e || c == '\\' {
			return "/"
		}
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" {
		return "/"
	}
	if strings.HasPrefix(u.Path, "/auth/") || strings.HasPrefix(u.Path, oauthPrefix+"/") {
		return "/"
	}
	return next
}

// handleWebLogin sends the browser to the upstream provider to sign in to the web UI; the callback
// starts a new session, replacing any the browser has, and returns to next.
func (p *Provider) handleWebLogin(w http.ResponseWriter, r *http.Request) {
	pageHeaders(w)
	next := safeNext(r.URL.Query().Get("next"))
	if !p.authorizeLimit.allow(p.clientAddr(r)) {
		p.renderMessage(w, http.StatusTooManyRequests, messagePage{
			Title: "Too many requests", Message: "Too many sign-in attempts from your address. Try again in a minute.",
		})
		return
	}
	p.beginUpstreamLogin(w, r, upstreamLogin{Kind: loginWeb, Next: next})
}

// startWebSession finishes a web login: a new session with a fresh random ID (never one the browser
// brought), its cookie, and the redirect to next. A session the browser already had is ended.
func (p *Provider) startWebSession(w http.ResponseWriter, r *http.Request, id Identity, next string) {
	ctx := r.Context()
	if c, err := r.Cookie(sessionCookie); err == nil && wellFormedSessionID(c.Value) {
		if err := p.store.deleteWebSession(ctx, c.Value); err != nil {
			p.log.Warn("auth_store_failed", "error", err.Error())
		}
	}
	sid := randomToken(sessionIDBytes)
	if err := p.store.createWebSession(ctx, sid, id, p.store.now().Add(p.cfg.SessionLifetime)); err != nil {
		p.log.Error("auth_store_failed", "error", err.Error())
		p.renderMessage(w, http.StatusInternalServerError, messagePage{Title: "Internal error", Message: "The sign-in could not be completed."})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: sid, Path: "/", MaxAge: int(p.cfg.SessionLifetime.Seconds()),
		Secure: true, HttpOnly: true,
		// Lax: the session must arrive with the navigation back from the upstream provider and with links
		// into the inventory from elsewhere, but not with cross-site POSTs or subresource requests.
		SameSite: http.SameSiteLaxMode,
	})
	p.log.Info("auth_web_login", "subject", id.Subject, "username", id.Username)
	http.Redirect(w, r, safeNext(next), http.StatusFound)
}

// handleWebLogout ends the browser's web session. It accepts only a POST from a page of this site.
func (p *Provider) handleWebLogout(w http.ResponseWriter, r *http.Request) {
	pageHeaders(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		p.renderMessage(w, http.StatusMethodNotAllowed, messagePage{Title: "Method not allowed", Message: "Sign out with the button on the OSG Inventory's pages."})
		return
	}
	if !p.sameOrigin(r) {
		p.log.Warn("auth_web_logout_cross_origin", "origin", r.Header.Get("Origin"))
		p.renderMessage(w, http.StatusForbidden, messagePage{Title: "Request refused", Message: "Sign out from the OSG Inventory's own pages."})
		return
	}
	if c, err := r.Cookie(sessionCookie); err == nil && wellFormedSessionID(c.Value) {
		if err := p.store.deleteWebSession(r.Context(), c.Value); err != nil {
			p.log.Error("auth_store_failed", "error", err.Error())
			p.renderMessage(w, http.StatusInternalServerError, messagePage{Title: "Internal error", Message: "The sign-out could not be completed."})
			return
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	p.renderMessage(w, http.StatusOK, messagePage{
		Title: "Signed out", Message: "You are signed out of the OSG Inventory.",
		Link: webLoginPath, LinkText: "Sign in again",
	})
}

// sameOrigin reports whether r was sent by a page of this site: its Origin is PUBLIC_URL, or, when the
// browser sent no usable Origin, its Sec-Fetch-Site is same-origin. Neither header can be set by a page's
// scripts.
func (p *Provider) sameOrigin(r *http.Request) bool {
	switch origin := r.Header.Get("Origin"); origin {
	case p.cfg.PublicURL:
		return true
	case "", "null":
		return r.Header.Get("Sec-Fetch-Site") == "same-origin"
	default:
		return false
	}
}
