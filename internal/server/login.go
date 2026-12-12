package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

// Login signs browser users in to the web UI and API. When Options.Login is set, the server answers
// a request without a signed-in session only on /healthz, /mcp (which checks its own bearer tokens)
// and the exact paths PublicPaths names.
type Login interface {
	// WebUser returns the username of r's signed-in web session; ok is false when there is none.
	WebUser(r *http.Request) (username string, ok bool, err error)
	// LoginPath is where a browser without a session is sent, with the URL to return to in the next
	// query parameter.
	LoginPath() string
	// PublicPaths are the exact paths reachable without a session: the sign-in and sign-out
	// endpoints and the authenticator's own endpoints and metadata, which do their own checks.
	PublicPaths() []string
}

// alwaysPublic are the server's own paths that need no session: the health check (for probes) and
// the MCP endpoint, which accepts only bearer tokens.
var alwaysPublic = []string{"/healthz", "/mcp"}

type userKey struct{}

// requireLogin denies every request without a signed-in session, except those whose path is exactly
// one of the public paths: a page navigation (GET or HEAD outside the API and export) is sent to sign
// in, anything else gets 401. The path is compared in its escaped form, so an encoded or unclean
// spelling of a public path is not public.
func (s *Server) requireLogin(next http.Handler, l Login) http.Handler {
	public := map[string]bool{}
	for _, p := range append(append([]string(nil), alwaysPublic...), l.PublicPaths()...) {
		public[p] = true
	}
	loginPath := l.LoginPath()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if public[r.URL.EscapedPath()] {
			next.ServeHTTP(w, r)
			return
		}
		user, ok, err := l.WebUser(r)
		if err != nil {
			s.log.Error("web session lookup failed", "error", err.Error())
			writeJSONError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if ok {
			setLogUser(r, user)
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, user)))
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && !dataPath(r.URL.Path) {
			http.Redirect(w, r, loginPath+"?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
			return
		}
		writeJSONError(w, http.StatusUnauthorized, "sign in required")
	})
}

// dataPath reports whether p is read by scripts rather than navigated to: the JSON API and the
// export.
func dataPath(p string) bool {
	return p == "/api" || strings.HasPrefix(p, "/api/") || p == "/export"
}

// whoami answers the signed-in user's name, for the UI's header: 204 when the server has no web
// login (the UI then shows no sign-out link).
func (s *Server) whoami(w http.ResponseWriter, r *http.Request) {
	if !s.loginRequired {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	user, _ := r.Context().Value(userKey{}).(string)
	if user == "" {
		writeJSONError(w, http.StatusUnauthorized, "sign in required")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Username string `json:"username"`
	}{user})
}
