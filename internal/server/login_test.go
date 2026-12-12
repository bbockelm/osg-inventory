package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/dbtest"
)

// fakeLogin is web login for the gate's tests: the cookie session=good is alice's session. It
// registers the fake authenticator's routes plus sign-in and sign-out, and names only some of the
// authenticator's routes as public, so the others show that nothing outside the list is reachable.
type fakeLogin struct{ fakeAuth }

func (fakeLogin) Register(mux *http.ServeMux) {
	fakeAuth{}.Register(mux)
	mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "fake-login")
	})
	mux.HandleFunc("POST /auth/logout", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "fake-logout")
	})
}

func (fakeLogin) WebUser(r *http.Request) (string, bool, error) {
	if c, err := r.Cookie("session"); err == nil && c.Value == "good" {
		return "alice", true, nil
	}
	return "", false, nil
}

func (fakeLogin) LoginPath() string { return "/auth/login" }

func (fakeLogin) PublicPaths() []string {
	return []string{"/.well-known/oauth-protected-resource", "/mcp/oauth2/authorize", "/auth/login", "/auth/logout"}
}

var wildcard = regexp.MustCompile(`\{[^}]*\}`)

// routeTargets turns a registered pattern into request targets: the path itself, and near misses
// (a trailing slash, a query, a path below a subtree pattern).
func routeTargets(pattern string) []string {
	if _, p, ok := strings.Cut(pattern, " "); ok {
		pattern = p
	}
	p := wildcard.ReplaceAllString(pattern, "x")
	if strings.HasSuffix(p, "/") {
		return []string{p, p + "probe", p + "probe/x.js"}
	}
	return []string{p, p + "/", p + "?q=1", p + "x"}
}

// gateTargets is every request target the gate tests try: each route the server registers
// (derived from the server itself, so a route added later is covered), every file of the web
// export, the authenticator's paths, and unknown, unclean and encoded paths.
func gateTargets(s *Server) []string {
	var out []string
	for _, pattern := range s.routes {
		out = append(out, routeTargets(pattern)...)
	}
	for name := range webExport() {
		out = append(out, "/"+name)
		if base, ok := strings.CutSuffix(name, ".html"); ok {
			out = append(out, "/"+base, "/"+base+"?_rsc=abc")
		}
	}
	for _, p := range (fakeLogin{}).PublicPaths() {
		out = append(out, p, p+"/", p+"x")
	}
	out = append(out,
		"/", "/nope", "/nope.js", "/api", "/mcp/oauth2/token", "/mcp/oauth2/other", "/mcp/other",
		"/mcp%2Foauth2%2Fauthorize", "/%61uth/login", "/mcp/oauth2/../../api/status", "/auth/login/../../api/status",
		"//healthz", "/HEALTHZ", "/healthz/../api/status", "/.well-known/other",
		"/.well-known/oauth-authorization-server", "/export?format=json", "/api/inventory?q=tomcat%3C9",
		"/status?q=a%20b",
	)
	slices.Sort(out)
	return slices.Compact(out)
}

// gatedFixtures returns the same inventory served open (the reference) and behind fakeLogin.
func gatedFixtures(t *testing.T, log *slog.Logger) (open, gated *fixture) {
	t.Helper()
	open = newFixture(t, true)
	opts := func(login Login) Options {
		return Options{DB: open.reader, Web: webExport(), Logger: log, Auth: fakeLogin{}, MCP: mcpHandler(open), Login: login,
			Now: func() time.Time { return dbtest.T0 }}
	}
	open.srv = New(opts(nil))
	gated = &fixture{t: t, file: open.file, reader: open.reader, srv: New(opts(fakeLogin{}))}
	return open, gated
}

// With web login on, every request without a session is refused except on the public paths, which
// behave exactly as they do without web login. With a session, every request behaves as it does
// without web login.
func TestLoginRequiredEverywhere(t *testing.T) {
	open, gated := gatedFixtures(t, quiet())
	public := map[string]bool{}
	for _, p := range append(slices.Clone(alwaysPublic), fakeLogin{}.PublicPaths()...) {
		public[p] = true
	}
	targets := gateTargets(gated.srv)
	if len(targets) < 60 || !slices.Contains(targets, "/api/topology/links") || !slices.Contains(targets, "/_next/static/chunks/a.js") {
		t.Fatalf("too few targets (%d): %v", len(targets), targets)
	}
	seenPublic := map[string]bool{}
	for _, target := range targets {
		u, err := url.ParseRequestURI(target)
		if err != nil {
			t.Fatal(err)
		}
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodDelete, http.MethodOptions} {
			name := method + " " + target
			ref := open.do(method, target)
			got := gated.do(method, target)
			if public[u.EscapedPath()] {
				seenPublic[u.EscapedPath()] = true
				if got.Code != ref.Code || got.Body.String() != ref.Body.String() {
					t.Errorf("%s (public): %d %q, without web login %d %q", name, got.Code, got.Body.String(), ref.Code, ref.Body.String())
				}
				continue
			}
			for _, leak := range []string{dbtest.KeyConfirmed, "tomcat", "fake-as", "status-rsc"} {
				if strings.Contains(got.Body.String(), leak) {
					t.Errorf("%s: response without a session contains %q", name, leak)
				}
			}
			if got.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s: refusal is cacheable: %q", name, got.Header().Get("Cache-Control"))
			}
			if (method == http.MethodGet || method == http.MethodHead) && !dataPath(u.Path) {
				want := "/auth/login?next=" + url.QueryEscape(u.RequestURI())
				if got.Code != http.StatusFound || got.Header().Get("Location") != want {
					t.Errorf("%s: %d to %q, want 302 to %q", name, got.Code, got.Header().Get("Location"), want)
				}
				continue
			}
			if got.Code != http.StatusUnauthorized || got.Header().Get("Content-Type") != "application/json; charset=utf-8" ||
				(method != http.MethodHead && !strings.Contains(got.Body.String(), `"sign in required"`)) {
				t.Errorf("%s: %d %q %q, want 401 JSON", name, got.Code, got.Header().Get("Content-Type"), got.Body.String())
			}

			signed := gated.do(method, target, "Cookie", "session=good")
			if u.Path == "/api/whoami" {
				continue
			}
			if signed.Code != ref.Code {
				t.Errorf("%s signed in: %d, without web login %d", name, signed.Code, ref.Code)
			}
			if bad := gated.do(method, target, "Cookie", "session=bad", "Authorization", "Bearer good"); bad.Code != got.Code {
				t.Errorf("%s with a bad session and a bearer token: %d, want %d", name, bad.Code, got.Code)
			}
		}
	}
	for p := range public {
		if !seenPublic[p] {
			t.Errorf("public path %s was not tried", p)
		}
	}
	// The security headers come with the refusals too.
	res := gated.do(http.MethodGet, "/api/status")
	eq(t, "401 nosniff", res.Header().Get("X-Content-Type-Options"), "nosniff")
	eq(t, "401 CSP", res.Header().Get("Content-Security-Policy"), apiCSP)
}

// The MCP endpoint is public to the gate but still needs its bearer token; a web session is not one.
func TestLoginGateLeavesMCPToItsAuthenticator(t *testing.T) {
	_, gated := gatedFixtures(t, quiet())
	for _, hdr := range [][]string{nil, {"Cookie", "session=good"}} {
		res := gated.do(http.MethodPost, "/mcp", append([]string{"Content-Type", "application/json"}, hdr...)...)
		if res.Code != http.StatusUnauthorized || !strings.HasPrefix(res.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("/mcp with %v: %d %q", hdr, res.Code, res.Header().Get("WWW-Authenticate"))
		}
	}
}

func TestWhoami(t *testing.T) {
	open, gated := gatedFixtures(t, quiet())
	res := gated.do(http.MethodGet, "/api/whoami", "Cookie", "session=good")
	eq(t, "whoami", []any{res.Code, res.Body.String()}, []any{200, `{"username":"alice"}`})
	eq(t, "whoami cache", res.Header().Get("Cache-Control"), "no-store")
	eq(t, "whoami without a session", gated.do(http.MethodGet, "/api/whoami").Code, 401)
	// Without web login there is no user: the UI shows no sign-out link.
	res = open.do(http.MethodGet, "/api/whoami")
	eq(t, "whoami without web login", []any{res.Code, res.Body.String()}, []any{204, ""})
}

func TestLoginGateLogsUser(t *testing.T) {
	var buf strings.Builder
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	_, gated := gatedFixtures(t, log)
	gated.do(http.MethodGet, "/api/status", "Cookie", "session=good")
	if !strings.Contains(buf.String(), `"path":"/api/status"`) || !strings.Contains(buf.String(), `"user":"alice"`) {
		t.Errorf("access log: %s", buf.String())
	}
	buf.Reset()
	gated.do(http.MethodGet, "/api/status")
	if !strings.Contains(buf.String(), `"status":401`) || strings.Contains(buf.String(), `"user"`) {
		t.Errorf("access log without a session: %s", buf.String())
	}
}

// A failing session store is a 500, never a pass.
func TestLoginGateStoreError(t *testing.T) {
	f := newFixture(t, true, func(o *Options) { o.Login = failingLogin{} })
	for _, p := range []string{"/", "/api/status"} {
		if res := f.do(http.MethodGet, p, "Cookie", "session=good"); res.Code != http.StatusInternalServerError {
			t.Errorf("%s: %d", p, res.Code)
		}
	}
	if res := f.do(http.MethodGet, "/healthz"); res.Code != http.StatusOK {
		t.Errorf("/healthz: %d", res.Code)
	}
}

type failingLogin struct{ fakeLogin }

func (failingLogin) WebUser(*http.Request) (string, bool, error) {
	return "alice", true, io.ErrUnexpectedEOF
}
