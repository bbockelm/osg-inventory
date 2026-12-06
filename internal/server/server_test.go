package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/export"
	"github.com/djw8605/osg-inventory/internal/mcp"
	"github.com/djw8605/osg-inventory/internal/model"
)

const inlineScript = `self.__next_f=self.__next_f||[]`

// webExport mimics the layout of a Next.js static export.
func webExport() fstest.MapFS {
	page := func(title string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(`<!DOCTYPE html><html><head><title>` + title +
			`</title><script src="/_next/static/chunks/a.js" async=""></script></head><body>` + title +
			`<script>` + inlineScript + `</script><script>self.__next_f.push([1,"` + title + `"])</script></body></html>`)}
	}
	return fstest.MapFS{
		"index.html":                              page("home"),
		"index.txt":                               {Data: []byte("0:home-rsc")},
		"status.html":                             page("status"),
		"status.txt":                              {Data: []byte("0:status-rsc")},
		"status/__next._tree.txt":                 {Data: []byte("0:status-tree")},
		"status/__next.status.__PAGE__.txt":       {Data: []byte("0:status-page")},
		"404.html":                                page("not found"),
		"favicon.ico":                             {Data: []byte("ico")},
		"_next/static/chunks/a.js":                {Data: []byte("console.log(1)")},
		"_next/static/media/font.p.abc.woff2":     {Data: []byte("woff2")},
		"_next/static/build123/_buildManifest.js": {Data: []byte("self.__BUILD_MANIFEST={}")},
	}
}

type fixture struct {
	t      *testing.T
	file   string
	reader *db.Reader
	srv    *Server
}

func quiet() *slog.Logger { return slog.New(slog.DiscardHandler) }

// newFixture serves the dbtest inventory (or a database file that does not exist yet, when
// build is false) and the fake web export.
func newFixture(t *testing.T, build bool, mod ...func(*Options)) *fixture {
	t.Helper()
	f := &fixture{t: t}
	if build {
		d, file := dbtest.Open(t)
		dbtest.Build(t, d)
		f.file = file
	} else {
		f.file = filepath.Join(t.TempDir(), "inventory.db")
	}
	f.reader = db.NewReader(f.file)
	t.Cleanup(func() { _ = f.reader.Close() })
	o := Options{DB: f.reader, Web: webExport(), Logger: quiet(), Now: func() time.Time { return dbtest.T0 }}
	for _, m := range mod {
		m(&o)
	}
	f.srv = New(o)
	return f
}

func (f *fixture) do(method, target string, hdr ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), method, target, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func (f *fixture) get(target string) (*httptest.ResponseRecorder, string) {
	f.t.Helper()
	res := f.do(http.MethodGet, target)
	return res, res.Body.String()
}

func decode[T any](t *testing.T, body string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("%v in %s", err, body)
	}
	return v
}

func keys(eps []model.EndpointView) []string {
	out := []string{}
	for _, e := range eps {
		out = append(out, e.Key)
	}
	return out
}

func eq(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: got %#v, want %#v", what, got, want)
	}
}

func TestInventoryAPI(t *testing.T) {
	f := newFixture(t, true)
	res, body := f.get("/api/inventory")
	eq(t, "status", res.Code, 200)
	eq(t, "content-type", res.Header().Get("Content-Type"), "application/json; charset=utf-8")
	eq(t, "cache-control", res.Header().Get("Cache-Control"), "no-store")
	inv := decode[model.InventoryResult](t, body)
	eq(t, "rows", len(inv.Rows), 5)
	eq(t, "header", []any{inv.Header.Total, inv.Header.Scanned, inv.Header.CommitSha, inv.Header.RenderErrors}, []any{5, 4, "abc123", 1})
	eq(t, "facets", inv.Facets.Clusters, []string{"edge", "tiger"})
	eq(t, "missing", len(inv.Missing), 1)
	for _, s := range []string{dbtest.SecretEnv, dbtest.SecretConfigMap, dbtest.SecretSpec, "configMapData"} {
		if strings.Contains(body, s) {
			t.Errorf("/api/inventory leaks %q", s)
		}
	}
	raw := decode[map[string]any](t, body)
	for _, row := range raw["rows"].([]any) {
		r := row.(map[string]any)
		if r["key"] != dbtest.KeyConfirmed {
			continue
		}
		w := r["backend"].(map[string]any)["workloads"].([]any)[0].(map[string]any)
		c := w["containers"].([]any)[0].(map[string]any)
		eq(t, "env", c["env"], []any{})
		eq(t, "mounts", c["mounts"], []any{map[string]any{"mountPath": "/etc/app", "configMap": "cfg"}})
		eq(t, "customResource", w["customResource"], map[string]any{"kind": "AppOperator", "name": "a", "version": "1.0"})
	}

	// Filters and the search.
	_, body = f.get("/api/inventory?cluster=edge")
	eq(t, "cluster", keys(decode[model.InventoryResult](t, body).Rows), []string{dbtest.KeyUnscanned})
	_, body = f.get("/api/inventory?q=tomcat%3C9.0.90")
	v := decode[model.InventoryResult](t, body)
	eq(t, "confirmed", keys(v.Rows), []string{dbtest.KeyConfirmed})
	eq(t, "versionUnknown", len(v.VersionUnknown), 2)
	eq(t, "notChecked", keys(v.NotChecked), []string{dbtest.KeyUnscanned})
	_, body = f.get("/api/inventory?namespace=web&type=http")
	eq(t, "namespace+type", keys(decode[model.InventoryResult](t, body).Rows), []string{dbtest.KeyNginx})
	_, body = f.get("/api/inventory?type=loadbalancer")
	eq(t, "type", keys(decode[model.InventoryResult](t, body).Rows), []string{dbtest.KeyUnscanned})
	// Blank parameters are no filter.
	_, body = f.get("/api/inventory?q=%20&cluster=&namespace=%09")
	eq(t, "blank", len(decode[model.InventoryResult](t, body).Rows), 5)

	if res := f.do(http.MethodPost, "/api/inventory"); res.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /api/inventory: %d", res.Code)
	}
	res, body = f.get("/api/nope")
	eq(t, "unknown api", []any{res.Code, res.Header().Get("Content-Type")}, []any{404, "application/json; charset=utf-8"})
	eq(t, "unknown api body", decode[map[string]string](t, body)["error"], "not found")
}

func TestStatusAPI(t *testing.T) {
	f := newFixture(t, true)
	res, body := f.get("/api/status")
	eq(t, "status", res.Code, 200)
	raw := decode[map[string]any](t, body)
	if b, has := raw["backup"]; !has || b != nil {
		t.Errorf("backup without a target: %v (present %v)", b, has)
	}
	st := decode[model.StatusView](t, body)
	eq(t, "syncRuns", len(st.SyncRuns), 1)
	eq(t, "roots", len(st.Roots), 2)
	eq(t, "failedScans", st.FailedScans[0].Key, dbtest.KeyNginx)
	if st.ScanDisabled == nil || *st.ScanDisabled != "NRP_MODEL is not set" {
		t.Errorf("scanDisabled %v", st.ScanDisabled)
	}

	w, err := db.Open(context.Background(), f.file)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{db.StateBackupTarget: "s3://b/p/", db.StateBackupLastOK: dbtest.T0String} {
		if err := w.SetState(context.Background(), k, v); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.Close()
	_, body = f.get("/api/status")
	eq(t, "backup", decode[map[string]any](t, body)["backup"], map[string]any{"target": "s3://b/p/", "lastOk": dbtest.T0String, "lastError": nil})
}

func TestNoDatabaseYet(t *testing.T) {
	f := newFixture(t, false)
	for _, p := range []string{"/api/inventory", "/api/status?x=1"} {
		res, body := f.get(p)
		eq(t, p+" status", res.Code, 503)
		eq(t, p+" type", res.Header().Get("Content-Type"), "application/json; charset=utf-8")
		eq(t, p+" body", decode[map[string]string](t, body), map[string]string{"error": NoDataMessage})
	}
	res, body := f.get("/export?format=json")
	eq(t, "export", []any{res.Code, res.Header().Get("Content-Type"), body},
		[]any{503, "text/plain; charset=utf-8", "No data yet: the worker has not finished its first sync.\n"})
	res, body = f.get("/healthz")
	eq(t, "healthz", []any{res.Code, decode[map[string]string](t, body)}, []any{200, map[string]string{"status": "ok", "database": "missing"}})
	// The UI still loads.
	if res, _ := f.get("/"); res.Code != 200 {
		t.Errorf("/ without a database: %d", res.Code)
	}

	// The worker creates the database and syncs: the server picks it up.
	d, err := db.Open(context.Background(), f.file)
	if err != nil {
		t.Fatal(err)
	}
	dbtest.Build(t, d)
	_ = d.Close()
	res, body = f.get("/api/inventory")
	eq(t, "after the first sync", []any{res.Code, len(decode[model.InventoryResult](t, body).Rows)}, []any{200, 5})
	_, body = f.get("/healthz")
	eq(t, "healthz after", decode[map[string]string](t, body)["database"], "ok")
}

func TestEmptySchemaIsNoData(t *testing.T) {
	// The worker has created the file but not migrated it yet.
	f := newFixture(t, false)
	if err := writeEmptySQLite(f.file); err != nil {
		t.Fatal(err)
	}
	res, _ := f.get("/api/inventory")
	eq(t, "status", res.Code, 503)
}

func writeEmptySQLite(file string) error {
	d, err := db.Open(context.Background(), file)
	if err != nil {
		return err
	}
	for _, tbl := range []string{"components", "scans", "roots", "render_errors", "endpoints", "sync_runs"} {
		if _, err := d.SQL().Exec("DROP TABLE IF EXISTS " + tbl); err != nil {
			return err
		}
	}
	return d.Close()
}

func TestExport(t *testing.T) {
	f := newFixture(t, true)
	res, body := f.get("/export?q=tomcat%3C9.0.90")
	eq(t, "status", res.Code, 200)
	eq(t, "type", res.Header().Get("Content-Type"), "text/csv; charset=utf-8")
	eq(t, "disposition", res.Header().Get("Content-Disposition"), `attachment; filename="osg-inventory-tomcat-9.0.90-abc123.csv"`)
	eq(t, "cache", res.Header().Get("Cache-Control"), "no-store")
	d, err := db.OpenReadOnly(context.Background(), f.file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	inv, err := d.GetInventory(context.Background(), model.InventoryParams{Q: "tomcat<9.0.90"}, dbtest.T0)
	if err != nil {
		t.Fatal(err)
	}
	ctx := export.Context{RepoURL: inv.Header.RepoURL, CommitSha: inv.Header.CommitSha}
	eq(t, "csv", body, export.CSV(&inv, ctx))
	if !strings.Contains(body, "tomcat") {
		t.Errorf("csv %s", body)
	}

	res, body = f.get("/export?q=tomcat%3C9.0.90&format=json")
	eq(t, "json type", res.Header().Get("Content-Type"), "application/json; charset=utf-8")
	eq(t, "json name", res.Header().Get("Content-Disposition"), `attachment; filename="osg-inventory-tomcat-9.0.90-abc123.json"`)
	want, err := export.JSON(&inv, ctx)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "json", body, want)

	// Unfiltered, any other format is CSV; filters apply.
	res, _ = f.get("/export?format=xml&cluster=edge")
	eq(t, "default", res.Header().Get("Content-Disposition"), `attachment; filename="osg-inventory-all-abc123.csv"`)
	_, body = f.get("/export?format=json&cluster=edge")
	doc := decode[map[string]any](t, body)
	eq(t, "filtered", len(doc["endpoints"].([]any)), 1)
}

func TestExportBeforeAnySync(t *testing.T) {
	f := newFixture(t, false)
	d, err := db.Open(context.Background(), f.file)
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Close()
	res, _ := f.get("/export?q=x")
	eq(t, "name", res.Header().Get("Content-Disposition"), `attachment; filename="osg-inventory-x-nosync.csv"`)
}

func TestExportFilename(t *testing.T) {
	for _, c := range []struct {
		q, sha string
		json   bool
		want   string
	}{
		{"", "abc123", false, "osg-inventory-all-abc123.csv"},
		{"tomcat<9.0.90", "9f8e7d6c5b4a39281706f5e4d3c2b1a098765432", true, "osg-inventory-tomcat-9.0.90-9f8e7d6.json"},
		{"  Pelican:7.26  OSDF ", "", false, "osg-inventory-pelican-7.26-osdf-nosync.csv"},
		{"<<>>", "abc", false, "osg-inventory-all-abc.csv"},
		{strings.Repeat("ab ", 30), "abc", false, "osg-inventory-" + strings.Repeat("ab-", 20) + "-abc.csv"},
		{"Ünïcode", "abc", false, "osg-inventory-n-code-abc.csv"},
	} {
		if got := ExportFilename(c.q, c.sha, c.json); got != c.want {
			t.Errorf("ExportFilename(%q, %q) = %q, want %q", c.q, c.sha, got, c.want)
		}
	}
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func TestStaticRouting(t *testing.T) {
	f := newFixture(t, false)
	for _, c := range []struct {
		path, wantBody, wantType, wantCache string
		status                              int
	}{
		{"/", "home", "text/html; charset=utf-8", "no-cache", 200},
		{"/?q=tomcat%3C9", "home", "text/html; charset=utf-8", "no-cache", 200},
		{"/index.html", "home", "text/html; charset=utf-8", "no-cache", 200},
		{"/status", "status", "text/html; charset=utf-8", "no-cache", 200},
		{"/status/", "status", "text/html; charset=utf-8", "no-cache", 200},
		{"/status.html", "status", "text/html; charset=utf-8", "no-cache", 200},
		{"/index.txt?_rsc=abc", "0:home-rsc", "text/plain; charset=utf-8", "no-cache", 200},
		{"/status.txt?_rsc=abc", "0:status-rsc", "text/plain; charset=utf-8", "no-cache", 200},
		{"/status/__next._tree.txt?_rsc=1", "0:status-tree", "text/plain; charset=utf-8", "no-cache", 200},
		{"/_next/static/chunks/a.js", "console.log(1)", "text/javascript; charset=utf-8", "public, max-age=31536000, immutable", 200},
		{"/_next/static/media/font.p.abc.woff2", "woff2", "font/woff2", "public, max-age=31536000, immutable", 200},
		{"/favicon.ico", "ico", "image/x-icon", "no-cache", 200},
		{"/nope", "not found", "text/html; charset=utf-8", "no-cache", 404},
		{"/nope.js", "not found", "text/html; charset=utf-8", "no-cache", 404},
		{"/_next/static/chunks", "not found", "text/html; charset=utf-8", "no-cache", 404},
		{"/%2e%2e/secret", "not found", "text/html; charset=utf-8", "no-cache", 404},
	} {
		res, body := f.get(c.path)
		if res.Code != c.status || !strings.Contains(body, c.wantBody) || res.Header().Get("Content-Type") != c.wantType ||
			res.Header().Get("Cache-Control") != c.wantCache {
			t.Errorf("%s: %d %q %q %q", c.path, res.Code, res.Header().Get("Content-Type"), res.Header().Get("Cache-Control"), body)
		}
	}
	// A directory is never served, even the export's status/ directory.
	if res, body := f.get("/status/"); strings.Contains(body, "status-tree") || res.Code != 200 {
		t.Errorf("/status/ served the directory")
	}
	// HTML revalidates by ETag.
	res, _ := f.get("/status")
	etag := res.Header().Get("ETag")
	if etag == "" {
		t.Fatal("no ETag on a page")
	}
	if res := f.do(http.MethodGet, "/status", "If-None-Match", etag); res.Code != http.StatusNotModified {
		t.Errorf("If-None-Match: %d", res.Code)
	}
	if res := f.do(http.MethodHead, "/"); res.Code != 200 {
		t.Errorf("HEAD /: %d", res.Code)
	}
	if res := f.do(http.MethodPost, "/"); res.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /: %d", res.Code)
	}
}

func TestStaticWithoutUI(t *testing.T) {
	f := newFixture(t, true, func(o *Options) { o.Web = nil })
	res, body := f.get("/")
	if res.Code != 404 || !strings.Contains(body, "WEB_DIR") {
		t.Errorf("no UI: %d %s", res.Code, body)
	}
	if res, _ := f.get("/api/inventory"); res.Code != 200 {
		t.Errorf("API without a UI: %d", res.Code)
	}
	// An export without 404.html.
	web := webExport()
	delete(web, "404.html")
	f = newFixture(t, false, func(o *Options) { o.Web = web })
	if res, _ := f.get("/nope"); res.Code != 404 {
		t.Errorf("no 404.html: %d", res.Code)
	}
}

func TestResolveStaysInTheExport(t *testing.T) {
	h := &staticHandler{fsys: webExport()}
	for p, want := range map[string]string{
		"/../index.html": "index.html", "../../status": "status.html", "/status/../index.txt": "index.txt",
		"/a/../../../etc/passwd": "", "/status": "status.html", "/status/": "status.html", "": "index.html",
	} {
		if got := h.resolve(p); got != want {
			t.Errorf("resolve(%q) = %q, want %q", p, got, want)
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	f := newFixture(t, true)
	for _, p := range []string{"/", "/api/inventory", "/export", "/healthz", "/_next/static/chunks/a.js", "/nope"} {
		res, _ := f.get(p)
		eq(t, p+" nosniff", res.Header().Get("X-Content-Type-Options"), "nosniff")
		eq(t, p+" frame", res.Header().Get("X-Frame-Options"), "DENY")
		eq(t, p+" referrer", res.Header().Get("Referrer-Policy"), "strict-origin-when-cross-origin")
	}
	res, _ := f.get("/status")
	csp := res.Header().Get("Content-Security-Policy")
	for _, want := range []string{
		"default-src 'self'", "frame-ancestors 'none'", "object-src 'none'",
		"script-src 'self' " + hashOf(inlineScript) + " " + hashOf(`self.__next_f.push([1,"status"])`) + ";",
	} {
		if !strings.Contains(csp, want) {
			t.Errorf("page CSP %q lacks %q", csp, want)
		}
	}
	if strings.Contains(csp, "unsafe-inline';") && strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Errorf("page CSP allows inline scripts: %q", csp)
	}
	res, _ = f.get("/nope")
	if !strings.Contains(res.Header().Get("Content-Security-Policy"), hashOf(`self.__next_f.push([1,"not found"])`)) {
		t.Errorf("404 page CSP %q", res.Header().Get("Content-Security-Policy"))
	}
	res, _ = f.get("/api/status")
	eq(t, "api CSP", res.Header().Get("Content-Security-Policy"), apiCSP)
}

func TestInlineScriptHashes(t *testing.T) {
	page := `<script src="/a.js"></script><SCRIPT id="_R_">a()</SCRIPT><script>b()</script ><script>b()</script><script></script>`
	eq(t, "hashes", inlineScriptHashes([]byte(page)), []string{hashOf("a()"), hashOf("b()")})
}

// fakeAuth accepts "Authorization: Bearer good" and registers a metadata route.
type fakeAuth struct{}

func (fakeAuth) Register(mux *http.ServeMux) {
	mux.HandleFunc("/.well-known/oauth-protected-resource", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"resource":"fake"}`)
	})
	mux.HandleFunc("/mcp/oauth2/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "fake-as")
	})
}

func (fakeAuth) Protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer good" {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="/.well-known/oauth-protected-resource"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type bearer struct {
	token string
	base  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

func mcpHandler(f *fixture) http.Handler {
	return mcp.NewHTTPHandler(f.reader.Get, mcp.Options{Version: "test", Now: func() time.Time { return dbtest.T0 }})
}

func TestMCPNeedsAnAuthenticator(t *testing.T) {
	f := newFixture(t, true, func(o *Options) {
		o.MCP = mcp.NewHTTPHandler(func(context.Context) (*db.DB, error) { return nil, db.ErrNoDatabase }, mcp.Options{})
	})
	if f.srv.MCPServed() {
		t.Error("MCP served without an authenticator")
	}
	for _, m := range []string{http.MethodPost, http.MethodGet} {
		res := f.do(m, "/mcp", "Authorization", "Bearer good", "Content-Type", "application/json")
		eq(t, m+" /mcp", res.Code, 404)
	}
}

func TestMCPBehindAuthenticator(t *testing.T) {
	f := newFixture(t, true, func(o *Options) { o.Auth = fakeAuth{} })
	// Options.MCP needs the fixture's reader: rebuild with it.
	f.srv = New(Options{DB: f.reader, Web: webExport(), Logger: quiet(), Auth: fakeAuth{}, MCP: mcpHandler(f)})
	if !f.srv.MCPServed() {
		t.Fatal("MCP not served with an authenticator")
	}
	ts := httptest.NewServer(f.srv.Handler())
	defer ts.Close()

	// The authenticator's routes are its own, not the UI's.
	res, body := f.get("/.well-known/oauth-protected-resource")
	eq(t, "metadata", []any{res.Code, body}, []any{200, `{"resource":"fake"}`})
	_, body = f.get("/mcp/oauth2/authorize")
	eq(t, "as route", body, "fake-as")

	// Nothing else answers under the authenticator's prefixes, unclean or encoded paths included.
	for _, p := range []string{"/mcp/", "/mcp/other", "/mcp%2Foauth2%2Fauthorize", "/.well-known/other", "/.well-known/oauth-authorization-server/x"} {
		res, body := f.get(p)
		if res.Code != 404 || strings.Contains(body, "fake") {
			t.Errorf("%s: %d %q", p, res.Code, body)
		}
	}
	if res, _ := f.get("/mcp/oauth2/../../api/status"); res.Code == 200 {
		t.Error("an unclean path reached the API without a redirect")
	}

	// No token: 401 from the authenticator.
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	eq(t, "no token", resp.StatusCode, http.StatusUnauthorized)

	// With a token, an MCP client works end to end.
	ctx := context.Background()
	tr := &sdk.StreamableClientTransport{Endpoint: ts.URL + "/mcp", HTTPClient: &http.Client{Transport: bearer{"good", http.DefaultTransport}}}
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	r, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "search_inventory", Arguments: map[string]any{"query": "tomcat<9.0.90"}})
	if err != nil {
		t.Fatal(err)
	}
	text := r.Content[0].(*sdk.TextContent).Text
	if r.IsError || !strings.Contains(text, dbtest.KeyConfirmed) {
		t.Errorf("search over HTTP: %v %s", r.IsError, text)
	}
	// A bad token is refused even with a valid session.
	bad := &sdk.StreamableClientTransport{Endpoint: ts.URL + "/mcp", HTTPClient: &http.Client{Transport: bearer{"bad", http.DefaultTransport}}}
	if _, err := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, bad, nil); err == nil {
		t.Error("a bad token connected")
	}
}

func TestServeShutsDownGracefully(t *testing.T) {
	f := newFixture(t, true)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.srv.Serve(ctx, ln) }()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+ln.Addr().String()+"/healthz", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	eq(t, "healthz", decode[map[string]string](t, string(b)), map[string]string{"status": "ok", "database": "ok"})
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve after cancel: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after cancel")
	}
}

func TestAccessLogAtDebug(t *testing.T) {
	var buf strings.Builder
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f := newFixture(t, true, func(o *Options) { o.Logger = log })
	f.get("/api/status")
	if !strings.Contains(buf.String(), `"msg":"http request"`) || !strings.Contains(buf.String(), `"path":"/api/status"`) ||
		!strings.Contains(buf.String(), `"status":200`) {
		t.Errorf("access log: %s", buf.String())
	}
}

// The handler never writes the database file.
func TestReadOnly(t *testing.T) {
	f := newFixture(t, true)
	for _, p := range []string{"/api/inventory", "/api/status", "/export", "/healthz"} {
		f.get(p)
	}
	d, err := f.reader.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !d.ReadOnly() {
		t.Error("the server's database is not read-only")
	}
	if _, err := d.SQL().Exec("DELETE FROM endpoints"); err == nil {
		t.Error("the server's database accepted a write")
	}
}

var _ fs.FS = webExport()

func TestObservationsAPI(t *testing.T) {
	f := newFixture(t, true)
	_, body := f.get("/api/observations")
	res := decode[model.ObservationsResult](t, body)
	eq(t, "no observations yet", len(res.Observations)+len(res.Sources), 0)
	if res.Census != nil {
		t.Errorf("census before any poll: %+v", res.Census)
	}

	d, err := db.Open(context.Background(), f.file)
	if err != nil {
		t.Fatal(err)
	}
	dbtest.Observe(t, d)
	_ = d.Close()

	res2, body := f.get("/api/observations")
	eq(t, "status", res2.Code, 200)
	res = decode[model.ObservationsResult](t, body)
	eq(t, "sources", len(res.Sources), 3)
	eq(t, "observations", len(res.Observations), 5)
	if res.Census == nil || res.Census.Totals.Startds != 13 || res.Census.ByOS[1].Value != "CentOS7" {
		t.Errorf("census %+v", res.Census)
	}
	if !strings.Contains(body, `"fqdn":"ce1.example.org"`) || !strings.Contains(body, `"byCondorVersion"`) {
		t.Errorf("body %s", body)
	}

	_, body = f.get("/api/observations?software=htcondor-ce&q=ce2&census=0")
	res = decode[model.ObservationsResult](t, body)
	if len(res.Observations) != 1 || res.Observations[0].FQDN != "ce2.example.org" || res.Census != nil {
		t.Errorf("filtered %s", body)
	}
	_, body = f.get("/api/observations?source=pelican&service=cache")
	eq(t, "cache", len(decode[model.ObservationsResult](t, body).Observations), 1)

	res3 := f.do(http.MethodPost, "/api/observations")
	eq(t, "post", res3.Code, http.StatusMethodNotAllowed)
}

func TestObservationsAPINoData(t *testing.T) {
	f := newFixture(t, false)
	res, _ := f.get("/api/observations")
	eq(t, "status", res.Code, http.StatusServiceUnavailable)
}
