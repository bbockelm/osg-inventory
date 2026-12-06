//go:build embed_frontend

package webui_test

import (
	"bytes"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/server"
	"github.com/djw8605/osg-inventory/internal/server/webui"
)

// These tests exist only in a build with -tags embed_frontend and the export staged in dist/
// (.github/scripts/embedded-assets-tests.sh, `make build-prod`). A dist/ holding only .keep
// compiles, so they fail rather than skip when the export is missing.

// get serves one request through the server's handler, with the embedded export as its UI.
func get(t *testing.T, urlPath string) *httptest.ResponseRecorder {
	t.Helper()
	if !webui.Embedded() {
		t.Fatal("webui.Embedded() is false in an embed_frontend build")
	}
	h := server.New(server.Options{Web: webui.FS()}).Handler()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, urlPath, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// embedded reads a file of the embedded export.
func embedded(t *testing.T, name string) []byte {
	t.Helper()
	b, err := fs.ReadFile(webui.FS(), name)
	if err != nil {
		t.Fatalf("%s is not in the embedded export (was web/out staged into dist/?): %v", name, err)
	}
	return b
}

// assertServes checks that GET urlPath answers 200 with the embedded file's exact bytes.
func assertServes(t *testing.T, urlPath, file, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	want := embedded(t, file)
	w := get(t, urlPath)
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", urlPath, w.Code)
	}
	if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, contentType) {
		t.Errorf("GET %s: Content-Type %q, want %s", urlPath, got, contentType)
	}
	if !bytes.Equal(w.Body.Bytes(), want) {
		t.Errorf("GET %s: body is not the embedded %s (%d bytes, want %d)", urlPath, file, w.Body.Len(), len(want))
	}
	return w
}

func TestEmbedded_IndexIsServed(t *testing.T) {
	assertServes(t, "/", "index.html", "text/html")
	if !bytes.Contains(embedded(t, "index.html"), []byte("/_next/static/")) {
		t.Error("index.html does not reference /_next/static/: not a Next.js export")
	}
}

func TestEmbedded_StatusIsServed(t *testing.T) {
	assertServes(t, "/status", "status.html", "text/html")
}

func TestEmbedded_PagesAreServed(t *testing.T) {
	for _, page := range []string{"changes", "exposure", "eol", "external", "topology"} {
		assertServes(t, "/"+page, page+".html", "text/html")
	}
}

func TestEmbedded_NextStaticAssetIsServed(t *testing.T) {
	var asset string
	err := fs.WalkDir(webui.FS(), "_next/static", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if asset == "" && !d.IsDir() && path.Ext(p) == ".js" {
			asset = p
		}
		return nil
	})
	if err != nil || asset == "" {
		t.Fatalf("no JavaScript under _next/static in the embedded export (err %v)", err)
	}
	w := assertServes(t, "/"+asset, asset, "text/javascript")
	if cc := w.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Errorf("GET /%s: Cache-Control %q, want immutable", asset, cc)
	}
}
