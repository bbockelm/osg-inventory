package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"
)

// staticHandler serves the web UI's static export (a Next.js `output: "export"` build).
//
// A request path maps to the export's files in order: "/" is index.html; an exact regular file
// (assets, RSC payloads such as index.txt requested with ?_rsc=); for a last segment without a
// dot, <path>.html (/status is status.html, although out/status/ is a directory of segment
// payloads). Anything else is 404.html with status 404. Query strings never change the file.
type staticHandler struct {
	fsys fs.FS
	log  *slog.Logger
}

func newStaticHandler(fsys fs.FS, log *slog.Logger) http.Handler {
	return &staticHandler{fsys: fsys, log: log}
}

// isRegular reports whether name is a regular file in the export.
func (h *staticHandler) isRegular(name string) bool {
	if !fs.ValidPath(name) {
		return false
	}
	fi, err := fs.Stat(h.fsys, name)
	return err == nil && fi.Mode().IsRegular()
}

// resolve maps a URL path to an export file, or "" when there is none.
func (h *staticHandler) resolve(urlPath string) string {
	name := strings.TrimPrefix(path.Clean("/"+urlPath), "/")
	if name == "" {
		name = "index.html"
	}
	if h.isRegular(name) {
		return name
	}
	if !strings.Contains(path.Base(name), ".") && h.isRegular(name+".html") {
		return name + ".html"
	}
	return ""
}

func (h *staticHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.fsys == nil {
		http.Error(w, "The web UI is not part of this build: build with -tags embed_frontend or set WEB_DIR.", http.StatusNotFound)
		return
	}
	name := h.resolve(r.URL.Path)
	if name == "" {
		if !h.isRegular("404.html") {
			http.NotFound(w, r)
			return
		}
		h.serveFile(w, r, "404.html", http.StatusNotFound)
		return
	}
	h.serveFile(w, r, name, http.StatusOK)
}

// cacheControl: build-hashed assets under _next/static never change; everything else (HTML,
// RSC payloads, the favicon) keeps its name across builds and is revalidated.
func cacheControl(name string) string {
	if strings.HasPrefix(name, "_next/static/") {
		return "public, max-age=31536000, immutable"
	}
	return "no-cache"
}

// exportTypes are the export's file types, independent of the host's MIME tables (a distroless
// image has none, and Go's built-in table lacks .txt, which the router requires as text/plain).
var exportTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".txt":   "text/plain; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".map":   "application/json; charset=utf-8",
	".ico":   "image/x-icon",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".woff2": "font/woff2",
	".woff":  "font/woff",
}

func contentType(name string) string {
	ext := strings.ToLower(path.Ext(name))
	if t, ok := exportTypes[ext]; ok {
		return t
	}
	if t := mime.TypeByExtension(ext); t != "" {
		return t
	}
	return "application/octet-stream"
}

func (h *staticHandler) serveFile(w http.ResponseWriter, r *http.Request, name string, status int) {
	f, err := h.fsys.Open(name)
	if err != nil {
		h.log.Error("static file open failed", "file", name, "error", err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = f.Close() }()
	hdr := w.Header()
	hdr.Set("Cache-Control", cacheControl(name))
	hdr.Set("Content-Type", contentType(name))
	if strings.HasSuffix(name, ".html") {
		page, err := io.ReadAll(f)
		if err != nil {
			h.log.Error("static file read failed", "file", name, "error", err.Error())
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		hdr.Set("Content-Security-Policy", pageCSP(page))
		sum := sha256.Sum256(page)
		hdr.Set("ETag", `"`+hex.EncodeToString(sum[:16])+`"`)
		if status != http.StatusOK {
			w.WriteHeader(status)
			if r.Method != http.MethodHead {
				_, _ = w.Write(page)
			}
			return
		}
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(page))
		return
	}
	var mod time.Time
	if fi, err := f.Stat(); err == nil {
		mod = fi.ModTime()
	}
	if rs, ok := f.(io.ReadSeeker); ok {
		http.ServeContent(w, r, name, mod, rs)
		return
	}
	b, err := io.ReadAll(f)
	if err != nil {
		h.log.Error("static file read failed", "file", name, "error", err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.ServeContent(w, r, name, mod, bytes.NewReader(b))
}

var (
	scriptTag = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)
	srcAttr   = regexp.MustCompile(`(?i)(?:^|\s)src\s*=`)
)

// inlineScriptHashes returns the CSP source expressions ('sha256-...') of the page's inline
// scripts: the export's hydration bootstrap and RSC payload chunks.
func inlineScriptHashes(page []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range scriptTag.FindAllSubmatch(page, -1) {
		if srcAttr.Match(m[1]) || len(m[2]) == 0 {
			continue
		}
		sum := sha256.Sum256(m[2])
		src := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		if !seen[src] {
			seen[src] = true
			out = append(out, src)
		}
	}
	return out
}

// pageCSP is the Content-Security-Policy of an export page: same-origin everything, inline
// scripts only by hash (so an injected script does not run), inline styles allowed (React sets
// style attributes), no framing, no plugins.
func pageCSP(page []byte) string {
	script := append([]string{"'self'"}, inlineScriptHashes(page)...)
	return strings.Join([]string{
		"default-src 'self'",
		"script-src " + strings.Join(script, " "),
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data:",
		"font-src 'self'",
		"connect-src 'self'",
		"object-src 'none'",
		"base-uri 'self'",
		"form-action 'self'",
		"frame-ancestors 'none'",
	}, "; ")
}

// apiCSP is the policy of every response that is not an export page: nothing loads from it.
const apiCSP = "default-src 'none'; frame-ancestors 'none'"

// securityHeaders sets the headers every response carries; export pages replace the CSP with
// their own (pageCSP). Handlers that render their own pages (the authenticator's) may set a CSP
// of their own too.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/export" || r.URL.Path == "/healthz" {
			h.Set("Content-Security-Policy", apiCSP)
		}
		next.ServeHTTP(w, r)
	})
}
