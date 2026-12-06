// Package server is the inventory's HTTP server: the JSON API the web UI reads, the CSV/JSON
// download, the web UI's static export, a health endpoint, and MCP over streamable HTTP behind an
// authenticator. It only ever reads the database.
package server

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
)

// Authenticator protects the MCP endpoint. Register adds the authenticator's own routes (OAuth
// metadata, authorization server endpoints) to the server's mux; Protect wraps a handler so that
// only authenticated requests reach it.
type Authenticator interface {
	Register(mux *http.ServeMux)
	Protect(next http.Handler) http.Handler
}

// Options configure a Server.
type Options struct {
	// DB is the database the API reads. It may not exist yet: until the worker creates it the API
	// answers 503.
	DB *db.Reader
	// Web is the web UI's static export (index.html, status.html, _next/...). Nil serves no UI.
	Web fs.FS
	// MCP is the MCP streamable HTTP handler. It is mounted at /mcp only when Auth is set too:
	// the MCP endpoint is never served unauthenticated.
	MCP http.Handler
	// Auth guards /mcp and registers its own routes.
	Auth Authenticator
	// Logger receives access logs (at debug) and errors; slog.Default when nil.
	Logger *slog.Logger
	// Now is the clock for the scan queue counts; time.Now when nil.
	Now func() time.Time
}

// Server serves the inventory over HTTP.
type Server struct {
	db      *db.Reader
	log     *slog.Logger
	now     func() time.Time
	handler http.Handler
	// mcpServed is true when /mcp is mounted.
	mcpServed bool
}

// New builds a Server.
func New(o Options) *Server {
	s := &Server{db: o.DB, log: o.Logger, now: o.Now}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	mux := http.NewServeMux()
	mux.Handle("/api/inventory", getOnly(s.inventory))
	mux.Handle("/api/status", getOnly(s.status))
	mux.Handle("/api/changes", getOnly(s.changes))
	s.registerTopology(mux)
	mux.Handle("/api/observations", getOnly(s.observations))
	mux.Handle("/api/checks", getOnly(s.checks))
	mux.Handle("/api/eol", getOnly(s.eolReport))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONError(w, http.StatusNotFound, "not found")
	})
	mux.Handle("/export", getOnly(s.export))
	mux.Handle("/healthz", getOnly(s.healthz))
	if o.Auth != nil {
		o.Auth.Register(mux)
	}
	switch {
	case o.MCP != nil && o.Auth != nil:
		// An exact path: the authenticator owns /mcp/oauth2/.
		mux.Handle("/mcp", o.Auth.Protect(o.MCP))
		s.mcpServed = true
	default:
		if o.MCP != nil {
			s.log.Warn("mcp over http disabled: no authenticator configured")
		}
		mux.HandleFunc("/mcp", func(w http.ResponseWriter, _ *http.Request) {
			writeJSONError(w, http.StatusNotFound, "MCP over HTTP is not enabled on this server")
		})
	}
	mux.Handle("/", newStaticHandler(o.Web, s.log))
	s.handler = s.accessLog(securityHeaders(mux))
	return s
}

// getOnly answers methods other than GET and HEAD with 405.
func getOnly(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h(w, r)
	})
}

// Handler is the server's root handler.
func (s *Server) Handler() http.Handler { return s.handler }

// MCPServed reports whether /mcp is mounted.
func (s *Server) MCPServed() bool { return s.mcpServed }

// shutdownTimeout bounds how long in-flight requests may finish after the context ends.
const shutdownTimeout = 15 * time.Second

// ListenAndServe serves on addr until ctx ends, then shuts down gracefully.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Serve serves on ln until ctx ends, then shuts down gracefully. It closes ln.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
	}
	s.log.Info("http listening", "addr", ln.Addr().String(), "mcp", s.mcpServed)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	s.log.Info("http shutting down")
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	err := srv.Shutdown(sctx)
	if serr := <-errc; serr != nil && !errors.Is(serr, http.ErrServerClosed) && err == nil {
		err = serr
	}
	return err
}
