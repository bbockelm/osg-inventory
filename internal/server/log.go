package server

import (
	"context"
	"log/slog"
	"net/http"
	"time"
)

// recorder remembers the status and size of a response for the access log.
type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the underlying writer (Flush for streaming MCP
// responses, deadlines).
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Flush passes flushes through for handlers that type-assert http.Flusher.
func (r *recorder) Flush() {
	_ = http.NewResponseController(r.ResponseWriter).Flush()
}

// logInfoKey carries a request's *logInfo, which handlers inside the access log fill in.
type logInfoKey struct{}

// logInfo is what the access log learns from the handlers: the signed-in user.
type logInfo struct {
	user string
}

// setLogUser records the signed-in user of r for the access log.
func setLogUser(r *http.Request, user string) {
	if info, ok := r.Context().Value(logInfoKey{}).(*logInfo); ok {
		info.user = user
	}
}

// accessLog logs every request at debug level, with the web session's user when there is one.
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.log.Enabled(r.Context(), slog.LevelDebug) {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rec := &recorder{ResponseWriter: w}
		info := &logInfo{}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), logInfoKey{}, info)))
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		attrs := []any{
			"method", r.Method, "path", r.URL.Path, "status", rec.status, "bytes", rec.bytes,
			"duration_ms", time.Since(start).Milliseconds(), "remote", r.RemoteAddr,
		}
		if info.user != "" {
			attrs = append(attrs, "user", info.user)
		}
		s.log.DebugContext(r.Context(), "http request", attrs...)
	})
}
