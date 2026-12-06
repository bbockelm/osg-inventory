package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/export"
	"github.com/djw8605/osg-inventory/internal/model"
)

// NoDataMessage is what the API answers (with 503) until the worker has created the database.
const NoDataMessage = "No data yet: the worker has not finished its first sync."

// errNoData marks a database that does not exist yet, or exists but has no schema yet (the
// worker is creating it).
var errNoData = errors.New("no data yet")

// database returns the read-only database, or an error matching errNoData before the worker
// has created it.
func (s *Server) database(ctx context.Context) (*db.DB, error) {
	if s.db == nil {
		return nil, errNoData
	}
	d, err := s.db.Get(ctx)
	if errors.Is(err, db.ErrNoDatabase) {
		return nil, errNoData
	}
	return d, err
}

// noSchema reports whether a query failed because the worker has created the file but not the
// tables yet.
func noSchema(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no such table")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := model.MarshalJSON(v)
	if err != nil {
		http.Error(w, "encoding failed", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b) //nolint:gosec // JSON with its content type and nosniff, not HTML
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{msg})
}

// apiError answers a failed read: 503 before the first sync, else 500 (the cause is logged, not
// sent).
func (s *Server) apiError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errNoData) || noSchema(err) {
		writeJSONError(w, http.StatusServiceUnavailable, NoDataMessage)
		return
	}
	s.log.Error("api read failed", "path", r.URL.Path, "error", err.Error())
	writeJSONError(w, http.StatusInternalServerError, "the inventory could not be read")
}

// param is a query parameter, or "" when it is absent or blank. A non-blank value is kept as
// given (untrimmed).
func param(q url.Values, name string) string {
	v := q.Get(name)
	if strings.TrimSpace(v) == "" {
		return ""
	}
	return v
}

func inventoryParams(q url.Values) model.InventoryParams {
	return model.InventoryParams{
		Q: param(q, "q"), Cluster: param(q, "cluster"), Namespace: param(q, "namespace"), Type: param(q, "type"),
		Origin: param(q, "origin"),
	}
}

func slimAll(eps []model.EndpointView) []model.EndpointView {
	out := make([]model.EndpointView, len(eps))
	for i := range eps {
		out[i] = model.SlimEndpoint(eps[i])
	}
	return out
}

// inventory answers GET /api/inventory?q=&cluster=&namespace=&type=&origin= with the
// InventoryResult, its endpoints slimmed for the browser. origin is gitops or external (empty:
// both).
func (s *Server) inventory(w http.ResponseWriter, r *http.Request) {
	d, err := s.database(r.Context())
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	inv, err := d.GetInventory(r.Context(), inventoryParams(r.URL.Query()), s.now())
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	inv.Rows, inv.VersionUnknown, inv.NotChecked = slimAll(inv.Rows), slimAll(inv.VersionUnknown), slimAll(inv.NotChecked)
	writeJSON(w, http.StatusOK, inv)
}

// status answers GET /api/status with the StatusView.
func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	d, err := s.database(r.Context())
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	st, err := d.GetStatus(r.Context(), s.now())
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

var (
	slugUnsafe = regexp.MustCompile(`[^a-z0-9.]+`)
	slugEdges  = regexp.MustCompile(`^-+|-+$`)
)

// slug makes a search usable in a file name: lowercase, runs of other characters as "-", at most
// 60 characters, "all" when nothing is left.
func slug(s string) string {
	if s == "" {
		s = "all"
	}
	out := slugEdges.ReplaceAllString(slugUnsafe.ReplaceAllString(strings.ToLower(s), "-"), "")
	if len(out) > 60 {
		out = out[:60]
	}
	if out == "" {
		return "all"
	}
	return out
}

// ExportFilename names the download of a search: osg-inventory-<query slug>-<commit>.<ext>.
func ExportFilename(q, commitSha string, json bool) string {
	commit := commitSha
	if commit == "" {
		commit = "nosync"
	}
	if len(commit) > 7 {
		commit = commit[:7]
	}
	ext := "csv"
	if json {
		ext = "json"
	}
	return "osg-inventory-" + slug(q) + "-" + commit + "." + ext
}

// export answers GET /export?q=&cluster=&namespace=&type=&format=csv|json with the search as a
// download.
func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	noData := func() {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(NoDataMessage + "\n"))
	}
	fail := func(err error) {
		if errors.Is(err, errNoData) || noSchema(err) {
			noData()
			return
		}
		s.log.Error("export failed", "error", err.Error())
		http.Error(w, "the inventory could not be read", http.StatusInternalServerError)
	}
	d, err := s.database(r.Context())
	if err != nil {
		fail(err)
		return
	}
	q := r.URL.Query()
	p := inventoryParams(q)
	inv, err := d.GetInventory(r.Context(), p, s.now())
	if err != nil {
		fail(err)
		return
	}
	ctx := export.Context{RepoURL: inv.Header.RepoURL, CommitSha: inv.Header.CommitSha}
	if ctx.TopologyRepoURL, ctx.TopologyCommit, err = d.TopologySource(r.Context()); err != nil {
		fail(err)
		return
	}
	asJSON := q.Get("format") == "json"
	var body, ctype string
	if asJSON {
		if body, err = export.JSON(&inv, ctx); err != nil {
			fail(err)
			return
		}
		ctype = "application/json; charset=utf-8"
	} else {
		body, ctype = export.CSV(&inv, ctx), "text/csv; charset=utf-8"
	}
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("Content-Disposition", `attachment; filename="`+ExportFilename(p.Q, inv.Header.CommitSha, asJSON)+`"`)
	h.Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(body)) //nolint:gosec // a CSV or JSON attachment with nosniff, not HTML
}

type health struct {
	Status string `json:"status"`
	// Database is "ok", "missing" (the worker has not created it yet) or "error".
	Database string `json:"database"`
	Error    string `json:"error,omitzero"`
}

// healthz answers GET /healthz: 200 while the process serves, with whether the database is
// readable. A missing database is not unhealthy: the UI shows "No data yet" until the worker's
// first sync.
func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	h := health{Status: "ok", Database: "ok"}
	d, err := s.database(r.Context())
	if err == nil {
		var n int
		err = d.SQL().QueryRowContext(r.Context(), "SELECT count(*) FROM sync_runs").Scan(&n)
	}
	switch {
	case err == nil:
	case errors.Is(err, errNoData) || noSchema(err):
		h.Database = "missing"
	default:
		h.Database, h.Error = "error", err.Error()
	}
	writeJSON(w, http.StatusOK, h)
}
