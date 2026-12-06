package server

import (
	"net/http"
	"strconv"

	"github.com/djw8605/osg-inventory/internal/eol"
)

// eolReport answers GET /api/eol?status=&basis=&kind=&endpoint=&name=&limit= with the stored
// end-of-life evaluations (status, basis and kind take comma-separated lists).
func (s *Server) eolReport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	query := eol.Query{
		Status: param(q, "status"), Basis: param(q, "basis"), Kind: param(q, "kind"),
		Endpoint: param(q, "endpoint"), Name: param(q, "name"),
	}
	if l := param(q, "limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 {
			writeJSONError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		query.Limit = n
	}
	d, err := s.database(r.Context())
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	rep, err := eol.BuildReport(r.Context(), d, query)
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}
