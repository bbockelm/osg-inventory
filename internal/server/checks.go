package server

import (
	"net/http"
	"strconv"

	"github.com/djw8605/osg-inventory/internal/livecheck"
)

// maxExpiringDays bounds the days parameter of /api/checks.
const maxExpiringDays = 3650

// checks answers GET /api/checks?finding=&status=&endpoint=&days= with the LiveCheckReport.
// finding is a finding name or "any", status a check status, endpoint a substring of the
// endpoint key, host or address, days the cert_expiring window (default 30).
func (s *Server) checks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := livecheck.Filter{Finding: param(q, "finding"), Status: param(q, "status"), Endpoint: param(q, "endpoint")}
	if !livecheck.ValidFinding(f.Finding) {
		writeJSONError(w, http.StatusBadRequest, "unknown finding")
		return
	}
	if !livecheck.ValidStatus(f.Status) {
		writeJSONError(w, http.StatusBadRequest, "unknown status")
		return
	}
	if v := param(q, "days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxExpiringDays {
			writeJSONError(w, http.StatusBadRequest, "days must be an integer from 1 to 3650")
			return
		}
		f.Days = n
	}
	d, err := s.database(r.Context())
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	rep, err := livecheck.Report(r.Context(), d, f, s.now())
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}
