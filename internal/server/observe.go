package server

import (
	"net/http"

	"github.com/djw8605/osg-inventory/internal/model"
)

// observations answers GET /api/observations?source=&service=&software=&q=&stale=1&census=0 with
// the ObservationsResult: each source's poll status, what external services advertise about
// themselves and the latest OSPool execute-point census (left out with census=0). Observations
// the latest successful poll did not see are included with stale=1.
func (s *Server) observations(w http.ResponseWriter, r *http.Request) {
	d, err := s.database(r.Context())
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	q := r.URL.Query()
	res, err := d.GetObservations(r.Context(), model.ObservationsParams{
		Source: param(q, "source"), Service: param(q, "service"), Software: param(q, "software"), Q: param(q, "q"),
		IncludeStale: q.Get("stale") == "1",
	})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	if q.Get("census") == "0" {
		res.Census = nil
	}
	writeJSON(w, http.StatusOK, res)
}
