package server

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
)

// Limits of GET /api/changes.
const (
	DefaultChangesLimit = 100
	MaxChangesLimit     = 1000
)

// changeQuery reads the parameters of GET /api/changes; the error is a message for the client.
func changeQuery(q url.Values, now time.Time) (db.ChangeQuery, string) {
	var (
		cq  db.ChangeQuery
		err error
	)
	if cq.Since, err = config.ParseTimeBound(q.Get("since"), now); err != nil {
		return cq, "since: " + err.Error()
	}
	if cq.Until, err = config.ParseTimeBound(q.Get("until"), now); err != nil {
		return cq, "until: " + err.Error()
	}
	cq.EndpointKey = param(q, "endpoint")
	cq.Repo = param(q, "repo")
	for _, v := range q["kind"] {
		for k := range strings.SplitSeq(v, ",") {
			if k = strings.TrimSpace(k); k != "" {
				cq.Kinds = append(cq.Kinds, k)
			}
		}
	}
	cq.Limit = DefaultChangesLimit
	if v := param(q, "limit"); v != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 1 || n > MaxChangesLimit {
			return cq, "limit must be an integer from 1 to " + strconv.Itoa(MaxChangesLimit)
		}
		cq.Limit = n
	}
	return cq, ""
}

// changes answers GET /api/changes?since=&until=&endpoint=&repo=&kind=&limit= with the endpoint
// change history, newest first. since and until take an RFC 3339 time, a date or a duration back from
// now (7d); kind may be repeated or comma-separated.
func (s *Server) changes(w http.ResponseWriter, r *http.Request) {
	cq, msg := changeQuery(r.URL.Query(), s.now())
	if msg != "" {
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	d, err := s.database(r.Context())
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	res, err := d.ListChanges(r.Context(), cq)
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
