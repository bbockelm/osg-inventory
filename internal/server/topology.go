package server

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/topology"
)

// Row limits of the topology API.
const (
	topologySearchDefault = 20
	topologyListDefault   = 200
	topologyMaxLimit      = 2000
)

// registerTopology adds the read API over the stored OSG Topology copy.
func (s *Server) registerTopology(mux *http.ServeMux) {
	s.handle(mux, "/api/topology/status", getOnly(s.topologyStatus))
	s.handle(mux, "/api/topology/search", getOnly(s.topologySearch))
	s.handle(mux, "/api/topology/resource", getOnly(s.topologyResource))
	s.handle(mux, "/api/topology/services", getOnly(s.topologyServices))
	s.handle(mux, "/api/topology/downtimes", getOnly(s.topologyDowntimes))
	s.handle(mux, "/api/topology/links", getOnly(s.topologyLinks))
}

var errBadParam = errors.New("bad parameter")

// limitParam reads ?limit=, def when absent.
func limitParam(q url.Values, def int) (int, error) {
	v := param(q, "limit")
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 1 || n > topologyMaxLimit {
		return 0, errBadParam
	}
	return n, nil
}

// boolParam reads an optional true/false parameter.
func boolParam(q url.Values, name string) (*bool, error) {
	v := param(q, name)
	if v == "" {
		return nil, nil
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return nil, errBadParam
	}
	return &b, nil
}

// topologyDB is the database for a topology request; on failure it has answered.
func (s *Server) topologyDB(w http.ResponseWriter, r *http.Request) *db.DB {
	d, err := s.database(r.Context())
	if err != nil {
		s.apiError(w, r, err)
		return nil
	}
	return d
}

// topologyStatus answers GET /api/topology/status: the stored commit, the last fetch and counts.
func (s *Server) topologyStatus(w http.ResponseWriter, r *http.Request) {
	d := s.topologyDB(w, r)
	if d == nil {
		return
	}
	st, err := d.GetTopologyStatus(r.Context())
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// topologySearch answers GET /api/topology/search?q=&limit= (limit per kind).
func (s *Server) topologySearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, err := limitParam(q, topologySearchDefault)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "limit must be 1 to "+strconv.Itoa(topologyMaxLimit))
		return
	}
	d := s.topologyDB(w, r)
	if d == nil {
		return
	}
	res, err := topology.Search(r.Context(), d, q.Get("q"), limit)
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// topologyResource answers GET /api/topology/resource?name= (a resource name or a host).
func (s *Server) topologyResource(w http.ResponseWriter, r *http.Request) {
	name := param(r.URL.Query(), "name")
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "name is required (a resource name or host)")
		return
	}
	d := s.topologyDB(w, r)
	if d == nil {
		return
	}
	res, err := topology.Resource(r.Context(), d, name, s.now())
	if errors.Is(err, topology.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// topologyServices answers GET /api/topology/services?type=&vo=&facility=&site=&resourceGroup=
// &resource=&host=&active=&disabled=&hidden=&limit= with the registered services.
func (s *Server) topologyServices(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, err := limitParam(q, topologyListDefault)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "limit must be 1 to "+strconv.Itoa(topologyMaxLimit))
		return
	}
	f := topology.ServiceFilter{
		Type: param(q, "type"), VO: param(q, "vo"), Facility: param(q, "facility"), Site: param(q, "site"),
		ResourceGroup: param(q, "resourceGroup"), Resource: param(q, "resource"), Host: param(q, "host"),
	}
	var hidden *bool
	for _, b := range []struct {
		name string
		dst  **bool
	}{{"active", &f.Active}, {"disabled", &f.Disabled}, {"hidden", &hidden}} {
		if *b.dst, err = boolParam(q, b.name); err != nil {
			writeJSONError(w, http.StatusBadRequest, b.name+" must be true or false")
			return
		}
	}
	f.IncludeHidden = hidden != nil && *hidden
	d := s.topologyDB(w, r)
	if d == nil {
		return
	}
	res, err := topology.Services(r.Context(), d, f, limit)
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// topologyDowntimes answers GET /api/topology/downtimes?when=&resource=&site=&facility=&host=
// &limit=; when is current, future, upcoming (the default), past or all.
func (s *Server) topologyDowntimes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, err := limitParam(q, topologyListDefault)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "limit must be 1 to "+strconv.Itoa(topologyMaxLimit))
		return
	}
	f := topology.DowntimeFilter{
		When: param(q, "when"), Resource: param(q, "resource"), Site: param(q, "site"), Facility: param(q, "facility"),
		Host: param(q, "host"),
	}
	d := s.topologyDB(w, r)
	if d == nil {
		return
	}
	res, err := topology.Downtimes(r.Context(), d, f, s.now(), limit)
	if errors.Is(err, topology.ErrBadWhen) {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// topologyLinks answers GET /api/topology/links?endpoint=&resource= with the inventory endpoints
// matched to Topology resources by host name, and the endpoints no resource matches.
func (s *Server) topologyLinks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	d := s.topologyDB(w, r)
	if d == nil {
		return
	}
	res, err := topology.Links(r.Context(), d)
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	endpoint, resource := param(q, "endpoint"), param(q, "resource")
	if endpoint != "" || resource != "" {
		links := []model.TopologyLink{}
		for _, l := range res.Links {
			if (endpoint == "" || l.EndpointKey == endpoint) && (resource == "" || strings.EqualFold(l.Resource, resource)) {
				links = append(links, l)
			}
		}
		res.Links = links
		unmatched := []topology.UnmatchedEndpoint{}
		if resource == "" {
			for _, u := range res.Unmatched {
				if u.EndpointKey == endpoint {
					unmatched = append(unmatched, u)
				}
			}
		}
		res.Unmatched = unmatched
	}
	writeJSON(w, http.StatusOK, res)
}
