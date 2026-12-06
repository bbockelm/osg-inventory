package observe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/djw8605/osg-inventory/internal/model"
)

// UserAgent identifies the observer's HTTP requests.
const UserAgent = "osg-inventory-observe"

// directorServersPath is the director's public list of the origins and caches registered
// with it, with the version each reports.
const directorServersPath = "/api/v1.0/director_ui/servers"

// maxDirectorBody caps the server list read from a director.
const maxDirectorBody = 32 << 20

// directorServer is the part of a director's server list entry that is kept.
type directorServer struct {
	Name         string `json:"name"`
	Type         string `json:"type"`
	URL          string `json:"url"`
	WebURL       string `json:"webUrl"`
	Version      string `json:"version"`
	StorageType  string `json:"storageType"`
	HealthStatus string `json:"healthStatus"`
	ServerStatus string `json:"serverStatus"`
	FromTopology bool   `json:"fromTopology"`
}

// urlHostPort is the lowercased host and the port of a URL (the scheme's default when absent).
func urlHostPort(raw string) (string, int, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return "", 0, false
	}
	port := 0
	switch strings.ToLower(u.Scheme) {
	case "https":
		port = 443
	case "http":
		port = 80
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return "", 0, false
		}
		port = n
	}
	return strings.ToLower(u.Hostname()), port, true
}

// serverObservation turns a server list entry into an observation of an origin or cache at
// the host and port of its URL.
func serverObservation(s *directorServer, director string) (model.ServiceObservation, bool) {
	fqdn, port, ok := urlHostPort(s.URL)
	service := strings.ToLower(strings.TrimSpace(s.Type))
	if !ok || service == "" || s.Name == "" {
		return model.ServiceObservation{}, false
	}
	return model.ServiceObservation{
		FQDN: fqdn, Port: port, Service: service, Name: s.Name,
		Software: software(softwarePelican, strings.TrimSpace(s.Version)),
		Attrs: attrs("url", s.URL, "webUrl", s.WebURL, "storageType", s.StorageType, "healthStatus", s.HealthStatus,
			"serverStatus", s.ServerStatus, "fromTopology", strconv.FormatBool(s.FromTopology), "director", director),
	}, true
}

// directorVersion reads the Pelican version from a director's Server header ("pelican/26.0.0").
func directorVersion(server string) string {
	for _, f := range strings.Fields(server) {
		if name, v, ok := strings.Cut(f, "/"); ok && strings.EqualFold(name, "pelican") {
			return v
		}
	}
	return ""
}

func (r *Runner) pollPelican(ctx context.Context) *result {
	res := &result{target: strings.Join(r.cfg.PelicanDirectors, ","), parts: len(r.cfg.PelicanDirectors)}
	for _, dir := range r.cfg.PelicanDirectors {
		obs, err := r.director(ctx, dir)
		if err != nil {
			res.fail(err)
			continue
		}
		res.observations = append(res.observations, obs...)
	}
	return res
}

// director fetches one director's server list: the director itself, then its origins and caches.
func (r *Runner) director(ctx context.Context, base string) ([]model.ServiceObservation, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+directorServersPath, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("director %s: %w", base, err)
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := r.deps.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("director %s: %w", base, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("director %s: server list answered %s", base, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDirectorBody+1))
	if err != nil {
		return nil, fmt.Errorf("director %s: read server list: %w", base, err)
	}
	if len(body) > maxDirectorBody {
		return nil, fmt.Errorf("director %s: server list exceeds %d bytes", base, maxDirectorBody)
	}
	var servers []directorServer
	if err := json.Unmarshal(body, &servers); err != nil {
		return nil, fmt.Errorf("director %s: parse server list: %w", base, err)
	}
	var out []model.ServiceObservation
	if fqdn, port, ok := urlHostPort(base); ok {
		out = append(out, model.ServiceObservation{
			FQDN: fqdn, Port: port, Service: servicePelicanDir, Name: fqdn,
			Software: software(softwarePelican, directorVersion(resp.Header.Get("Server"))),
			Attrs:    attrs("url", base),
		})
	}
	for i := range servers {
		if o, ok := serverObservation(&servers[i], base); ok {
			out = append(out, o)
		}
	}
	return out, nil
}
