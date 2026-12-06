package eol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// DefaultAPI is endoflife.date's API v1.
const DefaultAPI = "https://endoflife.date/api/v1"

const (
	fetchTimeout = 2 * time.Minute
	// maxCatalogBytes bounds the response (the full catalogue is about 3 MB).
	maxCatalogBytes = 64 << 20
	// minProducts guards against storing a truncated or empty catalogue over a good one.
	minProducts = 50
	userAgent   = "osg-inventory-eol"
)

// apiProduct is a product of GET /products/full.
type apiProduct struct {
	Name        string   `json:"name"`
	Label       string   `json:"label"`
	Category    string   `json:"category"`
	Aliases     []string `json:"aliases"`
	Identifiers []struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"identifiers"`
	Links struct {
		HTML string `json:"html"`
	} `json:"links"`
	Releases []struct {
		Name         string  `json:"name"`
		Codename     *string `json:"codename"`
		Label        *string `json:"label"`
		ReleaseDate  *string `json:"releaseDate"`
		IsLTS        bool    `json:"isLts"`
		EOASFrom     *string `json:"eoasFrom"`
		EOLFrom      *string `json:"eolFrom"`
		EOESFrom     *string `json:"eoesFrom"`
		IsEOL        bool    `json:"isEol"`
		IsMaintained bool    `json:"isMaintained"`
		Latest       *struct {
			Name string  `json:"name"`
			Date *string `json:"date"`
		} `json:"latest"`
	} `json:"releases"`
}

type apiFull struct {
	GeneratedAt string       `json:"generated_at"`
	Total       int          `json:"total"`
	Result      []apiProduct `json:"result"`
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// date keeps a YYYY-MM-DD date (the API's format) and drops anything else.
func date(s *string) string {
	v := deref(s)
	if _, err := time.Parse(dateLayout, v); err != nil {
		return ""
	}
	return v
}

// Catalogue is a fetched endoflife.date catalogue.
type Catalogue struct {
	GeneratedAt string
	Products    []model.EOLProduct
}

// Fetch downloads the whole catalogue (GET {base}/products/full) in one request.
func Fetch(ctx context.Context, client *http.Client, base string) (*Catalogue, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	url := strings.TrimRight(base, "/") + "/products/full"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("endoflife.date: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("endoflife.date: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("endoflife.date: GET %s: HTTP %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCatalogBytes+1))
	if err != nil {
		return nil, fmt.Errorf("endoflife.date: read: %w", err)
	}
	if len(body) > maxCatalogBytes {
		return nil, errors.New("endoflife.date: response too large")
	}
	return ParseFull(body)
}

// ParseFull parses a GET /products/full response.
func ParseFull(body []byte) (*Catalogue, error) {
	var full apiFull
	if err := json.Unmarshal(body, &full); err != nil {
		return nil, fmt.Errorf("endoflife.date: parse: %w", err)
	}
	if len(full.Result) < minProducts {
		return nil, fmt.Errorf("endoflife.date: only %d products in the catalogue, keeping the cached one", len(full.Result))
	}
	out := &Catalogue{GeneratedAt: full.GeneratedAt, Products: make([]model.EOLProduct, 0, len(full.Result))}
	seen := map[string]bool{}
	for _, p := range full.Result {
		if p.Name == "" || seen[p.Name] {
			continue
		}
		seen[p.Name] = true
		mp := model.EOLProduct{
			Name: p.Name, Label: p.Label, Category: p.Category, Aliases: p.Aliases, Link: p.Links.HTML,
			Identifiers: []model.EOLIdentifier{}, Releases: []model.EOLRelease{},
		}
		if mp.Label == "" {
			mp.Label = p.Name
		}
		if mp.Aliases == nil {
			mp.Aliases = []string{}
		}
		for _, id := range p.Identifiers {
			mp.Identifiers = append(mp.Identifiers, model.EOLIdentifier{Type: id.Type, ID: id.ID})
		}
		rel := map[string]bool{}
		for _, r := range p.Releases {
			if r.Name == "" || rel[r.Name] {
				continue
			}
			rel[r.Name] = true
			mr := model.EOLRelease{
				Name: r.Name, Label: deref(r.Label), Codename: deref(r.Codename), ReleaseDate: date(r.ReleaseDate),
				IsLTS: r.IsLTS, EOASFrom: date(r.EOASFrom), EOLFrom: date(r.EOLFrom), EOESFrom: date(r.EOESFrom),
				IsEOL: r.IsEOL, IsMaintained: r.IsMaintained,
			}
			if r.Latest != nil {
				mr.Latest, mr.LatestDate = r.Latest.Name, date(r.Latest.Date)
			}
			mp.Releases = append(mp.Releases, mr)
		}
		out.Products = append(out.Products, mp)
	}
	return out, nil
}
