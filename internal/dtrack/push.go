package dtrack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/export"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/ordjson"
	"github.com/djw8605/osg-inventory/internal/scan"
)

// format is bumped when the BOM or project layout changes, so every project is pushed again
// once.
const format = 1

// digestRules are the notification rules that must cover every cluster project (scheduled rules
// need explicit projects).
var digestRules = []string{"Worklist: weekday digest"}

// maxConsecutiveFailures ends a run after this many endpoints in a row failed: DT is
// probably down.
const maxConsecutiveFailures = 5

const callTimeout = 120 * time.Second

// API is Dependency-Track's REST API.
type API interface {
	// Call sends a request to path below /api (e.g. "/v1/project"); body, when not nil, is
	// sent as JSON.
	Call(ctx context.Context, method, path string, body any) (*http.Response, error)
	URL() string
}

type client struct {
	base   string
	apiKey string
	http   *http.Client
}

// NewAPI returns the API at url (no trailing slash needed) authenticated with an API key
// (X-Api-Key) of a team with VIEW_PORTFOLIO, PORTFOLIO_MANAGEMENT_CREATE/READ/UPDATE and
// BOM_UPLOAD; with SYSTEM_CONFIGURATION_READ/UPDATE new clusters are also attached to the digest
// notification rules.
func NewAPI(baseURL, apiKey string, hc *http.Client) API {
	if hc == nil {
		hc = &http.Client{}
	}
	return &client{base: strings.TrimRight(baseURL, "/"), apiKey: apiKey, http: hc}
}

func (c *client) URL() string { return c.base }

func (c *client) Call(ctx context.Context, method, p string, body any) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, err := ordjson.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/api"+p, rd)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("X-Api-Key", c.apiKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

// PushDeps is what Push needs.
type PushDeps struct {
	DT API
	// SbomDir is where the scans keep CycloneDX SBOMs (WORK_DIR/sboms).
	SbomDir string
	Now     func() time.Time
	Log     *slog.Logger
}

// PushSummary counts what a push did.
type PushSummary struct {
	Endpoints int  `json:"endpoints"`
	Pushed    int  `json:"pushed"`
	Unchanged int  `json:"unchanged"`
	Failed    int  `json:"failed"`
	Retired   int  `json:"retired"`
	Aborted   bool `json:"aborted"`
}

type tag struct {
	Name string `json:"name"`
}

type projectRef struct {
	UUID       string  `json:"uuid"`
	Name       string  `json:"name"`
	Version    *string `json:"version"`
	Active     bool    `json:"active"`
	Classifier string  `json:"classifier"`
	Tags       []tag   `json:"tags"`
}

func (p projectRef) key() string { return p.Name + "\x00" + deref(p.Version) }

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

type dtProperty struct {
	GroupName     string `json:"groupName"`
	PropertyName  string `json:"propertyName"`
	PropertyValue string `json:"propertyValue"`
}

// do sends a request and fails on a non-success status, with the start of the response body.
func do(ctx context.Context, dt API, method, p string, body any, what string) ([]byte, error) {
	resp, err := dt.Call(ctx, method, p, body)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("%s: %d %s", what, resp.StatusCode, ordjson.UTF16Prefix(string(data), 300))
	}
	return data, nil
}

func getJSON(ctx context.Context, dt API, p string, v any) error {
	data, err := do(ctx, dt, http.MethodGet, p, nil, "GET "+p)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("GET %s: %w", p, err)
	}
	return nil
}

// activeSet is DT's active projects by name and version, in DT's order.
type activeSet struct {
	order []projectRef
	byKey map[string]projectRef
}

func activeProjects(ctx context.Context, dt API) (*activeSet, error) {
	out := &activeSet{byKey: map[string]projectRef{}}
	for page := 1; ; page++ {
		var list []projectRef
		if err := getJSON(ctx, dt, fmt.Sprintf("/v1/project?excludeInactive=true&pageSize=100&pageNumber=%d", page), &list); err != nil {
			return nil, err
		}
		for _, p := range list {
			if _, ok := out.byKey[p.key()]; !ok {
				out.order = append(out.order, p)
			}
			out.byKey[p.key()] = p
		}
		if len(list) < 100 {
			return out, nil
		}
	}
}

func patchProject(ctx context.Context, dt API, uuid string, changes *ordjson.Object) error {
	_, err := do(ctx, dt, http.MethodPatch, "/v1/project/"+uuid, changes, "patch project "+uuid)
	return err
}

type projectSpec struct {
	name, version, classifier, description, parent string
	tags                                           []string
	externalReferences                             []ExternalReference
	collection, latest                             bool
}

// ensureProject creates the project, or updates the one with its name and version, and
// returns its uuid.
func ensureProject(ctx context.Context, dt API, p projectSpec) (string, error) {
	qs := "name=" + url.QueryEscape(p.name)
	if p.version != "" {
		qs += "&version=" + url.QueryEscape(p.version)
	}
	resp, err := dt.Call(ctx, http.MethodGet, "/v1/project/lookup?"+qs, nil)
	if err != nil {
		return "", fmt.Errorf("lookup %s: %w", p.name, err)
	}
	data, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return "", fmt.Errorf("lookup %s: %w", p.name, err)
	}
	if resp.StatusCode != http.StatusNotFound && (resp.StatusCode < 200 || resp.StatusCode > 299) {
		return "", fmt.Errorf("lookup %s: %d %s", p.name, resp.StatusCode, ordjson.UTF16Prefix(string(data), 300))
	}
	existing := ""
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		var found struct {
			UUID string `json:"uuid"`
		}
		if err := json.Unmarshal(data, &found); err != nil {
			return "", fmt.Errorf("lookup %s: %w", p.name, err)
		}
		existing = found.UUID
	}
	tags := make([]any, len(p.tags))
	for i, t := range p.tags {
		tags[i] = ordjson.NewObject().Set("name", t)
	}
	body := ordjson.NewObject().Set("name", p.name)
	if p.version != "" {
		body.Set("version", p.version)
	}
	body.Set("classifier", p.classifier)
	if p.description != "" {
		body.Set("description", p.description)
	}
	if p.parent != "" {
		body.Set("parent", ordjson.NewObject().Set("uuid", p.parent))
	}
	body.Set("tags", tags)
	if p.externalReferences != nil {
		refs := make([]any, len(p.externalReferences))
		for i, r := range p.externalReferences {
			refs[i] = ordjson.NewObject().Set("type", r.Type).Set("url", r.URL)
		}
		body.Set("externalReferences", refs)
	}
	if p.collection {
		// Cluster and namespace projects roll up their children's risk instead of holding a BOM.
		body.Set("collectionLogic", "AGGREGATE_DIRECT_CHILDREN")
	}
	if p.latest {
		body.Set("isLatest", true)
	}
	body.Set("active", true)
	if existing != "" {
		body.Set("uuid", existing)
		if _, err := do(ctx, dt, http.MethodPost, "/v1/project", body, "update "+p.name); err != nil {
			return "", err
		}
		return existing, nil
	}
	data, err = do(ctx, dt, http.MethodPut, "/v1/project", body, "create "+p.name)
	if err != nil {
		return "", err
	}
	var created struct {
		UUID string `json:"uuid"`
	}
	if err := json.Unmarshal(data, &created); err != nil {
		return "", fmt.Errorf("create %s: %w", p.name, err)
	}
	return created.UUID, nil
}

// syncProperties writes the project's osg properties that differ from what DT has.
func syncProperties(ctx context.Context, dt API, uuid string, props Properties) error {
	var list []dtProperty
	if err := getJSON(ctx, dt, "/v1/project/"+uuid+"/property", &list); err != nil {
		return err
	}
	current := map[string]string{}
	for _, p := range list {
		if p.GroupName == "osg" {
			current[p.PropertyName] = p.PropertyValue
		}
	}
	for _, pr := range props {
		value := ordjson.UTF16Prefix(pr.Value, 1000)
		old, has := current[pr.Name]
		if value == "" || (has && old == value) {
			continue
		}
		method := http.MethodPut
		if has {
			method = http.MethodPost
		}
		body := ordjson.NewObject().Set("groupName", "osg").Set("propertyName", pr.Name).Set("propertyValue", value).Set("propertyType", "STRING")
		if _, err := do(ctx, dt, method, "/v1/project/"+uuid+"/property", body, "property "+pr.Name); err != nil {
			return err
		}
	}
	return nil
}

// retireOldImages sets the endpoint's other versions inactive before its current image is
// written, and when the current tag now points at a different digest, moves the old image aside
// as "<tag> (<old digest>)".
func retireOldImages(ctx context.Context, dt API, name, version string, digest *string, log *slog.Logger) error {
	var all []projectRef
	if err := getJSON(ctx, dt, "/v1/project?name="+url.QueryEscape(name)+"&pageSize=100", &all); err != nil {
		return err
	}
	var versions []projectRef
	taken := map[string]bool{}
	for _, p := range all {
		if p.Name == name {
			versions = append(versions, p)
			taken[deref(p.Version)] = true
		}
	}
	for _, p := range versions {
		if p.Version != nil && *p.Version == version {
			if digest == nil {
				continue
			}
			var props []dtProperty
			if err := getJSON(ctx, dt, "/v1/project/"+p.UUID+"/property", &props); err != nil {
				return err
			}
			old := ""
			for _, x := range props {
				if x.GroupName == "osg" && x.PropertyName == "digest" {
					old = x.PropertyValue
					break
				}
			}
			if old == "" || old == *digest {
				continue
			}
			// A tag that went back to an image it had before already has "<tag> (<digest>)":
			// number the next one.
			aside := fmt.Sprintf("%s (%s)", version, ShortDigest(old))
			for n := 2; taken[aside]; n++ {
				aside = fmt.Sprintf("%s (%s) %d", version, ShortDigest(old), n)
			}
			taken[aside] = true
			if err := patchProject(ctx, dt, p.UUID, ordjson.NewObject().Set("version", aside).Set("active", false).Set("isLatest", false)); err != nil {
				return err
			}
			log.Info("dt.image_moved", "project", name, "version", version, "from", ShortDigest(old), "to", ShortDigest(*digest))
		} else if p.Active {
			if err := patchProject(ctx, dt, p.UUID, ordjson.NewObject().Set("active", false).Set("isLatest", false)); err != nil {
				return err
			}
		}
	}
	return nil
}

// coverInDigests attaches cluster projects to the digest rules; it is skipped quietly without
// permission to read them.
func coverInDigests(ctx context.Context, dt API, clusters []string) error {
	resp, err := dt.Call(ctx, http.MethodGet, "/v1/notification/rule", nil)
	if err != nil {
		return fmt.Errorf("notification rules: %w", err)
	}
	data, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil //nolint:nilerr // a key without permission to read rules skips this step
	}
	var rules []struct {
		UUID     string `json:"uuid"`
		Name     string `json:"name"`
		Projects []struct {
			UUID string `json:"uuid"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(data, &rules); err != nil {
		return fmt.Errorf("notification rules: %w", err)
	}
	for _, rule := range rules {
		if !contains(digestRules, rule.Name) {
			continue
		}
		for _, c := range clusters {
			covered := false
			for _, p := range rule.Projects {
				if p.UUID == c {
					covered = true
				}
			}
			if covered {
				continue
			}
			resp, err := dt.Call(ctx, http.MethodPost, "/v1/notification/rule/"+rule.UUID+"/project/"+c, nil)
			if err != nil {
				return fmt.Errorf("notification rule %s: %w", rule.Name, err)
			}
			_ = resp.Body.Close()
		}
	}
	return nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// HashOf is the hash of what a push writes for a project (stored in dt_projects).
func HashOf(d DesiredProject, parent string) (string, error) {
	b, err := model.MarshalJSON(struct {
		Format int            `json:"FORMAT"`
		Parent string         `json:"parent"`
		D      DesiredProject `json:"d"`
	}{format, parent, d})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// Push loads the inventory into Dependency-Track. Only endpoints whose project or BOM changed
// since the last push are written (each upload makes DT analyse the BOM again); a project
// removed or set inactive in DT counts as changed. Endpoints gone from the inventory keep their
// projects, set inactive. It returns nil when there is nothing to push yet (no finished sync).
// A cancelled ctx stops the run between endpoints, with Aborted set.
func Push(ctx context.Context, d *db.DB, deps PushDeps) (*PushSummary, error) {
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	log := deps.Log
	if log == nil {
		log = slog.Default()
	}
	dt := deps.DT
	inv, err := d.GetInventory(ctx, model.InventoryParams{}, now())
	if err != nil {
		return nil, err
	}
	if inv.Header.CommitSha == "" || len(inv.Rows) == 0 {
		return nil, nil
	}
	repoURL, err := d.GetState(ctx, db.StateRepoURL)
	if err != nil {
		return nil, err
	}
	ectx := export.Context{RepoURL: deref(repoURL), CommitSha: inv.Header.CommitSha}
	// External endpoints (OSG services outside the GitOps repository) have no image or SBOM;
	// Dependency-Track only gets the GitOps inventory.
	eps := make([]export.Row, 0, len(inv.Rows))
	for i := range inv.Rows {
		if inv.Rows[i].Origin != model.OriginExternal {
			eps = append(eps, export.JSONRow(&inv.Rows[i], ectx))
		}
	}
	if len(eps) == 0 {
		return nil, nil
	}
	names := ProjectNames(eps)
	summary := &PushSummary{Endpoints: len(eps)}

	active, err := activeProjects(ctx, dt)
	if err != nil {
		return nil, err
	}
	namespaces, err := ensureCollections(ctx, dt, active, eps)
	if err != nil {
		return nil, err
	}

	failedInARow := 0
	for i := range eps {
		e := &eps[i]
		if ctx.Err() != nil {
			summary.Aborted = true
			break
		}
		name := names[e.Key]
		digest, sbom, err := imageSbom(ctx, d, e.Image, deps.SbomDir)
		if err != nil {
			return nil, err
		}
		want, err := NewDesiredProject(e, name, digest, sbom)
		if err != nil {
			return nil, err
		}
		parent := namespaces[e.Cluster+"/"+e.Namespace]
		hash, err := HashOf(want, parent)
		if err != nil {
			return nil, err
		}
		last, err := d.GetDTProject(ctx, name)
		if err != nil {
			return nil, err
		}
		if last != nil && last.Hash == hash {
			if a, ok := active.byKey[name+"\x00"+want.Version]; ok && a.UUID == last.UUID {
				summary.Unchanged++
				continue
			}
		}
		if err := pushOne(ctx, d, dt, want, parent, digest, hash, now, log); err != nil {
			summary.Failed++
			log.Error("dt.endpoint_error", "project", name, "error", err.Error())
			if failedInARow++; failedInARow >= maxConsecutiveFailures {
				return nil, fmt.Errorf("%d endpoints in a row failed; last: %w", failedInARow, err)
			}
			continue
		}
		summary.Pushed++
		failedInARow = 0
	}
	if summary.Aborted {
		return summary, nil
	}

	if summary.Retired, err = retireGone(ctx, dt, active, eps, names); err != nil {
		return nil, err
	}
	return summary, nil
}

// ensureCollections finds or creates the cluster and namespace projects, attaches the clusters
// to the digest rules, and returns the namespace projects by "cluster/namespace".
func ensureCollections(ctx context.Context, dt API, active *activeSet, eps []export.Row) (map[string]string, error) {
	collection := func(name string, p projectSpec) (string, error) {
		if a, ok := active.byKey[name+"\x00"]; ok {
			return a.UUID, nil
		}
		p.name, p.classifier, p.collection = name, "PLATFORM", true
		return ensureProject(ctx, dt, p)
	}
	clusters := map[string]string{}
	var clusterOrder []string
	namespaces := map[string]string{}
	for _, e := range eps {
		if _, ok := clusters[e.Cluster]; !ok {
			uuid, err := collection(e.Cluster, projectSpec{description: "Kubernetes cluster " + e.Cluster, tags: []string{"cluster:" + e.Cluster}})
			if err != nil {
				return nil, err
			}
			clusters[e.Cluster] = uuid
			clusterOrder = append(clusterOrder, uuid)
		}
		ns := e.Cluster + "/" + e.Namespace
		if _, ok := namespaces[ns]; !ok {
			uuid, err := collection(ns, projectSpec{parent: clusters[e.Cluster], tags: []string{"cluster:" + e.Cluster, "namespace:" + e.Namespace}})
			if err != nil {
				return nil, err
			}
			namespaces[ns] = uuid
		}
	}
	if err := coverInDigests(ctx, dt, clusterOrder); err != nil {
		return nil, err
	}
	return namespaces, nil
}

// imageSbom returns the image's resolved digest and its CycloneDX SBOM from the scans, when
// there are.
func imageSbom(ctx context.Context, d *db.DB, image *string, sbomDir string) (digest, sbom *string, err error) {
	if image == nil {
		return nil, nil, nil
	}
	img, err := d.GetImage(ctx, *image)
	if err != nil || img == nil {
		return nil, nil, err
	}
	digest = &img.Digest
	if b, err := os.ReadFile(scan.CycloneDXFile(sbomDir, img.Digest)); err == nil { //nolint:gosec // our own SBOM directory
		s := string(b)
		sbom = &s
	}
	return digest, sbom, nil
}

// retireGone sets inactive the endpoint projects whose endpoints left the inventory. Only
// clusters this inventory covers are touched, so a partial or test inventory can't retire
// everything else.
func retireGone(ctx context.Context, dt API, active *activeSet, eps []export.Row, names map[string]string) (int, error) {
	covered := map[string]bool{}
	current := map[string]bool{}
	for _, e := range eps {
		covered["cluster:"+e.Cluster] = true
		current[names[e.Key]] = true
	}
	retired := 0
	for _, p := range active.order {
		ours := false
		if p.Classifier == "CONTAINER" {
			for _, t := range p.Tags {
				if covered[t.Name] {
					ours = true
				}
			}
		}
		if !ours || current[p.Name] {
			continue
		}
		if err := patchProject(ctx, dt, p.UUID, ordjson.NewObject().Set("active", false).Set("isLatest", false)); err != nil {
			return retired, err
		}
		retired++
	}
	return retired, nil
}

func pushOne(ctx context.Context, d *db.DB, dt API, want DesiredProject, parent string, digest *string, hash string, now func() time.Time, log *slog.Logger) error {
	if err := retireOldImages(ctx, dt, want.Name, want.Version, digest, log); err != nil {
		return err
	}
	uuid, err := ensureProject(ctx, dt, projectSpec{
		name: want.Name, version: want.Version, classifier: "CONTAINER", description: want.Description, parent: parent,
		tags: want.Tags, externalReferences: want.ExternalReferences, latest: true,
	})
	if err != nil {
		return err
	}
	if err := syncProperties(ctx, dt, uuid, want.Properties); err != nil {
		return err
	}
	// DT accepts the BOM here and processes it later; a BOM it fails to process is not
	// noticed, so it is not sent again until the endpoint changes.
	body := ordjson.NewObject().Set("project", uuid).Set("bom", base64.StdEncoding.EncodeToString([]byte(want.Bom)))
	if _, err := do(ctx, dt, http.MethodPut, "/v1/bom", body, "BOM for "+want.Name); err != nil {
		return err
	}
	return d.SaveDTProject(ctx, db.DTProject{Name: want.Name, Version: want.Version, UUID: uuid, Hash: hash}, now())
}
