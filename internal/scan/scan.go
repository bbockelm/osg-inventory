package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/ordjson"
)

const (
	digestTTL   = time.Hour
	searchCap   = 50
	readFileCap = 16_384
)

// Scan outcomes.
const (
	StatusOK     = "ok"
	StatusFailed = "failed"
)

// Deps is what RunScan needs.
type Deps struct {
	Images ImageTools
	Create ChatCreate
	Model  string
	// WorkDir is the worker's work directory; images are pulled to WorkDir/tmp unless TmpDir is set.
	WorkDir string
	TmpDir  string
	// SbomDir, when set, receives a CycloneDX SBOM per image digest (for Dependency-Track).
	SbomDir     string
	Now         func() time.Time
	RescanAfter time.Duration
	Log         *slog.Logger
}

func scannableContainers(ep *model.EndpointRow) []model.ContainerInfo {
	var out []model.ContainerInfo
	for _, w := range ep.Backend.Workloads {
		for _, c := range w.Containers {
			if c.Image != "" {
				out = append(out, c)
			}
		}
	}
	return out
}

func older(stored string, now time.Time, age time.Duration) (bool, bool) {
	t, err := model.ParseTime(stored)
	if err != nil {
		return false, false
	}
	return now.Sub(t) >= age, true
}

// session holds the images one scan pulled and opened.
type session struct {
	deps    *Deps
	tmpRoot string
	digest  map[string]string
	pulled  map[string]string
	opened  map[string]*OciImageFs
}

func (s *session) pullTo(ctx context.Context, ref string) (string, error) {
	if dir, ok := s.pulled[ref]; ok {
		return dir, nil
	}
	dir, err := os.MkdirTemp(s.tmpRoot, "img-")
	if err != nil {
		return "", err
	}
	s.pulled[ref] = dir
	pin := ref
	if d := s.digest[ref]; d != "" {
		pin = PinRef(ref, d)
	}
	if err := s.deps.Images.Pull(ctx, pin, filepath.Join(dir, "oci")); err != nil {
		return "", err
	}
	return dir, nil
}

func (s *session) openFs(ctx context.Context, ref string) (*OciImageFs, error) {
	if f, ok := s.opened[ref]; ok {
		return f, nil
	}
	dir, err := s.pullTo(ctx, ref)
	if err != nil {
		return nil, err
	}
	f, err := OpenOciImageFs(filepath.Join(dir, "oci"))
	if err != nil {
		return nil, err
	}
	s.opened[ref] = f
	return f, nil
}

func (s *session) cleanup() {
	for _, dir := range s.pulled {
		_ = os.RemoveAll(dir)
	}
}

// facts resolves, catalogues and describes one image, reusing cached digests (for an hour)
// and SBOMs (until RescanAfter, or until its CycloneDX file is missing).
func (s *session) facts(ctx context.Context, d *db.DB, ref string, now time.Time) (*ImageFacts, error) {
	cached, err := d.GetImage(ctx, ref)
	if err != nil {
		return nil, err
	}
	var digest string
	if old, ok := older(cachedResolvedAt(cached), now, digestTTL); cached != nil && ok && !old {
		digest = cached.Digest
	} else {
		if digest, err = s.deps.Images.Digest(ctx, ref); err != nil {
			return nil, err
		}
		if err := d.PutImage(ctx, ref, digest, now); err != nil {
			return nil, err
		}
	}
	s.digest[ref] = digest

	sbom, err := d.GetSbom(ctx, digest)
	if err != nil {
		return nil, err
	}
	cdx := ""
	if s.deps.SbomDir != "" {
		cdx = CycloneDXFile(s.deps.SbomDir, digest)
	}
	stale := sbom == nil
	if sbom != nil {
		if old, ok := older(sbom.GeneratedAt, now, s.deps.RescanAfter); ok && old {
			stale = true
		}
	}
	if !stale && cdx != "" {
		if _, err := os.Stat(cdx); err != nil {
			stale = true
		}
	}
	if stale {
		dir, err := s.pullTo(ctx, ref)
		if err != nil {
			return nil, err
		}
		res, err := s.deps.Images.Sbom(ctx, filepath.Join(dir, "oci"), cdx)
		if err != nil {
			return nil, err
		}
		cfg, err := s.deps.Images.Config(ctx, PinRef(ref, digest))
		if err != nil {
			return nil, err
		}
		cfg.Normalize()
		res.Packages = nonNil(res.Packages)
		cfgJSON, err := model.MarshalJSON(cfg)
		if err != nil {
			return nil, err
		}
		pkgJSON, err := model.MarshalJSON(res.Packages)
		if err != nil {
			return nil, err
		}
		if err := d.PutSbom(ctx, digest, db.Sbom{SyftVersion: res.SyftVersion, ImageConfig: cfgJSON, Packages: pkgJSON}, now); err != nil {
			return nil, err
		}
		if res.OS != nil {
			if err := d.PutOSFacts(ctx, digest, *res.OS, now); err != nil {
				return nil, err
			}
		}
		return &ImageFacts{Ref: ref, Digest: digest, Config: cfg, Packages: res.Packages}, nil
	}
	f := &ImageFacts{Ref: ref, Digest: digest}
	if err := json.Unmarshal(sbom.ImageConfig, &f.Config); err != nil {
		return nil, fmt.Errorf("stored image config of %s: %w", digest, err)
	}
	f.Config.Normalize()
	if err := json.Unmarshal(sbom.Packages, &f.Packages); err != nil {
		return nil, fmt.Errorf("stored packages of %s: %w", digest, err)
	}
	f.Packages = nonNil(f.Packages)
	return f, nil
}

func cachedResolvedAt(img *db.Image) string {
	if img == nil {
		return ""
	}
	return img.ResolvedAt
}

// scanTools are the model's tools over one scan's images.
type scanTools struct {
	s          *session
	containers []model.ContainerInfo
	packages   []Package
}

func (t *scanTools) refFor(container string) (string, error) {
	for _, c := range t.containers {
		if c.Name == container {
			return c.Image, nil
		}
	}
	return "", fmt.Errorf("unknown container %s", container)
}

func (t *scanTools) SearchPackages(_ context.Context, pattern string) (string, error) {
	p := strings.ToLower(pattern)
	var lines []string
	seen := map[string]bool{}
	for _, x := range t.packages {
		if !strings.Contains(strings.ToLower(x.Name), p) {
			continue
		}
		l := x.Name + " " + x.Version + " " + x.Type
		if !seen[l] {
			seen[l] = true
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		return "no packages match", nil
	}
	if len(lines) > searchCap {
		return strings.Join(lines[:searchCap], "\n") + "\n" + truncMark, nil
	}
	return strings.Join(lines, "\n"), nil
}

func (t *scanTools) ListDir(ctx context.Context, container, p string) (string, error) {
	ref, err := t.refFor(container)
	if err != nil {
		return "", err
	}
	f, err := t.s.openFs(ctx, ref)
	if err != nil {
		return "", err
	}
	entries := f.ListDir(p)
	if len(entries) == 0 {
		return "(empty or missing directory)", nil
	}
	return strings.Join(entries, "\n"), nil
}

func (t *scanTools) ReadFile(ctx context.Context, container, p string) (string, error) {
	ref, err := t.refFor(container)
	if err != nil {
		return "", err
	}
	f, err := t.s.openFs(ctx, ref)
	if err != nil {
		return "", err
	}
	content, found, err := f.ReadFile(p, readFileCap)
	if err != nil {
		return "", err
	}
	if !found {
		return "(file not found)", nil
	}
	return content, nil
}

// RunScan scans one endpoint and records the result (a successful scan with its components,
// or a failed scan with backoff). It returns an error, and records nothing, for a
// *RateLimitedError or when ctx ends; it also returns one when recording fails.
func RunScan(ctx context.Context, d *db.DB, ep *model.EndpointRow, deps *Deps) (string, error) {
	started := deps.Now()
	tmpRoot := deps.TmpDir
	if tmpRoot == "" {
		tmpRoot = filepath.Join(deps.WorkDir, "tmp")
	}
	if err := os.MkdirAll(tmpRoot, 0o750); err != nil {
		return "", fmt.Errorf("scratch directory: %w", err)
	}
	s := &session{deps: deps, tmpRoot: tmpRoot, digest: map[string]string{}, pulled: map[string]string{}, opened: map[string]*OciImageFs{}}
	defer s.cleanup()

	out, digests, err := scanEndpoint(ctx, d, ep, s)
	if err != nil {
		var rl *RateLimitedError
		if errors.As(err, &rl) {
			return "", err
		}
		if ctx.Err() != nil {
			// Interrupted (the worker is stopping): not the endpoint's failure.
			return "", fmt.Errorf("scan interrupted: %w", ctx.Err())
		}
		ferr := d.SaveScanFailure(ctx, ep.ID, db.ScanFailure{Model: deps.Model, Error: err.Error(), StartedAt: started, FinishedAt: deps.Now()})
		if ferr != nil {
			return "", ferr
		}
		return StatusFailed, nil
	}
	_, err = d.SaveScanSuccess(ctx, ep.ID, db.ScanSuccess{
		Model: deps.Model, ContextHash: ep.ContextHash, Digests: digests, Output: out, StartedAt: started, FinishedAt: deps.Now(),
	}, deps.RescanAfter)
	if err != nil {
		return "", err
	}
	return StatusOK, nil
}

func scanEndpoint(ctx context.Context, d *db.DB, ep *model.EndpointRow, s *session) (model.ScanOutput, map[string]string, error) {
	deps := s.deps
	containers := scannableContainers(ep)
	now := deps.Now()
	var refs []string
	byRef := map[string]*ImageFacts{}
	for _, c := range containers {
		if _, ok := byRef[c.Image]; ok {
			continue
		}
		f, err := s.facts(ctx, d, c.Image, now)
		if err != nil {
			return model.ScanOutput{}, nil, err
		}
		refs = append(refs, c.Image)
		byRef[c.Image] = f
	}
	facts := map[string]*ImageFacts{}
	digests := map[string]string{}
	for _, c := range containers {
		facts[c.Name] = byRef[c.Image]
		digests[c.Name] = byRef[c.Image].Digest
	}
	var all []Package
	for _, r := range refs {
		all = append(all, byRef[r].Packages...)
	}
	names := make([]string, len(containers))
	primary := ""
	for i, c := range containers {
		names[i] = c.Name
		if c.Primary && primary == "" {
			primary = c.Name
		}
	}
	if primary == "" && len(containers) > 0 {
		primary = containers[0].Name
	}

	ev := BuildEvidence(ep, facts)
	res, err := RunConversation(ctx, Conversation[model.ScanOutput]{
		Create:   deps.Create,
		Model:    deps.Model,
		Evidence: ev,
		Tools:    &scanTools{s: s, containers: containers, packages: all},
		Validate: func(raw any) (model.ScanOutput, error) { return ValidateScanOutput(raw, names, primary) },
	})
	if err != nil {
		return model.ScanOutput{}, nil, err
	}

	corpus := []string{ev.Text()}
	corpus = append(corpus, res.ToolOutputs...)
	for _, p := range all {
		corpus = append(corpus, p.Name+" "+p.Version)
	}
	for _, r := range refs {
		f := byRef[r]
		corpus = append(corpus, f.Config.Env...)
		for _, k := range f.Config.Labels.Keys() {
			corpus = append(corpus, k+"="+ordjson.String(f.Config.Labels.Get(k)))
		}
	}
	for _, c := range containers {
		corpus = append(corpus, c.Image)
	}
	return ApplyHallucinationCheck(res.Output, strings.Join(corpus, "\n")), digests, nil
}

// RefreshDigests re-resolves the images of up to limit scanned endpoints (those resolved
// longest ago first) and queues an endpoint for a rescan when one of its images moved. Registry
// errors skip the image. It returns how many endpoints were queued.
func RefreshDigests(ctx context.Context, d *db.DB, images ImageTools, limit int, now time.Time) (int, error) {
	all, err := d.ScannedEndpoints(ctx)
	if err != nil {
		return 0, err
	}
	// Endpoints without images (external endpoints, whose scans record what they advertise)
	// have nothing to refresh and must not take the limit's places.
	var rows []model.EndpointRow
	for i := range all {
		if len(scannableContainers(&all[i])) > 0 {
			rows = append(rows, all[i])
		}
	}
	resolved := map[string]string{}
	resolvedAt := func(ref string) (string, error) {
		if v, ok := resolved[ref]; ok {
			return v, nil
		}
		img, err := d.GetImage(ctx, ref)
		if err != nil {
			return "", err
		}
		resolved[ref] = cachedResolvedAt(img)
		return resolved[ref], nil
	}
	oldest := make(map[int64]string, len(rows))
	for i := range rows {
		var times []string
		for _, c := range scannableContainers(&rows[i]) {
			t, err := resolvedAt(c.Image)
			if err != nil {
				return 0, err
			}
			times = append(times, t)
		}
		slices.Sort(times)
		if len(times) > 0 {
			oldest[rows[i].ID] = times[0]
		}
	}
	slices.SortStableFunc(rows, func(a, b model.EndpointRow) int { return strings.Compare(oldest[a.ID], oldest[b.ID]) })

	fresh := map[string]string{} // "" when the registry failed
	changed := 0
	for i := range rows[:min(limit, len(rows))] {
		ep := &rows[i]
		current, err := d.CurrentDigests(ctx, ep.ID)
		if err != nil {
			return changed, err
		}
		differs := false
		for _, c := range scannableContainers(ep) {
			if _, ok := fresh[c.Image]; !ok {
				dg, err := images.Digest(ctx, c.Image)
				if err == nil {
					err = d.PutImage(ctx, c.Image, dg, now)
				}
				if err != nil {
					if ctx.Err() != nil {
						return changed, ctx.Err()
					}
					dg = ""
				}
				fresh[c.Image] = dg
			}
			if dg := fresh[c.Image]; dg != "" && current[c.Name] != "" && current[c.Name] != dg {
				differs = true
			}
		}
		if differs {
			if err := d.MarkNeedsRescan(ctx, ep.ID); err != nil {
				return changed, err
			}
			changed++
		}
	}
	return changed, nil
}
