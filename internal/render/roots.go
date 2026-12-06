// Package render renders a GitOps repository the way Flux applies it: each configured entry
// point is a kustomize root; Flux Kustomizations found in a root are followed to further roots
// (on the cluster their kubeConfig names), and every HelmRelease found is rendered with Helm.
package render

import (
	"context"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/djw8605/osg-inventory/internal/jscompat"
	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/model"
)

// Located is a rendered object with where it applies: the cluster and namespace, the root that
// rendered it, and the chain of roots that led there (entry point first).
type Located struct {
	Obj       *manifest.Map
	Cluster   string
	Namespace string
	RootPath  string
	RootChain []string
}

// HelmContext is what a HelmRelease renders against.
type HelmContext struct {
	Cluster   string
	Namespace string
	// RepoObjects are all objects the kustomize roots rendered (HelmRepositories, ConfigMaps
	// holding values, ...).
	RepoObjects []*manifest.Map
	Config      model.InventoryConfig
}

// HelmResult is a rendered HelmRelease: its objects and remarks about what was skipped.
type HelmResult struct {
	Objects []*manifest.Map
	Notes   []string
}

// Deps are the renderers All uses.
type Deps struct {
	// KustomizeBuild renders the kustomization at a repository-relative path.
	KustomizeBuild func(ctx context.Context, relPath string) ([]*manifest.Map, error)
	// RenderHelmRelease renders one HelmRelease.
	RenderHelmRelease func(ctx context.Context, hr *manifest.Map, hc HelmContext) (HelmResult, error)
	// InventoriedRepos are the other repositories of a multi-repository inventory. A Flux
	// Kustomization whose source is one of them is left to that repository's own entry points:
	// it is not followed, and not reported as a hop error.
	InventoriedRepos []string
}

// Result is everything a render of the repository produced.
type Result struct {
	Roots   []model.RootSummary
	Objects []Located
	Errors  []model.RenderError
	// RootNotes holds remarks per root path (HelmRelease values that were skipped, ...).
	RootNotes map[string][]string
}

var (
	schemeRe = regexp.MustCompile(`^[a-z+]+://`)
	userRe   = regexp.MustCompile(`^[^@/]+@`)
	scpRe    = regexp.MustCompile(`^([^/:]+):`)
)

// normalizeRepoURL reduces a git URL to host/path, lower-cased, so ssh, https and scp-style
// spellings of one repository compare equal.
func normalizeRepoURL(u string) string {
	s := strings.ToLower(jscompat.Trim(u))
	s = schemeRe.ReplaceAllString(s, "")
	s = userRe.ReplaceAllString(s, "")
	// host:path (scp style), but not host:port.
	if m := scpRe.FindStringSubmatchIndex(s); m != nil {
		rest := s[m[1]:]
		if rest == "" || rest[0] < '0' || rest[0] > '9' {
			s = s[m[2]:m[3]] + "/" + rest
		}
	}
	s = strings.TrimRight(s, "/")
	return strings.TrimSuffix(s, ".git")
}

// SameRepo reports whether two git URLs name the same repository.
func SameRepo(a, b string) bool {
	return normalizeRepoURL(a) == normalizeRepoURL(b)
}

// IsFluxKustomization reports whether o is a Flux Kustomization (not a kustomize config file).
func IsFluxKustomization(o *manifest.Map) bool {
	return manifest.Str(o.Get("kind")) == "Kustomization" &&
		strings.HasPrefix(manifest.JSString(o.Get("apiVersion")), "kustomize.toolkit.fluxcd.io/")
}

// IsHelmRelease reports whether o is a Flux HelmRelease.
func IsHelmRelease(o *manifest.Map) bool {
	return manifest.Str(o.Get("kind")) == "HelmRelease" &&
		strings.HasPrefix(manifest.JSString(o.Get("apiVersion")), "helm.toolkit.fluxcd.io/")
}

// normalizeRepoPath makes a repository-relative path canonical: no leading or trailing slash,
// no . or .. segments that can be resolved, and "" for the repository root.
func normalizeRepoPath(p string) string {
	n := path.Clean(strings.TrimLeft(p, "/"))
	if n == "." {
		return ""
	}
	return strings.TrimRight(n, "/")
}

func insideRepo(repoReal, abs string) bool {
	return abs == repoReal || strings.HasPrefix(abs, repoReal+string(filepath.Separator))
}

type queueItem struct {
	cluster        string
	namespace      string
	path           string
	origin         model.RootOrigin
	parent         string
	chain          []string
	forceNamespace bool
}

type renderer struct {
	repoPath string
	cfg      model.InventoryConfig
	deps     Deps
	res      Result
}

// where identifies an object a render error is about.
type where struct {
	cluster, namespace, path, object string
}

func (r *renderer) addError(w where, stage, msg string) {
	r.res.Errors = append(r.res.Errors, model.RenderError{
		Cluster: w.cluster, Namespace: w.namespace, Path: w.path, Stage: stage, Message: msg, Object: w.object,
	})
}

// mapKubeconfig returns the cluster a kubeConfig secret is mapped to in the config, recording a
// hop error (and returning "unknown:<secret>") when it is not mapped.
func (r *renderer) mapKubeconfig(secret string, w where) string {
	if mapped := r.cfg.Kubeconfigs[secret]; mapped != "" {
		return mapped
	}
	r.addError(w, model.StageHop, fmt.Sprintf("kubeConfig secret %s is not mapped to a cluster in config kubeconfigs", secret))
	return "unknown:" + secret
}

// All renders every enabled entry point, the roots their Flux Kustomizations lead to, and
// every HelmRelease found. Failures of single roots are recorded in the result, not returned.
func All(ctx context.Context, repoPath string, cfg model.InventoryConfig, deps Deps) (Result, error) {
	r := &renderer{repoPath: repoPath, cfg: cfg, deps: deps, res: Result{RootNotes: map[string][]string{}}}
	repoReal, err := filepath.EvalSymlinks(repoPath)
	if err != nil {
		return Result{}, fmt.Errorf("resolve repository path: %w", err)
	}
	if repoReal, err = filepath.Abs(repoReal); err != nil {
		return Result{}, fmt.Errorf("resolve repository path: %w", err)
	}
	if err := r.renderRoots(ctx, repoReal); err != nil {
		return Result{}, err
	}
	if err := r.renderHelmReleases(ctx); err != nil {
		return Result{}, err
	}
	return r.res, nil
}

func (r *renderer) renderRoots(ctx context.Context, repoReal string) error {
	var queue []queueItem
	for _, e := range r.cfg.Entrypoints {
		if !e.Enabled {
			continue
		}
		p := normalizeRepoPath(e.Path)
		queue = append(queue, queueItem{
			cluster: e.Cluster, namespace: e.Namespace, path: p,
			origin: model.OriginEntrypoint, chain: []string{p},
		})
	}
	seen := map[string]bool{}
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		item := queue[0]
		queue = queue[1:]
		resolved, err := filepath.EvalSymlinks(filepath.Join(r.repoPath, item.path))
		if err == nil {
			resolved, err = filepath.Abs(resolved)
		}
		if err != nil {
			resolved, _ = filepath.Abs(filepath.Join(r.repoPath, item.path))
		}
		if strings.HasPrefix(item.path, "..") || !insideRepo(repoReal, resolved) {
			r.res.Roots = append(r.res.Roots, model.RootSummary{
				Cluster: item.cluster, Namespace: item.namespace, Path: item.path, Origin: item.origin,
				Status: "failed", Parent: item.parent,
			})
			stage := model.StageHop
			if item.origin == model.OriginEntrypoint {
				stage = model.StageKustomize
			}
			r.addError(where{item.cluster, item.namespace, item.path, ""}, stage,
				fmt.Sprintf("refused: path %s is outside the repository", item.path))
			continue
		}
		key := item.cluster + "|" + item.namespace + "|" + resolved
		if seen[key] {
			continue
		}
		seen[key] = true
		queue = append(queue, r.renderRoot(ctx, item)...)
	}
	return nil
}

// renderRoot renders one kustomize root and returns the Flux Kustomization hops it found.
func (r *renderer) renderRoot(ctx context.Context, item queueItem) []queueItem {
	r.res.Roots = append(r.res.Roots, model.RootSummary{
		Cluster: item.cluster, Namespace: item.namespace, Path: item.path, Origin: item.origin,
		Status: "ok", Parent: item.parent,
	})
	summary := &r.res.Roots[len(r.res.Roots)-1]
	rendered, err := r.deps.KustomizeBuild(ctx, item.path)
	if err != nil {
		summary.Status = "failed"
		r.addError(where{item.cluster, item.namespace, item.path, ""}, model.StageKustomize, err.Error())
		return nil
	}
	located := make([]Located, len(rendered))
	for i, obj := range rendered {
		ns := item.namespace
		if !item.forceNamespace {
			ns = namespaceOr(obj, item.namespace)
		}
		located[i] = Located{Obj: obj, Cluster: item.cluster, Namespace: ns, RootPath: item.path, RootChain: item.chain}
	}
	r.res.Objects = append(r.res.Objects, located...)

	var hops []queueItem
	for _, loc := range located {
		if hop, ok := r.hop(item, loc, located); ok {
			hops = append(hops, hop)
		}
	}
	return hops
}

// hop follows a Flux Kustomization to the root it applies, when it is one this repository holds.
func (r *renderer) hop(item queueItem, loc Located, located []Located) (queueItem, bool) {
	k := loc.Obj
	if !IsFluxKustomization(k) {
		return queueItem{}, false
	}
	w := where{loc.Cluster, loc.Namespace, item.path, "Kustomization/" + ObjName(k)}
	spec := manifest.AsMap(k.Get("spec"))
	srcRef := manifest.AsMap(spec.Get("sourceRef"))
	if kind := srcRef.Get("kind"); manifest.Truthy(kind) && !manifest.StrictEqual(kind, "GitRepository") {
		r.addError(w, model.StageHop, "not followed: source kind "+manifest.JSString(kind))
		return queueItem{}, false
	}
	srcNs := loc.Namespace
	if v := srcRef.Get("namespace"); v != nil {
		srcNs = manifest.JSString(v)
	}
	var candidates []Located
	for _, list := range [][]Located{located, r.res.Objects} {
		for _, o := range list {
			if manifest.Str(o.Obj.Get("kind")) == "GitRepository" &&
				manifest.StrictEqual(manifest.Path(o.Obj, "metadata", "name"), srcRef.Get("name")) {
				candidates = append(candidates, o)
			}
		}
	}
	var gitRepo *Located
	for i := range candidates {
		if candidates[i].Namespace == srcNs {
			gitRepo = &candidates[i]
			break
		}
	}
	if gitRepo == nil && len(candidates) > 0 {
		gitRepo = &candidates[0]
	}
	if gitRepo != nil {
		url := manifest.Path(gitRepo.Obj, "spec", "url")
		if manifest.Truthy(url) && !SameRepo(manifest.JSString(url), r.cfg.Repo.URL) {
			if !slices.ContainsFunc(r.deps.InventoriedRepos, func(u string) bool { return SameRepo(u, manifest.JSString(url)) }) {
				r.addError(w, model.StageHop, "not followed: "+manifest.JSString(url))
			}
			return queueItem{}, false
		}
	}
	if !manifest.Truthy(spec.Get("path")) {
		r.addError(w, model.StageHop, "not followed: Kustomization has no spec.path")
		return queueItem{}, false
	}
	cluster := loc.Cluster
	if secret := manifest.Path(spec, "kubeConfig", "secretRef", "name"); manifest.Truthy(secret) {
		cluster = r.mapKubeconfig(manifest.JSString(secret), w)
	}
	namespace := loc.Namespace
	targetNs := spec.Get("targetNamespace")
	if targetNs != nil {
		namespace = manifest.JSString(targetNs)
	}
	hopPath := normalizeRepoPath(manifest.JSString(spec.Get("path")))
	return queueItem{
		cluster: cluster, namespace: namespace, path: hopPath, origin: model.OriginFluxKustomization,
		parent: item.path, chain: append(append([]string(nil), item.chain...), hopPath),
		forceNamespace: manifest.Truthy(targetNs),
	}, true
}

func (r *renderer) renderHelmReleases(ctx context.Context) error {
	repoObjects := make([]*manifest.Map, len(r.res.Objects))
	for i, o := range r.res.Objects {
		repoObjects[i] = o.Obj
	}
	var releases []Located
	for _, o := range r.res.Objects {
		if IsHelmRelease(o.Obj) {
			releases = append(releases, o)
		}
	}
	seen := map[string]bool{}
	for _, loc := range releases {
		if err := ctx.Err(); err != nil {
			return err
		}
		hr := loc.Obj
		hrPath := "helmrelease:" + loc.Namespace + "/" + ObjName(hr)
		w := where{loc.Cluster, loc.Namespace, hrPath, "HelmRelease/" + ObjName(hr)}
		spec := manifest.AsMap(hr.Get("spec"))
		cluster := loc.Cluster
		if secret := manifest.Path(spec, "kubeConfig", "secretRef", "name"); manifest.Truthy(secret) {
			cluster = r.mapKubeconfig(manifest.JSString(secret), w)
		}
		namespace := loc.Namespace
		if v := spec.Get("targetNamespace"); v != nil {
			namespace = manifest.JSString(v)
		}
		key := loc.Cluster + "|" + hrPath
		if seen[key] {
			continue
		}
		seen[key] = true

		r.res.Roots = append(r.res.Roots, model.RootSummary{
			Cluster: cluster, Namespace: namespace, Path: hrPath, Origin: model.OriginHelmRelease,
			Parent: loc.RootPath, Status: "ok",
		})
		idx := len(r.res.Roots) - 1
		res, err := r.deps.RenderHelmRelease(ctx, hr, HelmContext{
			Cluster: cluster, Namespace: namespace, RepoObjects: repoObjects, Config: r.cfg,
		})
		if err != nil {
			if errors.Is(err, context.Canceled) && ctx.Err() != nil {
				return ctx.Err()
			}
			r.res.Roots[idx].Status = "failed"
			r.addError(where{cluster, namespace, hrPath, w.object}, model.StageHelm, err.Error())
			continue
		}
		if len(res.Notes) > 0 {
			r.res.RootNotes[hrPath] = res.Notes
		}
		chain := loc.RootChain
		if chain == nil {
			chain = []string{loc.RootPath}
		}
		chain = append(append([]string(nil), chain...), hrPath)
		for _, obj := range res.Objects {
			r.res.Objects = append(r.res.Objects, Located{
				Obj: obj, Cluster: cluster, Namespace: namespaceOr(obj, namespace), RootPath: hrPath, RootChain: chain,
			})
		}
	}
	return nil
}

// namespaceOr is the object's metadata.namespace, or def when it has none.
func namespaceOr(obj *manifest.Map, def string) string {
	if v := manifest.Path(obj, "metadata", "namespace"); v != nil {
		return manifest.JSString(v)
	}
	return def
}

// ObjName is metadata.name as it appears in endpoint keys and messages ("undefined" when the
// object has none).
func ObjName(obj *manifest.Map) string {
	md := manifest.AsMap(obj.Get("metadata"))
	if !md.Has("name") {
		return "undefined"
	}
	return manifest.JSString(md.Get("name"))
}
