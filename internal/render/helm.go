package render

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"helm.sh/helm/v4/pkg/action"
	"helm.sh/helm/v4/pkg/chart"
	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/loader"
	chartv2loader "helm.sh/helm/v4/pkg/chart/v2/loader"
	"helm.sh/helm/v4/pkg/cli"
	"helm.sh/helm/v4/pkg/registry"
	release "helm.sh/helm/v4/pkg/release/v1"

	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/model"
)

// KubeVersion is the Kubernetes version charts render against, so charts with kubeVersion
// constraints render.
const KubeVersion = "1.31.0"

// helmTimeout bounds one HelmRelease render, chart download included.
const helmTimeout = 5 * time.Minute

// ChartSource is where a HelmRelease's chart comes from: a chart in an HTTP repository, or an
// OCI reference.
type ChartSource struct {
	// OCI is true for an OCI reference (Ref); false for a chart (Chart) in an HTTP repository
	// (RepoURL).
	OCI     bool   `json:"oci"`
	RepoURL string `json:"repoUrl,omitempty"`
	Chart   string `json:"chart,omitempty"`
	Ref     string `json:"ref,omitempty"`
	// Version is the chart version; empty means the latest.
	Version string `json:"version,omitempty"`
}

// cleanVersion drops empty and "*" versions (both mean "latest").
func cleanVersion(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	s = strings.TrimSpace(s)
	if s == "" || s == "*" {
		return ""
	}
	return s
}

// findObject returns the first object of kind with metadata.name name whose namespace is unset
// or equals ns.
func findObject(objs []*manifest.Map, kind string, name any, ns any) *manifest.Map {
	for _, o := range objs {
		if manifest.Str(o.Get("kind")) != kind || !manifest.StrictEqual(manifest.Path(o, "metadata", "name"), name) {
			continue
		}
		md := manifest.AsMap(o.Get("metadata"))
		if !md.Has("namespace") || md.Get("namespace") == nil || manifest.StrictEqual(md.Get("namespace"), ns) {
			return o
		}
	}
	return nil
}

// ResolveChartSource finds where a HelmRelease's chart comes from: an OCIRepository (chartRef),
// or a HelmRepository rendered from the repository or listed in the config.
func ResolveChartSource(hr *manifest.Map, repoObjects []*manifest.Map, cfg model.InventoryConfig) (ChartSource, error) {
	hrNs := manifest.Path(hr, "metadata", "namespace")
	spec := manifest.AsMap(hr.Get("spec"))

	if chartRef := manifest.AsMap(spec.Get("chartRef")); chartRef != nil {
		ns := chartRef.Get("namespace")
		if ns == nil {
			ns = hrNs
		}
		oci := findObject(repoObjects, "OCIRepository", chartRef.Get("name"), ns)
		url := manifest.Path(oci, "spec", "url")
		if !manifest.Truthy(url) {
			return ChartSource{}, fmt.Errorf("OCIRepository %s not found", manifest.JSString(chartRef.Get("name")))
		}
		version := cleanVersion(manifest.Path(oci, "spec", "ref", "tag"))
		if version == "" {
			version = cleanVersion(manifest.Path(oci, "spec", "ref", "semver"))
		}
		return ChartSource{OCI: true, Ref: manifest.JSString(url), Version: version}, nil
	}

	cs := manifest.AsMap(manifest.Path(spec, "chart", "spec"))
	if !manifest.Truthy(cs.Get("chart")) {
		return ChartSource{}, errors.New("HelmRelease has neither spec.chart.spec.chart nor spec.chartRef")
	}
	chartName := manifest.JSString(cs.Get("chart"))
	ref := manifest.AsMap(cs.Get("sourceRef"))
	if kind := ref.Get("kind"); manifest.Truthy(kind) && !manifest.StrictEqual(kind, "HelmRepository") {
		return ChartSource{}, fmt.Errorf("chart source kind %s is not supported", manifest.JSString(kind))
	}
	ns := ref.Get("namespace")
	if ns == nil {
		ns = hrNs
	}
	version := cleanVersion(cs.Get("version"))

	var url string
	isOCI := false
	if rendered := findObject(repoObjects, "HelmRepository", ref.Get("name"), ns); manifest.Truthy(manifest.Path(rendered, "spec", "url")) {
		url = manifest.JSString(manifest.Path(rendered, "spec", "url"))
		isOCI = manifest.StrictEqual(manifest.Path(rendered, "spec", "type"), "oci")
	} else {
		for _, r := range cfg.HelmRepositories {
			if manifest.StrictEqual(r.Name, ref.Get("name")) && (r.Namespace == "" || manifest.StrictEqual(r.Namespace, ns)) {
				url = r.URL
				break
			}
		}
	}
	if url == "" {
		nsText := "?"
		if ns != nil {
			nsText = manifest.JSString(ns)
		}
		return ChartSource{}, fmt.Errorf("HelmRepository %s (namespace %s) not found in render or config",
			manifest.JSString(ref.Get("name")), nsText)
	}
	if isOCI || strings.HasPrefix(url, "oci://") {
		return ChartSource{OCI: true, Ref: strings.TrimRight(url, "/") + "/" + chartName, Version: version}, nil
	}
	return ChartSource{RepoURL: url, Chart: chartName, Version: version}, nil
}

// deepMerge returns base with over merged in: nested maps merge, everything else is replaced.
// Neither argument is modified.
func deepMerge(base, over *manifest.Map) *manifest.Map {
	out := base.Clone()
	for _, k := range over.Keys() {
		v := over.Get(k)
		if vm, ok := v.(*manifest.Map); ok {
			if bm, ok := out.Get(k).(*manifest.Map); ok {
				out.Set(k, deepMerge(bm, vm))
				continue
			}
		}
		out.Set(k, v)
	}
	return out
}

// CollectValues computes a HelmRelease's values: each valuesFrom ConfigMap in order (Secrets and
// targetPath entries are skipped with a note), then spec.values.
func CollectValues(hr *manifest.Map, repoObjects []*manifest.Map) (*manifest.Map, []string, error) {
	notes := []string{}
	values := manifest.NewMap()
	ns := manifest.Path(hr, "metadata", "namespace")
	spec := manifest.AsMap(hr.Get("spec"))
	for _, item := range manifest.AsSlice(spec.Get("valuesFrom")) {
		vf := manifest.AsMap(item)
		kind, name := vf.Get("kind"), manifest.JSString(vf.Get("name"))
		if manifest.StrictEqual(kind, "Secret") {
			notes = append(notes, fmt.Sprintf("valuesFrom Secret %s skipped", name))
			continue
		}
		if !manifest.StrictEqual(kind, "ConfigMap") {
			notes = append(notes, fmt.Sprintf("valuesFrom %s %s skipped", manifest.JSString(kind), name))
			continue
		}
		var cm *manifest.Map
		for _, o := range repoObjects {
			if manifest.Str(o.Get("kind")) != "ConfigMap" || !manifest.StrictEqual(manifest.Path(o, "metadata", "name"), vf.Get("name")) {
				continue
			}
			oNs := manifest.Path(o, "metadata", "namespace")
			if oNs == nil || ns == nil || manifest.StrictEqual(oNs, ns) {
				cm = o
				break
			}
		}
		valuesKey := "values.yaml"
		if k := vf.Get("valuesKey"); k != nil {
			valuesKey = manifest.JSString(k)
		}
		data := manifest.AsMap(manifest.Path(cm, "data"))
		if !data.Has(valuesKey) {
			notes = append(notes, fmt.Sprintf("valuesFrom ConfigMap %s not found", name))
			continue
		}
		if manifest.Truthy(vf.Get("targetPath")) {
			notes = append(notes, fmt.Sprintf("valuesFrom ConfigMap %s targetPath skipped", name))
			continue
		}
		parsed, err := manifest.Parse([]byte(manifest.JSString(data.Get(valuesKey))))
		if err != nil {
			return nil, nil, fmt.Errorf("valuesFrom ConfigMap %s: %w", name, err)
		}
		if m, ok := parsed.(*manifest.Map); ok {
			values = deepMerge(values, m)
		}
	}
	if m, ok := spec.Get("values").(*manifest.Map); ok {
		values = deepMerge(values, m)
	}
	return values, notes, nil
}

var manifestStartRe = regexp.MustCompile(`^---\s*$`)

// HelmManifestText drops anything Helm printed before the first manifest (OCI pull messages:
// "Pulled:", "Digest:", warnings).
func HelmManifestText(out string) string {
	lines := strings.Split(out, "\n")
	start := -1
	for i, l := range lines {
		if manifestStartRe.MatchString(l) || strings.HasPrefix(l, "# Source:") || strings.HasPrefix(l, "apiVersion:") {
			start = i
			break
		}
	}
	if start <= 0 {
		return out
	}
	return strings.Join(lines[start:], "\n")
}

// HelmRenderer renders HelmReleases with the Helm SDK, client-only, as `helm template` does.
// Charts and repository indexes are cached under CacheDir.
type HelmRenderer struct {
	CacheDir string
}

// settings are Helm's environment settings with every path under the cache directory.
func (h *HelmRenderer) settings() *cli.EnvSettings {
	s := cli.New()
	s.Debug = false
	s.RegistryConfig = filepath.Join(h.CacheDir, "config", "registry", "config.json")
	s.RepositoryConfig = filepath.Join(h.CacheDir, "config", "repositories.yaml")
	s.RepositoryCache = filepath.Join(h.CacheDir, "cache", "repository")
	s.ContentCache = filepath.Join(h.CacheDir, "cache", "content")
	s.PluginsDirectory = filepath.Join(h.CacheDir, "data", "plugins")
	return s
}

// ReleaseName is the Helm release name Flux uses for a HelmRelease.
func ReleaseName(hr *manifest.Map) string {
	spec := manifest.AsMap(hr.Get("spec"))
	if v := spec.Get("releaseName"); v != nil {
		return manifest.JSString(v)
	}
	if target := spec.Get("targetNamespace"); manifest.Truthy(target) {
		return manifest.JSString(target) + "-" + ObjName(hr)
	}
	return ObjName(hr)
}

// Render renders one HelmRelease (a Deps.RenderHelmRelease).
func (h *HelmRenderer) Render(ctx context.Context, hr *manifest.Map, hc HelmContext) (HelmResult, error) {
	src, err := ResolveChartSource(hr, hc.RepoObjects, hc.Config)
	if err != nil {
		return HelmResult{}, err
	}
	values, notes, err := CollectValues(hr, hc.RepoObjects)
	if err != nil {
		return HelmResult{}, err
	}
	if manifest.Truthy(manifest.Path(hr, "spec", "postRenderers")) {
		notes = append(notes, "postRenderers skipped")
	}
	out, err := h.Template(ctx, ReleaseName(hr), hc.Namespace, src, manifest.JSON(values))
	if err != nil {
		return HelmResult{}, err
	}
	objs, err := manifest.Objects([]byte(HelmManifestText(out)))
	if err != nil {
		return HelmResult{}, err
	}
	return HelmResult{Objects: objs, Notes: notes}, nil
}

// Template renders a chart like `helm template --namespace ns --kube-version KubeVersion -f
// values [--version v] [--repo url] -- release chart` and returns what that command prints:
// the manifest, then each hook (tests included) behind its "# Source:" line. valuesJSON is the
// user-supplied values as a JSON object.
func (h *HelmRenderer) Template(ctx context.Context, releaseName, namespace string, src ChartSource, valuesJSON []byte) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, helmTimeout)
	defer cancel()
	type result struct {
		out string
		err error
	}
	// Chart downloads cannot be interrupted; give up waiting for them on timeout or shutdown.
	done := make(chan result, 1)
	go func() {
		out, err := h.template(ctx, releaseName, namespace, src, valuesJSON)
		done <- result{out, err}
	}()
	chartRef := src.Ref
	if !src.OCI {
		chartRef = src.Chart + " from " + src.RepoURL
	}
	if src.Version != "" {
		chartRef += " version " + src.Version
	}
	select {
	case r := <-done:
		if r.err != nil {
			return "", fmt.Errorf("helm template %s %s: %w", releaseName, chartRef, r.err)
		}
		return r.out, nil
	case <-ctx.Done():
		return "", fmt.Errorf("helm template %s %s: %w", releaseName, chartRef, ctx.Err())
	}
}

func (h *HelmRenderer) template(ctx context.Context, releaseName, namespace string, src ChartSource, valuesJSON []byte) (string, error) {
	settings := h.settings()
	if err := os.MkdirAll(h.CacheDir, 0o750); err != nil {
		return "", err
	}
	kubeVersion, err := common.ParseKubeVersion(KubeVersion)
	if err != nil {
		return "", err
	}
	registryClient, err := registry.NewClient(
		registry.ClientOptEnableCache(true),
		registry.ClientOptWriter(io.Discard),
		registry.ClientOptCredentialsFile(settings.RegistryConfig),
	)
	if err != nil {
		return "", fmt.Errorf("registry client: %w", err)
	}

	cfg := action.NewConfiguration(action.ConfigurationSetLogger(slog.DiscardHandler))
	client := action.NewInstall(cfg)
	client.SetRegistryClient(registryClient)
	client.KubeVersion = kubeVersion
	client.DryRunStrategy = action.DryRunClient
	client.ReleaseName = "release-name"
	client.Replace = true
	client.APIVersions = common.VersionSet{}
	client.IncludeCRDs = false
	client.Version = src.Version
	chartRef := src.Ref
	if !src.OCI {
		client.RepoURL = src.RepoURL
		chartRef = src.Chart
	}

	name, chartRef, err := client.NameAndChart([]string{releaseName, chartRef})
	if err != nil {
		return "", err
	}
	client.ReleaseName = name
	chartPath, err := client.LocateChart(chartRef, settings)
	if err != nil {
		return "", err
	}
	vals, err := chartv2loader.LoadValues(bytes.NewReader(valuesJSON))
	if err != nil {
		return "", fmt.Errorf("values: %w", err)
	}
	requested, err := loader.Load(chartPath)
	if err != nil {
		return "", err
	}
	acc, err := chart.NewAccessor(requested)
	if err != nil {
		return "", err
	}
	switch t := acc.MetadataAsMap()["Type"]; t {
	case "", "application", nil:
	default:
		return "", fmt.Errorf("%s charts are not installable", t)
	}
	if req := acc.MetaDependencies(); len(req) > 0 {
		if err := action.CheckDependencies(requested, req); err != nil {
			return "", fmt.Errorf("an error occurred while checking for chart dependencies. You may need to run 'helm dependency build' to fetch missing dependencies: %w", err)
		}
	}
	client.Namespace = namespace

	ri, err := client.RunWithContext(ctx, requested, vals)
	if err != nil {
		return "", err
	}
	rel, ok := ri.(*release.Release)
	if !ok {
		return "", fmt.Errorf("unexpected release type %T", ri)
	}
	var out strings.Builder
	out.WriteString(strings.TrimSpace(rel.Manifest))
	out.WriteString("\n")
	for _, m := range rel.Hooks {
		fmt.Fprintf(&out, "---\n# Source: %s\n%s\n", m.Path, m.Manifest)
	}
	return out.String(), nil
}
