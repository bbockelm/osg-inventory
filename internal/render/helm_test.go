package render

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"helm.sh/helm/v4/pkg/action"
	repo "helm.sh/helm/v4/pkg/repo/v1"

	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/model"
)

var emptyCfg = model.InventoryConfig{
	Repo:        model.RepoConfig{URL: "ssh://git@github.com/example/fixture-repo.git", Branch: "master"},
	Kubeconfigs: map[string]string{},
}

func cfgWith(repos ...model.HelmRepoConfig) model.InventoryConfig {
	c := emptyCfg
	c.HelmRepositories = repos
	return c
}

func obj(t *testing.T, text string) *manifest.Map {
	t.Helper()
	v, err := manifest.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	m := manifest.AsMap(v)
	if m == nil {
		t.Fatalf("%q is not a mapping", text)
	}
	return m
}

// hr is a HelmRelease of chart pelican-cache 0.1.0 from HelmRepository source; extra is YAML
// merged into its spec.
func hr(t *testing.T, source, extra string) *manifest.Map {
	t.Helper()
	o := obj(t, `
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata: {name: cache, namespace: ns}
spec:
  chart: {spec: {chart: pelican-cache, version: 0.1.0, sourceRef: {kind: HelmRepository, name: `+source+`}}}
`)
	if extra != "" {
		spec := manifest.AsMap(o.Get("spec"))
		x := obj(t, extra)
		for _, k := range x.Keys() {
			spec.Set(k, x.Get(k))
		}
	}
	return o
}

func helmRepoObj(t *testing.T, name, ns, url, typ string) *manifest.Map {
	t.Helper()
	o := obj(t, "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata: {name: "+name+", namespace: "+ns+"}\nspec: {url: '"+url+"'}\n")
	if typ != "" {
		manifest.AsMap(o.Get("spec")).Set("type", typ)
	}
	return o
}

func configMapObj(t *testing.T, name, key, value string) *manifest.Map {
	t.Helper()
	o := obj(t, "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: "+name+", namespace: ns}\n")
	o.Set("data", manifest.MapOf(key, value))
	return o
}

func TestResolveChartSource(t *testing.T) {
	cases := []struct {
		name string
		hr   *manifest.Map
		objs []*manifest.Map
		cfg  model.InventoryConfig
		want ChartSource
		err  string
	}{
		{"rendered HelmRepository first", hr(t, "charts", ""), []*manifest.Map{helmRepoObj(t, "charts", "ns", "https://c.example/", "")}, emptyCfg,
			ChartSource{RepoURL: "https://c.example/", Chart: "pelican-cache", Version: "0.1.0"}, ""},
		{"rendered HelmRepository in another namespace does not match", hr(t, "charts", ""), []*manifest.Map{helmRepoObj(t, "charts", "other", "https://c.example/", "")}, emptyCfg,
			ChartSource{}, "HelmRepository charts"},
		{"config fallback http", hr(t, "jupyterhub", ""), nil, cfgWith(model.HelmRepoConfig{Name: "jupyterhub", URL: "https://jupyterhub.github.io/helm-chart/"}),
			ChartSource{RepoURL: "https://jupyterhub.github.io/helm-chart/", Chart: "pelican-cache", Version: "0.1.0"}, ""},
		{"config fallback oci", hr(t, "harbor-pelican", ""), nil, cfgWith(model.HelmRepoConfig{Name: "harbor-pelican", URL: "oci://hub.opensciencegrid.org/pelican_platform"}),
			ChartSource{OCI: true, Ref: "oci://hub.opensciencegrid.org/pelican_platform/pelican-cache", Version: "0.1.0"}, ""},
		{"config namespace mismatch", hr(t, "x", ""), nil, cfgWith(model.HelmRepoConfig{Name: "x", Namespace: "elsewhere", URL: "https://x/"}),
			ChartSource{}, "HelmRepository x"},
		{"config namespace match", hr(t, "x", ""), nil, cfgWith(model.HelmRepoConfig{Name: "x", Namespace: "ns", URL: "https://x/"}),
			ChartSource{RepoURL: "https://x/", Chart: "pelican-cache", Version: "0.1.0"}, ""},
		{"HelmRepository of type oci", hr(t, "h", ""), []*manifest.Map{helmRepoObj(t, "h", "ns", "oci://r.example/charts", "oci")}, emptyCfg,
			ChartSource{OCI: true, Ref: "oci://r.example/charts/pelican-cache", Version: "0.1.0"}, ""},
		{"chartRef to OCIRepository",
			obj(t, "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: x, namespace: ns}\nspec: {chartRef: {kind: OCIRepository, name: x}}"),
			[]*manifest.Map{obj(t, "apiVersion: source.toolkit.fluxcd.io/v1beta2\nkind: OCIRepository\nmetadata: {name: x, namespace: ns}\nspec: {url: 'oci://r/x', ref: {tag: 1.2.3}}")},
			emptyCfg, ChartSource{OCI: true, Ref: "oci://r/x", Version: "1.2.3"}, ""},
		{"missing source", hr(t, "nope", ""), nil, emptyCfg, ChartSource{}, "HelmRepository nope"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ResolveChartSource(c.hr, c.objs, c.cfg)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("err = %v, want %q", err, c.err)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("got %+v, %v; want %+v", got, err, c.want)
			}
		})
	}
}

func TestHelmManifestText(t *testing.T) {
	out := strings.Join([]string{
		"Pulled: hub.opensciencegrid.org/pelican_platform/pelican-cache:0.3.1",
		"Digest: sha256:fe6dad6d",
		"hub.opensciencegrid.org/pelican_platform/pelican-cache:0.3.1 contains an underscore.",
		"",
		"OCI artifact references (e.g. tags) do not support the plus sign (+).",
		"---",
		"# Source: pelican-cache/templates/deployment.yaml",
		"apiVersion: v1",
		"kind: ConfigMap",
		"metadata: {name: a}",
		"",
	}, "\n")
	objs, err := manifest.Objects([]byte(HelmManifestText(out)))
	if err != nil || len(objs) != 1 || ObjName(objs[0]) != "a" {
		t.Fatalf("objects = %v, %v", objs, err)
	}
	normal := "---\n# Source: x/templates/a.yaml\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"
	if HelmManifestText(normal) != normal || HelmManifestText("") != "" {
		t.Error("normal output was changed")
	}
}

func TestCollectValues(t *testing.T) {
	rel := hr(t, "charts", `
valuesFrom:
  - {kind: ConfigMap, name: v1}
  - {kind: Secret, name: s}
  - {kind: ConfigMap, name: v2, valuesKey: custom.yaml}
values: {a: {b: 2}}
`)
	values, notes, err := CollectValues(rel, []*manifest.Map{
		configMapObj(t, "v1", "values.yaml", "a: {b: 1, c: 3}\nlist: [1]"),
		configMapObj(t, "v2", "custom.yaml", "list: [2]\nd: 4"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(manifest.JSON(values)); got != `{"a":{"b":2,"c":3},"list":[2],"d":4}` {
		t.Errorf("values = %s", got)
	}
	if !slices.Equal(notes, []string{"valuesFrom Secret s skipped"}) {
		t.Errorf("notes = %v", notes)
	}
	if b := manifest.Path(rel, "spec", "values", "a", "b"); b != 2.0 {
		t.Errorf("merging modified the HelmRelease: a.b = %v", b)
	}

	values, notes, err = CollectValues(hr(t, "charts", "valuesFrom: [{kind: ConfigMap, name: gone}]"), nil)
	if err != nil || values.Len() != 0 || !slices.Equal(notes, []string{"valuesFrom ConfigMap gone not found"}) {
		t.Errorf("missing ConfigMap: %v %v %v", values, notes, err)
	}
}

// chartRepo serves the fixture chart as an HTTP chart repository.
func chartRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	pkg := action.NewPackage()
	pkg.Destination = dir
	if _, err := pkg.Run(filepath.Join("..", "..", "testdata", "charts", "pelican-cache"), nil); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.FileServer(http.Dir(dir)))
	t.Cleanup(srv.Close)
	idx, err := repo.IndexDirectory(dir, srv.URL+"/")
	if err != nil {
		t.Fatal(err)
	}
	if err := idx.WriteFile(filepath.Join(dir, "index.yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	return srv.URL + "/"
}

func TestHelmRendererLocalRepo(t *testing.T) {
	url := chartRepo(t)
	h := &HelmRenderer{CacheDir: filepath.Join(t.TempDir(), "cache")}
	rel := hr(t, "charts", "targetNamespace: svc\nvalues: {hostNetwork: true}\npostRenderers: [{kustomize: {patches: []}}]")
	res, err := h.Render(context.Background(), rel, HelmContext{
		Cluster: "edge", Namespace: "svc", RepoObjects: []*manifest.Map{helmRepoObj(t, "charts", "ns", url, "")}, Config: emptyCfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(res.Objects, func(o *manifest.Map) bool { return o.Get("kind") == "Deployment" })
	if i < 0 {
		t.Fatalf("no Deployment in %v", res.Objects)
	}
	d := res.Objects[i]
	if ObjName(d) != "svc-cache" || manifest.Path(d, "spec", "template", "spec", "hostNetwork") != true {
		t.Errorf("deployment = %s", manifest.JSON(d))
	}
	if !slices.Equal(res.Notes, []string{"postRenderers skipped"}) {
		t.Errorf("notes = %v", res.Notes)
	}
	if _, err := os.Stat(filepath.Join(h.CacheDir, "cache", "repository")); err != nil {
		t.Errorf("no repository cache: %v", err)
	}

	_, err = h.Render(context.Background(), hr(t, "nope", ""), HelmContext{Cluster: "edge", Namespace: "svc", Config: emptyCfg})
	if err == nil || !strings.Contains(err.Error(), "HelmRepository nope") {
		t.Errorf("unresolvable source: err = %v", err)
	}
}

func TestReleaseName(t *testing.T) {
	cases := map[string]string{
		"{}":                                     "cache",
		"{targetNamespace: svc}":                 "svc-cache",
		"{targetNamespace: svc, releaseName: r}": "r",
	}
	for spec, want := range cases {
		o := obj(t, "kind: HelmRelease\nmetadata: {name: cache}\nspec: "+spec)
		if got := ReleaseName(o); got != want {
			t.Errorf("ReleaseName(%s) = %q, want %q", spec, got, want)
		}
	}
}
