package render

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/model"
)

func TestSeedEntrypointsFixture(t *testing.T) {
	e, err := SeedEntrypoints(fixtureRepo, []string{"tiger", "edge"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []model.EntryPoint{
		{Cluster: "tiger", Namespace: "osg", Path: "manifests/tiger/osg", Enabled: true},
		{Cluster: "tiger", Namespace: "remote-prod", Path: "manifests/tiger/remote-prod", Enabled: true},
		{Cluster: "tiger", Namespace: "empty", Path: "manifests/tiger/empty", Enabled: false, Note: "empty kustomization"},
	} {
		if !slices.Contains(e, want) {
			t.Errorf("missing %+v in %+v", want, e)
		}
	}
	var edge []model.EntryPoint
	for _, x := range e {
		if x.Cluster == "edge" {
			edge = append(edge, x)
		}
	}
	if !slices.Equal(edge, []model.EntryPoint{{Cluster: "edge", Namespace: "svc", Path: "manifests/edge/svc", Enabled: true}}) {
		t.Errorf("edge = %+v", edge)
	}
}

func TestSeedEntrypointsCollapsesSymlinks(t *testing.T) {
	repo := t.TempDir()
	river := filepath.Join(repo, "manifests", "river")
	write := func(rel, text string) {
		p := filepath.Join(river, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("production/kustomization.yaml", "namespace: osg-prod\nresources: []\n")
	write("development/kustomization.yaml", "namespace: osg-dev\nresources: []\n")
	for link, target := range map[string]string{"osg-prod": "production", "devlink": "development"} {
		if err := os.Symlink(target, filepath.Join(river, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(river, "no-kustomization"), 0o750); err != nil {
		t.Fatal(err)
	}
	got, err := SeedEntrypoints(repo, []string{"river", "missing-cluster"})
	if err != nil {
		t.Fatal(err)
	}
	want := []model.EntryPoint{
		{Cluster: "river", Namespace: "osg-dev", Path: "manifests/river/development", Enabled: true},
		{Cluster: "river", Namespace: "osg-prod", Path: "manifests/river/osg-prod", Enabled: true},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestMapKubeconfigName(t *testing.T) {
	for in, want := range map[string]string{
		"osg-services-nautilus-kubeconfig": "nautilus",
		"nautilus-kubeconfig":              "nautilus",
		"path-tacc-kubeconfig":             "path-tacc",
		"geddes-kubeconfig":                "geddes",
	} {
		if got := MapKubeconfigName(in); got != want {
			t.Errorf("MapKubeconfigName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSeedKubeconfigs(t *testing.T) {
	got, err := SeedKubeconfigs(fixtureRepo)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, map[string]string{"edge-kubeconfig": "edge"}) {
		t.Errorf("got %v", got)
	}
}

func TestDefaults(t *testing.T) {
	var names []string
	for _, r := range DefaultHelmRepositories {
		names = append(names, r.Name)
	}
	for _, n := range []string{"jupyterhub", "harbor", "harbor-osg", "harbor-osg-htc", "harbor-pelican", "dex-k8s-authenticator", "binderhub-service"} {
		if !slices.Contains(names, n) {
			t.Errorf("missing default HelmRepository %s", n)
		}
	}
	if len(DefaultClusters) != 12 || !slices.Contains(DefaultClusters, "tiger") {
		t.Errorf("clusters = %v", DefaultClusters)
	}
}

func TestRenderSeedConfigRoundTrips(t *testing.T) {
	text, err := SeedConfig(fixtureRepo, "ssh://git@github.com/example/fixture-repo.git", []string{"tiger", "edge"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(text, "#") {
		t.Error("no header comment")
	}
	cfg, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Repo != (model.RepoConfig{URL: "ssh://git@github.com/example/fixture-repo.git", Branch: "master"}) {
		t.Errorf("repo = %+v", cfg.Repo)
	}
	if len(cfg.Entrypoints) != 4 || !maps.Equal(cfg.Kubeconfigs, map[string]string{"edge-kubeconfig": "edge"}) ||
		len(cfg.HelmRepositories) != len(DefaultHelmRepositories) {
		t.Errorf("config = %+v", cfg)
	}
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, text := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSeedReposConfig(t *testing.T) {
	flux, top := t.TempDir(), t.TempDir()
	writeTree(t, flux, map[string]string{
		"clusters/fiu/kustomization.yaml":  "resources: []\n",
		"clusters/mars/kustomization.yaml": "resources: []\n",
		"clusters/none/README":             "x",
		"manifests/bootstrap/gotk-sync.yaml": `apiVersion: source.toolkit.fluxcd.io/v1beta1
kind: GitRepository
metadata: {name: flux-system, namespace: flux-system}
spec:
  url: ssh://git@github.com/CHTC/flux-repo.git
  include:
    - {repository: {name: upstream}, fromPath: cvmfs-daemonset, toPath: manifests/base/cvmfs-daemonset}
    - {repository: {name: upstream}}
    - {repository: {name: missing}, toPath: x}
    - {repository: {name: tagged}, toPath: t}
    - {repository: {name: overssh}, toPath: s}
---
apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata: {name: tagged, namespace: flux-system}
spec:
  ref: {tag: v1.2.0}
  url: https://github.com/example/tagged.git
---
apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata: {name: overssh, namespace: flux-system}
spec:
  url: ssh://git@example.org/x.git
---
apiVersion: source.toolkit.fluxcd.io/v1beta2
kind: GitRepository
metadata: {name: upstream, namespace: flux-system}
spec:
  ref: {branch: main}
  url: ssh://git@github.com/opensciencegrid/osg-k8s-cvmfs.git
`,
	})
	writeTree(t, top, map[string]string{
		"manifests/base/web/kustomization.yaml":   "resources: []\n",
		"manifests/production/kustomization.yaml": "namespace: chtc\nresources: []\n",
		"manifests/apps/one/kustomization.yaml":   "resources: []\n",
		"manifests/apps/two/kustomization.yaml":   "",
		"manifests/apps/three/README":             "x",
		"manifests/production/hop.yaml":           "spec: {kubeConfig: {secretRef: {name: edge-kubeconfig}}}\n",
	})
	text, warnings, err := SeedReposConfig([]SeedRepo{
		{Name: "flux", Path: flux, URL: "ssh://git@github.com/CHTC/flux-repo.git", Branch: "main", SSHKeyPath: "/k/flux/identity"},
		{Name: "top", Path: top, URL: "ssh://git@github.com/CHTC/top.git"},
		{Name: "fixture", Path: fixtureRepo, URL: "ssh://git@github.com/example/fixture-repo.git"},
	}, []string{"tiger", "path-fiu", "edge"})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 2 || !strings.Contains(warnings[0], "flux: include of GitRepository tagged left out: it follows tag v1.2.0") ||
		!strings.Contains(warnings[1], "overssh left out: ssh://git@example.org/x.git is not an https URL") {
		t.Errorf("warnings = %q", warnings)
	}
	cfg, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatalf("seeded config does not parse: %v\n%s", err, text)
	}
	if !strings.HasPrefix(text, "# OSG Inventory repositories") || len(cfg.Repos) != 3 {
		t.Fatalf("seeded:\n%s", text)
	}
	flx := cfg.Repos[0]
	if flx.Name != "flux" || flx.Branch != "main" || flx.SSHKeyPath != "/k/flux/identity" || !slices.Equal(flx.Entrypoints, []model.EntryPoint{
		{Cluster: "path-fiu", Namespace: "flux-system", Path: "clusters/fiu", Enabled: true},
		{Cluster: "mars", Namespace: "flux-system", Path: "clusters/mars", Enabled: true},
	}) {
		t.Errorf("flux = %+v", flx)
	}
	wantIncludes := []model.RepoInclude{
		{URL: "https://github.com/opensciencegrid/osg-k8s-cvmfs.git", Branch: "main", FromPath: "cvmfs-daemonset", ToPath: "manifests/base/cvmfs-daemonset"},
		{URL: "https://github.com/opensciencegrid/osg-k8s-cvmfs.git", Branch: "main", ToPath: "upstream"},
	}
	if !slices.Equal(flx.Includes, wantIncludes) {
		t.Errorf("includes = %+v", flx.Includes)
	}
	tp := cfg.Repos[1]
	if tp.Branch != "master" || tp.SSHKeyPath != "" || tp.Includes != nil || !slices.Equal(tp.Entrypoints, []model.EntryPoint{
		{Cluster: "tiger", Namespace: "one", Path: "manifests/apps/one", Enabled: true},
		{Cluster: "tiger", Namespace: "two", Path: "manifests/apps/two", Note: "empty kustomization"},
		{Cluster: "tiger", Namespace: "chtc", Path: "manifests/production", Enabled: true},
	}) || !maps.Equal(tp.Kubeconfigs, map[string]string{"edge-kubeconfig": "edge"}) {
		t.Errorf("top = %+v", tp)
	}
	if fx := cfg.Repos[2]; len(fx.Entrypoints) != 4 || fx.Entrypoints[0].Path != "manifests/tiger/empty" {
		t.Errorf("fixture = %+v", fx.Entrypoints)
	}
}

func TestHTTPSURL(t *testing.T) {
	for in, want := range map[string]string{
		"ssh://git@github.com/o/r.git": "https://github.com/o/r.git",
		"git@github.com:o/r":           "https://github.com/o/r.git",
		"https://github.com/o/r":       "https://github.com/o/r",
		"ssh://git@example.org/o/r":    "ssh://git@example.org/o/r",
	} {
		if got := HTTPSURL(in); got != want {
			t.Errorf("HTTPSURL(%q) = %q, want %q", in, got, want)
		}
	}
}
