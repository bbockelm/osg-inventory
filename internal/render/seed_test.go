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
