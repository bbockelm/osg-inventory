package render

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/model"
)

var fixtureRepo = filepath.Join("..", "..", "testdata", "repo")

func fixtureConfig(t *testing.T) model.InventoryConfig {
	t.Helper()
	cfg, _, err := config.Load(filepath.Join("..", "..", "testdata", "inventory.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func fixtureDeps(calls *[]HelmContext) Deps {
	return Deps{
		KustomizeBuild: Kustomizer(fixtureRepo),
		RenderHelmRelease: func(_ context.Context, _ *manifest.Map, hc HelmContext) (HelmResult, error) {
			if calls != nil {
				*calls = append(*calls, hc)
			}
			return HelmResult{Notes: []string{"postRenderers skipped"}}, nil
		},
	}
}

func TestSameRepo(t *testing.T) {
	a := "ssh://git@github.com/opensciencegrid/tiger-osg-config.git"
	for _, b := range []string{
		"https://github.com/opensciencegrid/tiger-osg-config",
		"git@github.com:opensciencegrid/tiger-osg-config.git",
		"https://github.com/OpenScienceGrid/tiger-osg-config/",
	} {
		if !SameRepo(a, b) {
			t.Errorf("SameRepo(%q, %q) = false", a, b)
		}
	}
	if SameRepo(a, "https://github.com/example/elsewhere") {
		t.Error("different repositories compare equal")
	}
	if !SameRepo("ssh://git@host:2222/x/y.git", "ssh://host:2222/x/y") || SameRepo("git@host:2222/x", "git@host/2222/x") {
		t.Error("host:port is not treated as scp style")
	}
}

func kindNames(objs []*manifest.Map) []string {
	var out []string
	for _, o := range objs {
		out = append(out, manifest.Str(o.Get("kind"))+"/"+ObjName(o))
	}
	slices.Sort(out)
	return out
}

func TestKustomizeBuildThroughSymlink(t *testing.T) {
	objs, err := KustomizeBuild(fixtureRepo, "manifests/tiger/osg")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ConfigMap/web-conf", "Deployment/collector", "Deployment/web", "Ingress/web", "Service/collector", "Service/web"}
	if got := kindNames(objs); !slices.Equal(got, want) {
		t.Errorf("objects = %v, want %v", got, want)
	}
}

func TestKustomizeBuildEmptyFails(t *testing.T) {
	if _, err := KustomizeBuild(fixtureRepo, "manifests/tiger/empty"); err == nil {
		t.Error("empty kustomization rendered")
	}
}

func rootLabels(roots []model.RootSummary) []string {
	var out []string
	for _, r := range roots {
		out = append(out, r.Cluster+"/"+r.Namespace+"/"+string(r.Origin)+"/"+r.Status)
	}
	slices.Sort(out)
	return out
}

func findLocated(objs []Located, pred func(Located) bool) *Located {
	for i := range objs {
		if pred(objs[i]) {
			return &objs[i]
		}
	}
	return nil
}

func byName(name string) func(Located) bool {
	return func(l Located) bool { return ObjName(l.Obj) == name }
}

func TestRenderAll(t *testing.T) {
	var calls []HelmContext
	r, err := All(context.Background(), fixtureRepo, fixtureConfig(t), fixtureDeps(&calls))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"edge/svc/flux-kustomization/ok",
		"edge/svc/helmrelease/ok",
		"tiger/empty/entrypoint/failed",
		"tiger/osg/entrypoint/ok",
		"tiger/remote-prod/entrypoint/ok",
	}
	if got := rootLabels(r.Roots); !slices.Equal(got, want) {
		t.Errorf("roots = %v, want %v", got, want)
	}
	for _, root := range r.Roots {
		if root.Origin == model.OriginFluxKustomization && (root.Path != "manifests/edge/svc" || root.Parent != "manifests/tiger/remote-prod") {
			t.Errorf("hop root = %+v", root)
		}
	}
	origin := findLocated(r.Objects, byName("origin"))
	if origin == nil || origin.Cluster != "edge" || origin.Namespace != "svc" || origin.RootPath != "manifests/edge/svc" {
		t.Errorf("origin = %+v", origin)
	}
	ing := findLocated(r.Objects, func(l Located) bool { return l.Obj.Get("kind") == "Ingress" })
	if ing == nil || ing.Cluster != "tiger" || ing.Namespace != "osg" || ing.RootPath != "manifests/tiger/osg" {
		t.Errorf("ingress = %+v", ing)
	}
	if len(calls) != 1 || calls[0].Cluster != "edge" || calls[0].Namespace != "svc" {
		t.Fatalf("helm calls = %+v", calls)
	}
	if !slices.ContainsFunc(calls[0].RepoObjects, func(o *manifest.Map) bool { return o.Get("kind") == "GitRepository" }) {
		t.Error("helm context lacks the GitRepository")
	}
	var stages []string
	for _, e := range r.Errors {
		stages = append(stages, e.Stage)
		if e.Stage == model.StageHop && !strings.Contains(e.Message, "not followed: https://github.com/example/elsewhere") {
			t.Errorf("hop error = %q", e.Message)
		}
	}
	slices.Sort(stages)
	if !slices.Equal(stages, []string{"hop", "kustomize"}) {
		t.Errorf("error stages = %v", stages)
	}
	if notes := r.RootNotes["helmrelease:remote-prod/cache"]; !slices.Equal(notes, []string{"postRenderers skipped"}) {
		t.Errorf("root notes = %v", r.RootNotes)
	}
}

func TestRenderAllEntryPointThatIsAlsoAHop(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Entrypoints = append(cfg.Entrypoints, model.EntryPoint{Cluster: "edge", Namespace: "svc", Path: "manifests/edge/svc", Enabled: true})
	r, err := All(context.Background(), fixtureRepo, cfg, fixtureDeps(nil))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, root := range r.Roots {
		if root.Path == "manifests/edge/svc" {
			n++
		}
	}
	m := 0
	for _, o := range r.Objects {
		if ObjName(o.Obj) == "origin" {
			m++
		}
	}
	if n != 1 || m != 1 {
		t.Errorf("edge/svc rendered %d times, origin seen %d times", n, m)
	}
}

func TestRenderAllSkipsDisabled(t *testing.T) {
	cfg := fixtureConfig(t)
	for i := range cfg.Entrypoints {
		if cfg.Entrypoints[i].Namespace == "empty" {
			cfg.Entrypoints[i].Enabled = false
		}
	}
	r, err := All(context.Background(), fixtureRepo, cfg, fixtureDeps(nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range r.Roots {
		if root.Namespace == "empty" {
			t.Error("disabled entry point rendered")
		}
	}
	if len(r.Errors) != 1 || r.Errors[0].Stage != model.StageHop {
		t.Errorf("errors = %+v", r.Errors)
	}
}

func TestRenderAllUnmappedKubeconfig(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Kubeconfigs = map[string]string{}
	r, err := All(context.Background(), fixtureRepo, cfg, fixtureDeps(nil))
	if err != nil {
		t.Fatal(err)
	}
	if o := findLocated(r.Objects, byName("origin")); o == nil || o.Cluster != "unknown:edge-kubeconfig" {
		t.Errorf("origin = %+v", o)
	}
	if !slices.ContainsFunc(r.Errors, func(e model.RenderError) bool {
		return e.Stage == model.StageHop && strings.Contains(e.Message, "kubeConfig secret edge-kubeconfig is not mapped")
	}) {
		t.Errorf("errors = %+v", r.Errors)
	}
}

func TestRenderAllRefusesEscapingPaths(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Entrypoints = []model.EntryPoint{{Cluster: "tiger", Namespace: "x", Path: "../../etc", Enabled: true}}
	var calls []string
	deps := fixtureDeps(nil)
	deps.KustomizeBuild = func(_ context.Context, p string) ([]*manifest.Map, error) {
		calls = append(calls, p)
		return nil, nil
	}
	r, err := All(context.Background(), fixtureRepo, cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Errorf("kustomize ran for %v", calls)
	}
	if r.Roots[0].Status != "failed" || r.Errors[0].Stage != model.StageKustomize || !strings.Contains(r.Errors[0].Message, "outside the repository") {
		t.Errorf("roots %+v errors %+v", r.Roots, r.Errors)
	}
}

func TestRenderAllHelmErrors(t *testing.T) {
	deps := fixtureDeps(nil)
	deps.RenderHelmRelease = func(context.Context, *manifest.Map, HelmContext) (HelmResult, error) {
		return HelmResult{}, errors.New("no such chart")
	}
	r, err := All(context.Background(), fixtureRepo, fixtureConfig(t), deps)
	if err != nil {
		t.Fatal(err)
	}
	root := r.Roots[slices.IndexFunc(r.Roots, func(x model.RootSummary) bool { return x.Origin == model.OriginHelmRelease })]
	if root.Status != "failed" {
		t.Errorf("helm root = %+v", root)
	}
	i := slices.IndexFunc(r.Errors, func(e model.RenderError) bool { return e.Stage == model.StageHelm })
	if i < 0 {
		t.Fatalf("no helm error in %+v", r.Errors)
	}
	if e := r.Errors[i]; e.Path != "helmrelease:remote-prod/cache" || e.Object != "HelmRelease/cache" || !strings.Contains(e.Message, "no such chart") {
		t.Errorf("helm error = %+v", e)
	}
}
