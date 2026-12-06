package render

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/manifest"
)

// TestDumpRendered writes what the renderers produce for a real checkout, for comparing with
// the kustomize and helm command-line tools. It only runs when RENDER_DUMP_DIR is set:
//
//	RENDER_DUMP_DIR=<out> RENDER_DUMP_REPO=<checkout> RENDER_DUMP_CONFIG=<inventory.yaml> \
//	go test ./internal/render/ -run TestDumpRendered
//
// It writes kustomize/<n>.yaml per root and helm/<n>.yaml per HelmRelease, plus index.json
// describing each (root path, chart source, release name, namespace, values file).
func TestDumpRendered(t *testing.T) {
	out := os.Getenv("RENDER_DUMP_DIR")
	if out == "" {
		t.Skip("RENDER_DUMP_DIR is not set")
	}
	repo := os.Getenv("RENDER_DUMP_REPO")
	cfg, _, err := config.Load(os.Getenv("RENDER_DUMP_CONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"kustomize", "helm", "values"} {
		if err := os.MkdirAll(filepath.Join(out, d), 0o750); err != nil { // #nosec G703 -- output directory chosen by the developer
			t.Fatal(err)
		}
	}
	type entry struct {
		Kind      string      `json:"kind"`
		Path      string      `json:"path"`
		File      string      `json:"file"`
		Error     string      `json:"error,omitempty"`
		Release   string      `json:"release,omitempty"`
		Namespace string      `json:"namespace,omitempty"`
		Source    ChartSource `json:"source"`
		Values    string      `json:"values,omitempty"`
	}
	var index []entry
	safe := func(s string) string { return strings.NewReplacer("/", "_", ":", "_").Replace(s) }
	helm := &HelmRenderer{CacheDir: filepath.Join(out, "cache")}
	deps := Deps{
		KustomizeBuild: func(_ context.Context, rel string) ([]*manifest.Map, error) {
			e := entry{Kind: "kustomize", Path: rel, File: "kustomize/" + safe(rel) + ".yaml"}
			text, err := KustomizeYAML(repo, rel)
			if err != nil {
				e.Error = err.Error()
				index = append(index, e)
				return nil, err
			}
			index = append(index, e)
			if err := os.WriteFile(filepath.Join(out, e.File), text, 0o600); err != nil { // #nosec G703 -- output directory chosen by the developer
				t.Fatal(err)
			}
			return manifest.Objects(text)
		},
		RenderHelmRelease: func(ctx context.Context, hr *manifest.Map, hc HelmContext) (HelmResult, error) {
			name := "helmrelease:" + hc.Namespace + "/" + ObjName(hr)
			e := entry{Kind: "helm", Path: name, File: "helm/" + safe(hc.Cluster+"_"+name) + ".yaml", Release: ReleaseName(hr), Namespace: hc.Namespace}
			defer func() { index = append(index, e) }()
			src, err := ResolveChartSource(hr, hc.RepoObjects, hc.Config)
			if err != nil {
				e.Error = err.Error()
				return HelmResult{}, err
			}
			e.Source = src
			values, notes, err := CollectValues(hr, hc.RepoObjects)
			if err != nil {
				e.Error = err.Error()
				return HelmResult{}, err
			}
			e.Values = "values/" + safe(hc.Cluster+"_"+name) + ".json"
			if err := os.WriteFile(filepath.Join(out, e.Values), manifest.JSON(values), 0o600); err != nil { // #nosec G703 -- output directory chosen by the developer
				t.Fatal(err)
			}
			text, err := helm.Template(ctx, e.Release, hc.Namespace, src, manifest.JSON(values))
			if err != nil {
				e.Error = err.Error()
				return HelmResult{}, err
			}
			if err := os.WriteFile(filepath.Join(out, e.File), []byte(text), 0o600); err != nil { // #nosec G703 -- output directory chosen by the developer
				t.Fatal(err)
			}
			objs, err := manifest.Objects([]byte(HelmManifestText(text)))
			return HelmResult{Objects: objs, Notes: notes}, err
		},
	}
	res, err := All(context.Background(), repo, cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(index, "", "  ")
	if err := os.WriteFile(filepath.Join(out, "index.json"), b, 0o600); err != nil { // #nosec G703 -- output directory chosen by the developer
		t.Fatal(err)
	}
	t.Logf("%d roots, %d objects, %d errors", len(res.Roots), len(res.Objects), len(res.Errors))
}
