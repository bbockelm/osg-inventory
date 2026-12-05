package render

import (
	"context"
	"fmt"
	"path/filepath"

	"sigs.k8s.io/kustomize/api/krusty"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/filesys"

	"github.com/djw8605/osg-inventory/internal/manifest"
)

// kustomizeOptions are those of `kustomize build --load-restrictor LoadRestrictionsNone`:
// kustomizations may load files from anywhere (the repository's roots reach into shared bases
// through symlinks and ../ paths), plugins and Helm charts are off, output order is the
// kustomization's own (sortOptions, legacy by default).
func kustomizeOptions() *krusty.Options {
	opts := krusty.MakeDefaultOptions()
	opts.LoadRestrictions = types.LoadRestrictionsNone
	opts.Reorder = krusty.ReorderOptionUnspecified
	return opts
}

// KustomizeYAML renders the kustomization at relPath (relative to repoPath) and returns the
// multi-document YAML `kustomize build` prints.
func KustomizeYAML(repoPath, relPath string) ([]byte, error) {
	k := krusty.MakeKustomizer(kustomizeOptions())
	m, err := k.Run(filesys.MakeFsOnDisk(), filepath.Join(repoPath, filepath.FromSlash(relPath)))
	if err != nil {
		return nil, fmt.Errorf("kustomize build %s: %w", relPath, err)
	}
	out, err := m.AsYaml()
	if err != nil {
		return nil, fmt.Errorf("kustomize build %s: %w", relPath, err)
	}
	return out, nil
}

// KustomizeBuild renders the kustomization at relPath and parses the objects.
func KustomizeBuild(repoPath, relPath string) ([]*manifest.Map, error) {
	out, err := KustomizeYAML(repoPath, relPath)
	if err != nil {
		return nil, err
	}
	return manifest.Objects(out)
}

// Kustomizer returns a Deps.KustomizeBuild for a repository checkout.
func Kustomizer(repoPath string) func(context.Context, string) ([]*manifest.Map, error) {
	return func(ctx context.Context, relPath string) ([]*manifest.Map, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return KustomizeBuild(repoPath, relPath)
	}
}
