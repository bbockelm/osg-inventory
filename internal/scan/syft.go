package scan

import (
	"context"
	"crypto"
	"fmt"
	"runtime/debug"
	"strings"
	"sync"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/filecataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/format"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/pkg/cataloger/javascript"

	// syft's rpm-db cataloger needs a database/sql driver named "sqlite" for rpmdb.sqlite
	// (Fedora, RHEL 9 and later); the database package registers it, this makes it explicit.
	_ "modernc.org/sqlite"
)

var syftVersion = sync.OnceValue(func() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/anchore/syft" {
				if d.Replace != nil && d.Replace.Version != "" {
					return strings.TrimPrefix(d.Replace.Version, "v")
				}
				return strings.TrimPrefix(d.Version, "v")
			}
		}
	}
	return "unknown"
})

// SyftVersion is the version of the syft library in this binary (as the syft CLI reports its
// own: "1.57.2").
func SyftVersion() string { return syftVersion() }

// sbomConfig is syft's library default changed to what the syft CLI uses without a config file:
// unknowns recorded, package files hashed with SHA-1 and SHA-256, the npm registry URL set.
// With it the library writes the same documents as `syft scan -o syft-json -o cyclonedx-json`.
func sbomConfig() *syft.CreateSBOMConfig {
	files := filecataloging.DefaultConfig()
	files.Hashers = []crypto.Hash{crypto.SHA1, crypto.SHA256}
	pkgs := pkgcataloging.DefaultConfig()
	pkgs.JavaScript = javascript.DefaultCatalogerConfig()
	return syft.DefaultCreateSBOMConfig().
		WithTool("syft", SyftVersion()).
		WithUnknownsConfig(cataloging.DefaultUnknownsConfig()).
		WithFilesConfig(files).
		WithPackagesConfig(pkgs)
}

// Catalog runs syft on an OCI image layout directory and returns its syft-json document and,
// when withCycloneDX is set, its CycloneDX JSON document.
func Catalog(ctx context.Context, ociDir string, withCycloneDX bool) (syftJSON, cycloneDX []byte, err error) {
	src, err := syft.GetSource(ctx, ociDir, syft.DefaultGetSourceConfig().WithSources("oci-dir"))
	if err != nil {
		return nil, nil, fmt.Errorf("syft: open %s: %w", ociDir, err)
	}
	defer func() { _ = src.Close() }()
	s, err := syft.CreateSBOM(ctx, src, sbomConfig())
	if err != nil {
		return nil, nil, fmt.Errorf("syft: %w", err)
	}
	if s == nil {
		return nil, nil, fmt.Errorf("syft: no SBOM for %s", ociDir)
	}
	enc, err := syftjson.NewFormatEncoderWithConfig(syftjson.DefaultEncoderConfig())
	if err != nil {
		return nil, nil, fmt.Errorf("syft-json encoder: %w", err)
	}
	if syftJSON, err = format.Encode(*s, enc); err != nil {
		return nil, nil, fmt.Errorf("encode syft-json: %w", err)
	}
	if withCycloneDX {
		cdxEnc, err := cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.DefaultEncoderConfig())
		if err != nil {
			return nil, nil, fmt.Errorf("cyclonedx-json encoder: %w", err)
		}
		if cycloneDX, err = format.Encode(*s, cdxEnc); err != nil {
			return nil, nil, fmt.Errorf("encode cyclonedx-json: %w", err)
		}
	}
	return syftJSON, cycloneDX, nil
}
