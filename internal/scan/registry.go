package scan

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/docker/cli/cli/config"
	"github.com/docker/cli/cli/config/types"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/djw8605/osg-inventory/internal/ordjson"
)

const (
	registryTimeout = 2 * time.Minute
	pullTimeout     = 30 * time.Minute
)

// RegistryTools is ImageTools against real registries (go-containerregistry) with syft as a
// library for the catalogue.
type RegistryTools struct {
	keychain authn.Keychain
	platform v1.Platform
	log      *slog.Logger
}

// RegistryOptions configure NewRegistryTools.
type RegistryOptions struct {
	// AuthFile is a Docker config.json with registry credentials (REGISTRY_AUTH). Without it,
	// the default Docker keychain ($DOCKER_CONFIG, ~/.docker/config.json) applies.
	AuthFile string
	// Platform defaults to linux/amd64.
	Platform *v1.Platform
	Log      *slog.Logger
}

// NewRegistryTools returns ImageTools for real registries.
func NewRegistryTools(o RegistryOptions) *RegistryTools {
	t := &RegistryTools{keychain: authn.DefaultKeychain, platform: v1.Platform{OS: "linux", Architecture: "amd64"}, log: o.Log}
	if o.AuthFile != "" {
		t.keychain = fileKeychain{path: o.AuthFile}
	}
	if o.Platform != nil {
		t.platform = *o.Platform
	}
	if t.log == nil {
		t.log = slog.Default()
	}
	return t
}

func (t *RegistryTools) remoteOptions(ctx context.Context) []remote.Option {
	return []remote.Option{remote.WithContext(ctx), remote.WithAuthFromKeychain(t.keychain), remote.WithPlatform(t.platform)}
}

func (t *RegistryTools) image(ctx context.Context, ref string) (v1.Image, error) {
	r, err := name.ParseReference(ref)
	if err != nil {
		return nil, fmt.Errorf("parse image reference %q: %w", ref, err)
	}
	desc, err := remote.Get(r, t.remoteOptions(ctx)...)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", ref, err)
	}
	img, err := desc.Image()
	if err != nil {
		return nil, fmt.Errorf("image %s: %w", ref, err)
	}
	return img, nil
}

// Digest resolves ref to the digest of its image for the platform (a pinned reference is
// returned as is, without asking the registry).
func (t *RegistryTools) Digest(ctx context.Context, ref string) (string, error) {
	if d := DigestFromRef(ref); d != "" {
		return d, nil
	}
	ctx, cancel := context.WithTimeout(ctx, registryTimeout)
	defer cancel()
	img, err := t.image(ctx, ref)
	if err != nil {
		return "", err
	}
	d, err := img.Digest()
	if err != nil {
		return "", fmt.Errorf("digest of %s: %w", ref, err)
	}
	return d.String(), nil
}

// Config reads the image configuration of ref.
func (t *RegistryTools) Config(ctx context.Context, ref string) (ImageConfig, error) {
	ctx, cancel := context.WithTimeout(ctx, registryTimeout)
	defer cancel()
	img, err := t.image(ctx, ref)
	if err != nil {
		return ImageConfig{}, err
	}
	raw, err := img.RawConfigFile()
	if err != nil {
		return ImageConfig{}, fmt.Errorf("config of %s: %w", ref, err)
	}
	v, err := ordjson.Parse(raw)
	if err != nil {
		return ImageConfig{}, fmt.Errorf("config of %s: %w", ref, err)
	}
	return ParseImageConfig(v), nil
}

// Pull writes the platform image of ref as an OCI image layout in dir.
func (t *RegistryTools) Pull(ctx context.Context, ref, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, pullTimeout)
	defer cancel()
	img, err := t.image(ctx, ref)
	if err != nil {
		return err
	}
	p, err := layout.Write(dir, empty.Index)
	if err != nil {
		return fmt.Errorf("write layout %s: %w", dir, err)
	}
	if err := p.AppendImage(img); err != nil {
		return fmt.Errorf("pull %s: %w", ref, err)
	}
	return nil
}

// Sbom catalogues the OCI layout in dir with syft.
func (t *RegistryTools) Sbom(ctx context.Context, dir, cyclonedxFile string) (SbomResult, error) {
	ctx, cancel := context.WithTimeout(ctx, pullTimeout)
	defer cancel()
	if cyclonedxFile != "" {
		if err := os.MkdirAll(filepath.Dir(cyclonedxFile), 0o750); err != nil {
			t.log.Warn("scan.cyclonedx_error", "file", cyclonedxFile, "error", err.Error())
			cyclonedxFile = ""
		}
	}
	syftJSON, cdx, err := Catalog(ctx, dir, cyclonedxFile != "")
	if err != nil {
		return SbomResult{}, err
	}
	if cyclonedxFile != "" {
		// Best effort: the scan needs only the package list, so a CycloneDX file that can't be
		// written is reported and the scan goes on (the next scan of this image tries again).
		if err := writeCompactCycloneDX(cyclonedxFile, cdx); err != nil {
			t.log.Warn("scan.cyclonedx_error", "file", cyclonedxFile, "error", err.Error())
		}
	}
	return CompactSyft(syftJSON)
}

// writeCompactCycloneDX writes the compacted document whole, then renames it into place: a
// reader never sees half a file.
func writeCompactCycloneDX(file string, cdx []byte) error {
	v, err := ordjson.Parse(cdx)
	if err != nil {
		return fmt.Errorf("parse CycloneDX: %w", err)
	}
	c, err := CompactCycloneDX(v)
	if err != nil {
		return err
	}
	b, err := ordjson.Marshal(c)
	if err != nil {
		return err
	}
	tmp := file + ".tmp"
	defer func() { _ = os.Remove(tmp) }()
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// fileKeychain resolves registry credentials from one Docker config.json file, the way the
// default keychain does for ~/.docker/config.json (credential helpers included).
type fileKeychain struct{ path string }

func (k fileKeychain) Resolve(target authn.Resource) (authn.Authenticator, error) {
	f, err := os.Open(k.path)
	if err != nil {
		return nil, fmt.Errorf("registry auth: %w", err)
	}
	defer func() { _ = f.Close() }()
	cf, err := config.LoadFromReader(f)
	if err != nil {
		return nil, fmt.Errorf("registry auth %s: %w", k.path, err)
	}
	var empty types.AuthConfig
	for _, key := range []string{target.String(), target.RegistryStr()} {
		if key == name.DefaultRegistry {
			key = authn.DefaultAuthKey
		}
		cfg, err := cf.GetAuthConfig(key)
		if err != nil {
			return nil, fmt.Errorf("registry auth for %s: %w", key, err)
		}
		cfg.ServerAddress = ""
		if cfg != empty {
			return authn.FromConfig(authn.AuthConfig{
				Username: cfg.Username, Password: cfg.Password, Auth: cfg.Auth,
				IdentityToken: cfg.IdentityToken, RegistryToken: cfg.RegistryToken,
			}), nil
		}
	}
	return authn.Anonymous, nil
}
