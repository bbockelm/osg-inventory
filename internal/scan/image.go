// Package scan identifies the important software an endpoint runs: it resolves and pulls the
// endpoint's container images, catalogues them with syft, gathers evidence about the endpoint,
// and asks an OpenAI-compatible model (with tools to look inside the images) for a summary and
// a list of components with versions, which it validates and stores.
package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/ordjson"
)

// ImageConfig is the part of an image's configuration the evidence shows.
type ImageConfig struct {
	Entrypoint []string `json:"entrypoint"`
	Cmd        []string `json:"cmd"`
	Env        []string `json:"env"`
	// Labels keeps the order of the image configuration.
	Labels       *ordjson.Object `json:"labels"`
	ExposedPorts []string        `json:"exposedPorts"`
	WorkingDir   string          `json:"workingDir"`
}

// Normalize replaces missing lists and labels with empty ones.
func (c *ImageConfig) Normalize() {
	if c.Entrypoint == nil {
		c.Entrypoint = []string{}
	}
	if c.Cmd == nil {
		c.Cmd = []string{}
	}
	if c.Env == nil {
		c.Env = []string{}
	}
	if c.Labels == nil {
		c.Labels = ordjson.NewObject()
	}
	if c.ExposedPorts == nil {
		c.ExposedPorts = []string{}
	}
}

// Package is one entry of syft's package catalogue.
type Package struct {
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Type      string   `json:"type"`
	Locations []string `json:"locations"`
}

// SbomResult is syft's catalogue of an image.
type SbomResult struct {
	SyftVersion string
	Packages    []Package
	// OS is the image's operating system release and distribution packages with their origin
	// (nil when the result did not come from a syft-json document).
	OS *model.OSFacts
}

// ImageTools resolves, inspects, pulls and catalogues container images.
type ImageTools interface {
	// Digest resolves a reference to the digest of its linux/amd64 image.
	Digest(ctx context.Context, ref string) (string, error)
	// Config reads the image configuration.
	Config(ctx context.Context, ref string) (ImageConfig, error)
	// Pull writes the image as an OCI image layout to dir.
	Pull(ctx context.Context, ref, dir string) error
	// Sbom catalogues the OCI layout in dir. With cyclonedxFile set, the same run also writes a
	// compact CycloneDX SBOM there (best effort: a file that cannot be written is logged).
	Sbom(ctx context.Context, dir, cyclonedxFile string) (SbomResult, error)
}

// CycloneDXFile is where the CycloneDX SBOM of an image digest is kept (for Dependency-Track).
func CycloneDXFile(dir, digest string) string {
	return filepath.Join(dir, strings.TrimPrefix(digest, "sha256:")+".cdx.json")
}

var pinnedDigest = regexp.MustCompile(`(?i)@(sha256:[0-9a-f]+)$`)

// DigestFromRef returns the digest a reference is pinned to ("" when it is not pinned).
func DigestFromRef(ref string) string {
	if m := pinnedDigest.FindStringSubmatch(ref); m != nil {
		return m[1]
	}
	return ""
}

// PinRef is the image reference pinned to a resolved digest, so a pull or config read gets
// exactly what was recorded.
func PinRef(ref, digest string) string {
	if at := strings.Index(ref, "@"); at >= 0 {
		ref = ref[:at]
	}
	return ref + "@" + digest
}

func stringList(v any) []string {
	arr, ok := ordjson.Arr(v)
	if !ok {
		return []string{}
	}
	out := make([]string, len(arr))
	for i, e := range arr {
		out[i] = ordjson.String(e)
	}
	return out
}

// ParseImageConfig reads the "config" (or "Config") section of a Docker or OCI image config.
func ParseImageConfig(v any) ImageConfig {
	j, _ := ordjson.Obj(v)
	c, ok := ordjson.Obj(j.Get("config"))
	if !ok {
		c, _ = ordjson.Obj(j.Get("Config"))
	}
	out := ImageConfig{
		Entrypoint:   stringList(c.Get("Entrypoint")),
		Cmd:          stringList(c.Get("Cmd")),
		Env:          stringList(c.Get("Env")),
		Labels:       ordjson.NewObject(),
		ExposedPorts: []string{},
	}
	if l, ok := ordjson.Obj(c.Get("Labels")); ok {
		out.Labels = l.Clone()
	}
	if p, ok := ordjson.Obj(c.Get("ExposedPorts")); ok {
		out.ExposedPorts = p.Keys()
	}
	if wd, ok := ordjson.Str(c.Get("WorkingDir")); ok {
		out.WorkingDir = wd
	}
	return out
}

// ParseImageConfigJSON is ParseImageConfig on encoded JSON.
func ParseImageConfigJSON(b []byte) (ImageConfig, error) {
	v, err := ordjson.Parse(b)
	if err != nil {
		return ImageConfig{}, fmt.Errorf("image config: %w", err)
	}
	return ParseImageConfig(v), nil
}

type syftDoc struct {
	Descriptor struct {
		Version *string `json:"version"`
	} `json:"descriptor"`
	Artifacts []struct {
		Name      string  `json:"name"`
		Version   *string `json:"version"`
		Type      *string `json:"type"`
		Locations []struct {
			Path string `json:"path"`
		} `json:"locations"`
		// Metadata differs per package type; osPackage reads it for rpm, deb and apk.
		Metadata json.RawMessage `json:"metadata"`
	} `json:"artifacts"`
	Distro *struct {
		ID         string   `json:"id"`
		VersionID  string   `json:"versionID"`
		Name       string   `json:"name"`
		PrettyName string   `json:"prettyName"`
		IDLike     []string `json:"idLike"`
	} `json:"distro"`
}

// osPackageMeta is the part of syft's rpm-db-entry, dpkg-db-entry and apk-db-entry metadata
// that says where a package came from.
type osPackageMeta struct {
	Vendor          string `json:"vendor"`
	Maintainer      string `json:"maintainer"`
	ModularityLabel string `json:"modularityLabel"`
}

// osPackage returns a distribution package's origin facts; ok is false for other package
// types.
func osPackage(p Package, meta json.RawMessage) (model.OSPackage, bool) {
	switch p.Type {
	case "rpm", "deb", "apk":
	default:
		return model.OSPackage{}, false
	}
	out := model.OSPackage{Name: p.Name, Version: p.Version, Type: p.Type}
	var m osPackageMeta
	if len(meta) > 0 && json.Unmarshal(meta, &m) == nil {
		out.Vendor, out.Maintainer, out.Module = m.Vendor, m.Maintainer, m.ModularityLabel
	}
	return out, true
}

// CompactSyft keeps the syft version and each package's name, version, type and locations from
// a syft-json document, and in OS the distribution release and packages with their origin.
func CompactSyft(syftJSON []byte) (SbomResult, error) {
	var d syftDoc
	if err := json.Unmarshal(syftJSON, &d); err != nil {
		return SbomResult{}, fmt.Errorf("syft-json: %w", err)
	}
	out := SbomResult{SyftVersion: "unknown", Packages: make([]Package, 0, len(d.Artifacts))}
	if d.Descriptor.Version != nil {
		out.SyftVersion = *d.Descriptor.Version
	}
	out.OS = &model.OSFacts{Packages: []model.OSPackage{}}
	if x := d.Distro; x != nil && x.ID != "" {
		out.OS.Distro = &model.OSRelease{ID: x.ID, VersionID: x.VersionID, Name: x.Name, PrettyName: x.PrettyName, IDLike: x.IDLike}
	}
	for _, a := range d.Artifacts {
		p := Package{Name: a.Name, Type: "unknown", Locations: make([]string, len(a.Locations))}
		if a.Version != nil {
			p.Version = *a.Version
		}
		if a.Type != nil {
			p.Type = *a.Type
		}
		for i, l := range a.Locations {
			p.Locations[i] = l.Path
		}
		out.Packages = append(out.Packages, p)
		if op, ok := osPackage(p, a.Metadata); ok {
			out.OS.Packages = append(out.OS.Packages, op)
		}
	}
	return out, nil
}

// CompactCycloneDX removes syft's file entries from a CycloneDX document (thousands per image,
// they bury the packages and make up most of the size), the dependencies that pointed at them,
// and the serial number and timestamp, which differ on every run: the same image gives the same
// document, so the push to Dependency-Track sees no change.
func CompactCycloneDX(v any) (any, error) {
	in, ok := ordjson.Obj(v)
	if !ok {
		return nil, errors.New("CycloneDX document is not an object")
	}
	bom := in.Clone()
	bom.Delete("serialNumber")
	if md, ok := ordjson.Obj(bom.Get("metadata")); ok {
		md.Delete("timestamp")
	}
	comps, _ := ordjson.Arr(bom.Get("components"))
	files := map[string]bool{}
	kept := []any{}
	for _, c := range comps {
		co, _ := ordjson.Obj(c)
		if t, _ := ordjson.Str(co.Get("type")); t == "file" {
			if ref, ok := ordjson.Str(co.Get("bom-ref")); ok {
				files[ref] = true
			}
			continue
		}
		kept = append(kept, c)
	}
	bom.Set("components", kept)
	if deps, ok := ordjson.Arr(bom.Get("dependencies")); ok {
		out := []any{}
		for _, d := range deps {
			do, ok := ordjson.Obj(d)
			if ok {
				if ref, _ := ordjson.Str(do.Get("ref")); files[ref] {
					continue
				}
				if on, ok := ordjson.Arr(do.Get("dependsOn")); ok {
					filtered := []any{}
					for _, r := range on {
						if s, _ := ordjson.Str(r); !files[s] {
							filtered = append(filtered, r)
						}
					}
					do.Set("dependsOn", filtered)
				}
			}
			out = append(out, d)
		}
		bom.Set("dependencies", out)
	}
	return bom, nil
}
