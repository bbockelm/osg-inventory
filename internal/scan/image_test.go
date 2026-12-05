package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/ordjson"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name)) //nolint:gosec // test fixture
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDigestFromRef(t *testing.T) {
	for ref, want := range map[string]string{
		"nginx@sha256:abc": "sha256:abc", "hub.example.org/x/y:1.0@sha256:def": "sha256:def", "nginx:1": "",
	} {
		if got := DigestFromRef(ref); got != want {
			t.Errorf("DigestFromRef(%s) = %q", ref, got)
		}
	}
	if got := PinRef("nginx:1.27", "sha256:aaa"); got != "nginx:1.27@sha256:aaa" {
		t.Errorf("PinRef = %s", got)
	}
	if got := PinRef("nginx@sha256:old", "sha256:aaa"); got != "nginx@sha256:aaa" {
		t.Errorf("PinRef repin = %s", got)
	}
}

func TestParseImageConfig(t *testing.T) {
	c, err := ParseImageConfigJSON(fixture(t, "image-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Entrypoint, []string{"/docker-entrypoint.sh"}) || !slices.Equal(c.Cmd, []string{"nginx", "-g", "daemon off;"}) ||
		!slices.Equal(c.ExposedPorts, []string{"80/tcp"}) || c.WorkingDir != "/" || !slices.Contains(c.Env, "NGINX_VERSION=1.27.5") {
		t.Errorf("config = %+v", c)
	}
	if m, _ := ordjson.Str(c.Labels.Get("maintainer")); !strings.Contains(m, "NGINX") {
		t.Errorf("labels = %s", ordjson.MustString(c.Labels))
	}
	empty := ParseImageConfig(ordjson.NewObject())
	if got := mustModelJSON(t, empty); got != `{"entrypoint":[],"cmd":[],"env":[],"labels":{},"exposedPorts":[],"workingDir":""}` {
		t.Errorf("empty config = %s", got)
	}
}

func mustModelJSON(t *testing.T, v any) string {
	t.Helper()
	s, err := ordjson.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(s)
}

func TestCompactSyft(t *testing.T) {
	s, err := CompactSyft(fixture(t, "syft.json"))
	if err != nil {
		t.Fatal(err)
	}
	if s.SyftVersion != "1.57.2" || len(s.Packages) != 3 {
		t.Fatalf("compact = %+v", s)
	}
	want := Package{Name: "nginx", Version: "1.27.5-r1", Type: "apk", Locations: []string{"/lib/apk/db/installed"}}
	found := false
	for _, p := range s.Packages {
		if p.Name == want.Name && p.Version == want.Version && p.Type == want.Type && slices.Equal(p.Locations, want.Locations) {
			found = true
		}
	}
	if !found {
		t.Errorf("nginx missing from %+v", s.Packages)
	}
}

const cdxDoc = `{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:0b6c1f1e-0000-4000-8000-000000000000",` +
	`"metadata":{"timestamp":"2026-11-20T00:00:00Z","component":{"type":"container","name":"oci-dir"}},` +
	`"components":[{"type":"library","name":"nginx","version":"1.27.5-r1","bom-ref":"pkg:apk/alpine/nginx@1.27.5-r1","purl":"pkg:apk/alpine/nginx@1.27.5-r1"},` +
	`{"type":"file","name":"/etc/nginx/nginx.conf","bom-ref":"file-1"},{"type":"file","name":"/lib/apk/db/installed","bom-ref":"file-2"}],` +
	`"dependencies":[{"ref":"pkg:apk/alpine/nginx@1.27.5-r1","dependsOn":["file-1","file-2"]},{"ref":"file-1","dependsOn":[]}]}`

func TestCompactCycloneDX(t *testing.T) {
	in, _ := ordjson.Parse([]byte(cdxDoc))
	out, err := CompactCycloneDX(in)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"oci-dir"}},` +
		`"components":[{"type":"library","name":"nginx","version":"1.27.5-r1","bom-ref":"pkg:apk/alpine/nginx@1.27.5-r1","purl":"pkg:apk/alpine/nginx@1.27.5-r1"}],` +
		`"dependencies":[{"ref":"pkg:apk/alpine/nginx@1.27.5-r1","dependsOn":[]}]}`
	if got := ordjson.MustString(out); got != want {
		t.Errorf("compact =\n%s\nwant\n%s", got, want)
	}
	if ordjson.MustString(in) != cdxDoc {
		t.Error("CompactCycloneDX changed its input")
	}
}

func TestCycloneDXFile(t *testing.T) {
	if got := CycloneDXFile("/data/work/sboms", "sha256:abc"); got != "/data/work/sboms/abc.cdx.json" {
		t.Errorf("CycloneDXFile = %s", got)
	}
}

// apkLayout is an image with one Alpine package database entry.
func apkLayout(t *testing.T) string {
	installed := "C:Q1abc=\nP:nginx\nV:1.27.5-r1\nA:x86_64\nS:1\nI:1\nT:HTTP server\nU:https://nginx.org/\nL:BSD-2-Clause\no:nginx\nm:x\nt:1\nc:x\n\n"
	return makeOciLayout(t, [][]layerFile{{{"/etc/os-release", "ID=alpine\nVERSION_ID=3.21.3\n"}, {"/lib/apk/db/installed", installed}}}, false)
}

func TestRegistryToolsSbom(t *testing.T) {
	dir := t.TempDir()
	tools := NewRegistryTools(RegistryOptions{})
	file := filepath.Join(dir, "sboms", "abc.cdx.json")
	s, err := tools.Sbom(context.Background(), apkLayout(t), file)
	if err != nil {
		t.Fatal(err)
	}
	if s.SyftVersion != SyftVersion() || len(s.Packages) != 1 || s.Packages[0].Name != "nginx" || s.Packages[0].Type != "apk" {
		t.Fatalf("sbom = %+v", s)
	}
	b, err := os.ReadFile(file) //nolint:gosec // test output
	if err != nil {
		t.Fatal(err)
	}
	v, err := ordjson.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	doc := v.(*ordjson.Object)
	if doc.Has("serialNumber") {
		t.Error("serial number kept")
	}
	for _, c := range doc.Get("components").([]any) {
		if c.(*ordjson.Object).Get("type") == "file" {
			t.Error("file component kept")
		}
	}
	entries, _ := os.ReadDir(filepath.Dir(file))
	if len(entries) != 1 {
		t.Errorf("sbom dir = %v (temp file left behind?)", entries)
	}
}

func TestRegistryToolsSbomUnwritableCycloneDX(t *testing.T) {
	dir := t.TempDir()
	// A file where the SBOM directory should be: the CycloneDX output cannot be written.
	if err := os.WriteFile(filepath.Join(dir, "sboms"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := NewRegistryTools(RegistryOptions{}).Sbom(context.Background(), apkLayout(t), filepath.Join(dir, "sboms", "abc.cdx.json"))
	if err != nil || len(s.Packages) != 1 {
		t.Fatalf("sbom = %+v, %v", s, err)
	}
}
