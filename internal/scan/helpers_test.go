package scan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// layerFile is one entry of a test layer: a name ending in "/" is a directory.
type layerFile struct{ name, content string }

func tarLayer(t *testing.T, files []layerFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		name := strings.TrimLeft(f.name, "/")
		h := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(f.content)), Typeflag: tar.TypeReg}
		if strings.HasSuffix(name, "/") {
			h = &tar.Header{Name: name, Mode: 0o755, Typeflag: tar.TypeDir}
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(f.content)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeBlob(t *testing.T, dir string, data []byte) map[string]any {
	t.Helper()
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "blobs", "sha256", hexSum), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]any{"digest": "sha256:" + hexSum, "size": len(data)}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// makeOciLayout writes an OCI image layout with the given layers (gzipped unless plain).
func makeOciLayout(t *testing.T, layers [][]layerFile, plain bool) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var descs []any
	for _, l := range layers {
		data := tarLayer(t, l)
		mt := "application/vnd.oci.image.layer.v1.tar"
		if !plain {
			var gz bytes.Buffer
			w := gzip.NewWriter(&gz)
			_, _ = w.Write(data)
			_ = w.Close()
			data = gz.Bytes()
			mt += "+gzip"
		}
		d := writeBlob(t, dir, data)
		d["mediaType"] = mt
		descs = append(descs, d)
	}
	cfg := writeBlob(t, dir, []byte(`{"config":{}}`))
	cfg["mediaType"] = "application/vnd.oci.image.config.v1+json"
	m := writeBlob(t, dir, mustJSON(t, map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": cfg, "layers": descs,
	}))
	m["mediaType"] = "application/vnd.oci.image.manifest.v1+json"
	idx := mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []any{m}})
	if err := os.WriteFile(filepath.Join(dir, "index.json"), idx, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}
