package scan

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// fakeRegistry serves an in-process registry with one image at <host>/library/web:1.0;
// with auth set, every request needs that basic-auth user:password.
func fakeRegistry(t *testing.T, auth string) (host string, img v1.Image) {
	t.Helper()
	reg := registry.New()
	h := reg
	if auth != "" {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte(auth))
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != want {
				w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			reg.ServeHTTP(w, r)
		})
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	host = strings.TrimPrefix(srv.URL, "http://")
	base, err := random.Image(256, 2)
	if err != nil {
		t.Fatal(err)
	}
	cf, err := base.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cf = cf.DeepCopy()
	cf.OS, cf.Architecture = "linux", "amd64"
	cf.Config.Cmd = []string{"nginx", "-g", "daemon off;"}
	cf.Config.Env = []string{"NGINX_VERSION=1.27.3"}
	cf.Config.Labels = map[string]string{"maintainer": "NGINX"}
	cf.Config.ExposedPorts = map[string]struct{}{"80/tcp": {}}
	if img, err = mutate.ConfigFile(base, cf); err != nil {
		t.Fatal(err)
	}
	ref, err := name.ParseReference(host + "/library/web:1.0")
	if err != nil {
		t.Fatal(err)
	}
	opts := []remote.Option{}
	if auth != "" {
		user, pass, _ := strings.Cut(auth, ":")
		opts = append(opts, remote.WithAuth(&basicAuth{user, pass}))
	}
	if err := remote.Write(ref, img, opts...); err != nil {
		t.Fatal(err)
	}
	return host, img
}

type basicAuth struct{ user, pass string }

func (b *basicAuth) Authorization() (*authn.AuthConfig, error) {
	return &authn.AuthConfig{Username: b.user, Password: b.pass}, nil
}

func TestRegistryTools(t *testing.T) {
	ctx := context.Background()
	host, img := fakeRegistry(t, "")
	want, _ := img.Digest()
	tools := NewRegistryTools(RegistryOptions{})
	ref := host + "/library/web:1.0"
	d, err := tools.Digest(ctx, ref)
	if err != nil || d != want.String() {
		t.Fatalf("Digest = %s, %v; want %s", d, err, want)
	}
	pinned := "nowhere.invalid/x@sha256:" + strings.Repeat("a", 64)
	if d, err := tools.Digest(ctx, pinned); err != nil || d != "sha256:"+strings.Repeat("a", 64) {
		t.Errorf("pinned Digest = %s, %v", d, err)
	}
	cfg, err := tools.Config(ctx, PinRef(ref, d))
	if err != nil || !slices.Equal(cfg.Cmd, []string{"nginx", "-g", "daemon off;"}) || !slices.Equal(cfg.ExposedPorts, []string{"80/tcp"}) ||
		cfg.Labels.Get("maintainer") != "NGINX" {
		t.Errorf("Config = %+v, %v", cfg, err)
	}
	dir := filepath.Join(t.TempDir(), "oci")
	if err := tools.Pull(ctx, PinRef(ref, d), dir); err != nil {
		t.Fatal(err)
	}
	f, err := OpenOciImageFs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.layers) != 2 {
		t.Errorf("pulled layout has %d layers", len(f.layers))
	}
	if _, err := tools.Digest(ctx, host+"/library/missing:1"); err == nil {
		t.Error("missing image resolved")
	}
}

func TestRegistryToolsAuthFile(t *testing.T) {
	ctx := context.Background()
	host, _ := fakeRegistry(t, "robot:s3cret")
	ref := host + "/library/web:1.0"
	if _, err := NewRegistryTools(RegistryOptions{AuthFile: filepath.Join(t.TempDir(), "none.json")}).Digest(ctx, ref); err == nil {
		t.Error("missing auth file accepted")
	}
	file := filepath.Join(t.TempDir(), "registry-auth.json")
	auth := base64.StdEncoding.EncodeToString([]byte("robot:s3cret"))
	if err := os.WriteFile(file, []byte(`{"auths":{"`+host+`":{"auth":"`+auth+`"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRegistryTools(RegistryOptions{AuthFile: file}).Digest(ctx, ref); err != nil {
		t.Errorf("with credentials: %v", err)
	}
	other := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(other, []byte(`{"auths":{"elsewhere.example.org":{"auth":"`+auth+`"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRegistryTools(RegistryOptions{AuthFile: other}).Digest(ctx, ref); err == nil {
		t.Error("anonymous request accepted by an authenticated registry")
	}
}
