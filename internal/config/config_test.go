package config

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

const yamlOK = `
repo: { url: ssh://git@github.com/example/r.git, branch: master }
entrypoints:
  - { cluster: tiger, namespace: osg, path: manifests/production }
  - { cluster: river, namespace: osg-prod, path: manifests/river/production, enabled: false, note: dead }
kubeconfigs: { geddes-kubeconfig: geddes }
helmRepositories: [{ name: jupyterhub, url: "https://jupyterhub.github.io/helm-chart/" }]
`

func TestParseWithDefaults(t *testing.T) {
	c, err := Parse([]byte(yamlOK))
	if err != nil {
		t.Fatal(err)
	}
	want := model.InventoryConfig{
		Repo: model.RepoConfig{URL: "ssh://git@github.com/example/r.git", Branch: "master"},
		Entrypoints: []model.EntryPoint{
			{Cluster: "tiger", Namespace: "osg", Path: "manifests/production", Enabled: true},
			{Cluster: "river", Namespace: "osg-prod", Path: "manifests/river/production", Enabled: false, Note: "dead"},
		},
		Kubeconfigs:      map[string]string{"geddes-kubeconfig": "geddes"},
		HelmRepositories: []model.HelmRepoConfig{{Name: "jupyterhub", URL: "https://jupyterhub.github.io/helm-chart/"}},
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("Parse = %+v\nwant %+v", c, want)
	}
}

func TestParseOptionalSections(t *testing.T) {
	c, err := Parse([]byte("repo: {url: x, branch: main}\nentrypoints: [{cluster: a, namespace: b, path: c}]"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Kubeconfigs) != 0 || c.Kubeconfigs == nil || len(c.HelmRepositories) != 0 || c.HelmRepositories == nil {
		t.Errorf("missing sections should be empty, got %+v", c)
	}
	c, err = Parse([]byte("repo: {url: x}\nentrypoints: []"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Repo.Branch != "master" {
		t.Errorf("branch = %q, want master", c.Repo.Branch)
	}
}

func TestParseNamesTheBadField(t *testing.T) {
	cases := []struct {
		yaml string
		want string // regexp; "" means no error
	}{
		{"repo: {url: x, branch: m}\nentrypoints: [{cluster: a, namespace: b}]", `entrypoints\[0\]\.path`},
		{"entrypoints: []", `repo\.url`},
		{"repo: {url: x}\nentrypoints: []\nhelmRepositories: [{name: a}]", `helmRepositories\[0\]\.url`},
		{"repo: {url: x}\nentrypoints: []", ""},
		{"- a\n- b", `config must be a mapping`},
		{"repo: {url: x}\nentrypoints: {a: b}", `entrypoints must be a list`},
		{"repo: {url: x}\nentrypoints: [a]", `entrypoints\[0\] must be a mapping`},
		{"repo: {url: x}\nkubeconfigs: [a]", `kubeconfigs must be a mapping`},
		{"repo: {url: x}\nkubeconfigs: {a: 1}", `kubeconfigs\.a must be a string`},
		{"repo: {url: x, branch: 1}", `repo\.branch must be a string`},
		{"repo: {url: \"  \"}", `repo\.url is required`},
		{"repo: {url: x}\nhelmRepositories: {}", `helmRepositories must be a list`},
		{"", `repo\.url is required`},
	}
	for _, c := range cases {
		_, err := Parse([]byte(c.yaml))
		switch {
		case c.want == "" && err != nil:
			t.Errorf("Parse(%q) error %v", c.yaml, err)
		case c.want != "" && err == nil:
			t.Errorf("Parse(%q) succeeded, want error %s", c.yaml, c.want)
		case c.want != "" && !regexp.MustCompile(c.want).MatchString(err.Error()):
			t.Errorf("Parse(%q) error %q, want %s", c.yaml, err, c.want)
		case c.want != "" && !IsConfigError(err):
			t.Errorf("Parse(%q) error %v is not a config error", c.yaml, err)
		}
	}
}

func TestParseEnabled(t *testing.T) {
	cases := map[string]bool{"": true, "enabled: true": true, "enabled: false": false, "enabled: null": false, "enabled: 0": false, `enabled: "no"`: true}
	for field, want := range cases {
		c, err := Parse([]byte("repo: {url: x}\nentrypoints:\n  - cluster: a\n    namespace: b\n    path: c\n    " + field + "\n"))
		if err != nil {
			t.Fatalf("%s: %v", field, err)
		}
		if c.Entrypoints[0].Enabled != want {
			t.Errorf("%q: enabled = %v, want %v", field, c.Entrypoints[0].Enabled, want)
		}
	}
}

func TestLoadHashFollowsContent(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, b, c := write("a.yaml", yamlOK), write("b.yaml", yamlOK), write("c.yaml", yamlOK+"\n# changed\n")
	cfgA, hashA, err := Load(a)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfgA.Entrypoints) != 2 {
		t.Errorf("entrypoints = %d", len(cfgA.Entrypoints))
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(hashA) {
		t.Errorf("hash %q", hashA)
	}
	if _, hashB, _ := Load(b); hashB != hashA {
		t.Error("same content, different hash")
	}
	if _, hashC, _ := Load(c); hashC == hashA {
		t.Error("different content, same hash")
	}
}

func TestParseDuration(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
	}{
		{"90s", 90 * time.Second}, {"10m", 10 * time.Minute}, {"1h", time.Hour}, {"7d", 7 * 24 * time.Hour},
		{" 1.5 s ", 1500 * time.Millisecond}, {"0.0004s", 0},
	}
	for _, c := range cases {
		got, err := ParseDuration(c.in)
		if err != nil || got != c.want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", c.in, got, err, c.want)
		}
	}
	for _, s := range []string{"ten", "5", "1w", "-1s"} {
		_, err := ParseDuration(s)
		if !IsConfigError(err) {
			t.Errorf("ParseDuration(%q) error = %v, want a config error", s, err)
		}
	}
	if _, err := ParseDuration("ten"); err.Error() != `invalid duration "ten" (use e.g. 90s, 10m, 1h, 7d)` {
		t.Errorf("message %q", err)
	}
}
