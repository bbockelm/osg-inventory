package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/ordjson"
)

func cfgOf(mod func(*ImageConfig)) ImageConfig {
	c := ImageConfig{}
	c.Normalize()
	if mod != nil {
		mod(&c)
	}
	return c
}

func pkgOf(name, typ, version string) Package {
	return Package{Name: name, Version: version, Type: typ, Locations: []string{"/x/" + name}}
}

func pkgs(n int, prefix, typ string) []Package {
	out := make([]Package, n)
	for i := range out {
		out[i] = pkgOf(fmt.Sprintf("%s%d", prefix, i), typ, "1.0")
	}
	return out
}

func ctrOf(name, image string, primary bool) model.ContainerInfo {
	return model.ContainerInfo{Name: name, Image: image, Primary: primary, Ports: []model.ContainerPort{}, Env: []model.EnvVar{}, Mounts: []model.Mount{}}
}

func testEndpoint() *model.EndpointRow {
	web := ctrOf("web", "nginx:1.27", false)
	web.Command = []string{"/usr/sbin/nginx", "-g", "daemon off;"}
	web.Ports = []model.ContainerPort{{ContainerPort: 8080, Name: "http"}}
	web.Env = []model.EnvVar{{Name: "MODE", Value: model.Ptr("prod")}, {Name: "PW", From: "secret:s/k"}}
	web.Mounts = []model.Mount{{MountPath: "/etc/nginx/conf.d", ConfigMap: "web-conf", ConfigMapData: map[string]string{"default.conf": "listen 8080;"}}}
	return &model.EndpointRow{
		ID: 1,
		EndpointRecord: model.EndpointRecord{
			Key: "tiger/osg/Ingress/web/web.example.org", Cluster: "tiger", Namespace: "osg",
			SourceKind: "Ingress", SourceName: "web", SourcePath: "manifests/production",
			Type: "http", Address: "https://web.example.org",
			Detail: model.EndpointDetail{Hosts: []string{"web.example.org"}, Paths: []string{"/"}, Ports: []model.PortInfo{}, TLS: true},
			Backend: model.Backend{
				Services: []model.ServiceRef{{Name: "web", Port: model.PortName("http")}},
				Workloads: []model.BackendWorkload{{Kind: "Deployment", Name: "web", Containers: []model.ContainerInfo{
					web, ctrOf("oauth2-proxy", "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0", true),
				}}},
			},
			Notes: []string{}, ContextHash: "h",
		},
	}
}

func TestBinaryHints(t *testing.T) {
	c := ctrOf("app", "app:1", true)
	c.Command = []string{"/usr/sbin/nginx", "-g", "daemon off;"}
	cfg := cfgOf(func(c *ImageConfig) { c.Cmd = []string{"ignored"} })
	if got := BinaryHints(c, &cfg); !slices.Equal(got, []string{"nginx"}) {
		t.Errorf("command wins: %v", got)
	}
	cfg = cfgOf(func(c *ImageConfig) { c.Entrypoint = []string{"catalina.sh"}; c.Cmd = []string{"run"} })
	if got := BinaryHints(ctrOf("app", "app:1", true), &cfg); !slices.Equal(got, []string{"catalina", "run"}) {
		t.Errorf("entrypoint and cmd: %v", got)
	}
	c = ctrOf("app", "app:1", true)
	c.Args = []string{"pelican", "origin", "serve"}
	cfg = cfgOf(func(c *ImageConfig) { c.Entrypoint = []string{"/bin/tini", "--"} })
	if got := BinaryHints(c, &cfg); !slices.Equal(got, []string{"tini", "pelican"}) {
		t.Errorf("args override cmd: %v", got)
	}
}

func TestSbomOverview(t *testing.T) {
	in := append(append(pkgs(500, "lib", "apk"), pkgOf("nginx", "apk", "1.0"), pkgOf("nginx-module-njs", "apk", "1.0")), pkgs(300, "jar", "java-archive")...)
	o := NewSbomOverview(in, []string{"nginx"}, 200)
	if got := ordjson.MustString(o.Counts); got != `{"apk":502,"java-archive":300}` {
		t.Errorf("counts = %s", got)
	}
	if len(o.AppPackages) != 200 || !o.Truncated {
		t.Errorf("app packages = %d, truncated %v", len(o.AppPackages), o.Truncated)
	}
	var names []string
	for _, p := range o.OsMatches {
		names = append(names, p.Name)
	}
	if !slices.Equal(names, []string{"nginx", "nginx-module-njs"}) {
		t.Errorf("os matches = %v", names)
	}
	if got := NewSbomOverview([]Package{pkgOf("sh", "apk", "1"), pkgOf("bash", "apk", "1")}, []string{"sh"}, 200).OsMatches; len(got) != 0 {
		t.Errorf("short hint matched %v", got)
	}
}

func factsOf(image string, packages []Package, cfg ImageConfig) *ImageFacts {
	return &ImageFacts{Ref: image, Digest: "sha256:" + strings.Repeat("a", 64), Config: cfg, Packages: packages}
}

func decode(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("evidence is not JSON: %v", err)
	}
	return m
}

func TestBuildEvidence(t *testing.T) {
	ev := BuildEvidence(testEndpoint(), map[string]*ImageFacts{
		"web": factsOf("nginx:1.27", []Package{pkgOf("nginx", "apk", "1.27.3-r1"), pkgOf("musl", "apk", "1.0")},
			cfgOf(func(c *ImageConfig) { c.Env = []string{"NGINX_VERSION=1.27.3"} })),
	})
	m := decode(t, ev.Text())
	ep := m["endpoint"].(map[string]any)
	if ep["type"] != "http" || ep["address"] != "https://web.example.org" || ep["source"] != "Ingress/web" {
		t.Errorf("endpoint = %v", ep)
	}
	want := `{"name":"web","primary":false,"image":"nginx:1.27","ports":[{"containerPort":8080,"name":"http"}],` +
		`"env":[{"name":"MODE","value":"prod"},{"name":"PW","from":"secret:s/k"}],` +
		`"mounts":[{"mountPath":"/etc/nginx/conf.d","configMap":"web-conf","configMapData":{"default.conf":"listen 8080;"}}],` +
		`"command":["/usr/sbin/nginx","-g","daemon off;"]}`
	if got := ordjson.MustString(ev.Workloads[0].Get("containers").([]any)[0]); got != want {
		t.Errorf("container =\n%s\nwant\n%s", got, want)
	}
	imgs := m["images"].(map[string]any)
	web := imgs["web"].(map[string]any)
	if !slices.Contains(web["config"].(map[string]any)["env"].([]any), any("NGINX_VERSION=1.27.3")) {
		t.Errorf("image env = %v", web["config"])
	}
	if osm := web["sbom"].(map[string]any)["osMatches"].([]any); len(osm) != 1 || osm[0].(map[string]any)["name"] != "nginx" {
		t.Errorf("os matches = %v", osm)
	}
	if _, ok := imgs["oauth2-proxy"]; ok {
		t.Error("image without facts is in the evidence")
	}
}

func TestEvidenceCustomResource(t *testing.T) {
	ep := testEndpoint()
	ep.Backend = model.Backend{
		Services: []model.ServiceRef{{Name: "es-es-http", Port: model.PortNumber(9200)}},
		Workloads: []model.BackendWorkload{{Kind: "Elasticsearch", Name: "es",
			Containers:     []model.ContainerInfo{ctrOf("elasticsearch", "docker.elastic.co/elasticsearch/elasticsearch:8.19.7", true)},
			CustomResource: &model.CustomResource{Kind: "Elasticsearch", Name: "es", Version: "8.19.7", Spec: json.RawMessage(`{"version":"8.19.7","nodeSets":[]}`)}}},
	}
	got := ordjson.MustString(BuildEvidence(ep, nil).Workloads[0].Get("customResource"))
	if got != `{"kind":"Elasticsearch","name":"es","spec":{"version":"8.19.7","nodeSets":[]},"version":"8.19.7"}` {
		t.Errorf("customResource = %s", got)
	}
}

func TestEvidenceTextCap(t *testing.T) {
	big := map[string]string{}
	for _, k := range []string{"a", "b", "c", "d"} {
		big[k] = strings.Repeat("z", 4096)
	}
	var containers []model.ContainerInfo
	facts := map[string]*ImageFacts{}
	for i := range 6 {
		c := ctrOf(fmt.Sprintf("c%d", i), fmt.Sprintf("img%d:1", i), true)
		c.Mounts = []model.Mount{{MountPath: "/m", ConfigMap: "cm", ConfigMapData: big}}
		containers = append(containers, c)
		facts[c.Name] = factsOf(c.Image, append(pkgs(5000, "lib", "apk"), pkgs(5000, "jar", "java-archive")...), cfgOf(nil))
	}
	ep := testEndpoint()
	ep.Backend = model.Backend{Services: []model.ServiceRef{}, Workloads: []model.BackendWorkload{{Kind: "Deployment", Name: "big", Containers: containers}}}
	text := BuildEvidence(ep, facts).Text()
	if ordjson.UTF16Len(text) > MaxEvidenceChars || !strings.Contains(text, `"address"`) {
		t.Errorf("evidence is %d chars", ordjson.UTF16Len(text))
	}
	decode(t, BuildEvidence(testEndpoint(), nil).Text())
}

func comp(version *string) model.Component {
	return model.Component{Container: "app", Name: "x", DisplayName: "X", Version: version, Role: "server", Evidence: "e", Confidence: "high"}
}

func parseRaw(t *testing.T, s string) any {
	t.Helper()
	v, err := ordjson.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestValidateScanOutput(t *testing.T) {
	out, err := ValidateScanOutput(parseRaw(t, `{"summary":" S ","components":[
		{"name":" Tomcat ","display_name":"Apache Tomcat","version":"9.0.85","role":"server","container":"nope","evidence":"jar","confidence":"high"},
		{"name":"openjdk","version":"","role":"runtime","container":"app","evidence":"env","confidence":"medium"},
		{"name":"python","version":3.11,"role":"runtime","container":"app","evidence":"x","confidence":"whatever"}]}`), []string{"app"}, "app")
	if err != nil {
		t.Fatal(err)
	}
	if out.Summary != "S" {
		t.Errorf("summary %q", out.Summary)
	}
	want0 := model.Component{Name: "tomcat", DisplayName: "Apache Tomcat", Version: model.Ptr("9.0.85"), Role: "server", Container: "app", Evidence: "jar", Confidence: "high"}
	if !reflect.DeepEqual(out.Components[0], want0) {
		t.Errorf("component 0 = %+v", out.Components[0])
	}
	if c := out.Components[1]; c.Name != "openjdk" || c.DisplayName != "openjdk" || c.Version != nil {
		t.Errorf("component 1 = %+v", c)
	}
	if c := out.Components[2]; c.Version == nil || *c.Version != "3.11" || c.Confidence != "low" {
		t.Errorf("component 2 = %+v", c)
	}
}

func TestValidateScanOutputRejects(t *testing.T) {
	var verr *ValidationError
	if _, err := ValidateScanOutput(parseRaw(t, `{"components":[]}`), []string{"app"}, "app"); !errors.As(err, &verr) {
		t.Errorf("missing summary: %v", err)
	}
	out, err := ValidateScanOutput(parseRaw(t, `{"summary":"s","components":[{"name":"x","role":"database","confidence":"high"}]}`), []string{"app"}, "app")
	if err != nil || out.Components[0].Role != "application" || out.Components[0].Confidence != "low" {
		t.Errorf("unknown role: %+v %v", out, err)
	}
	if _, err := ValidateScanOutput(parseRaw(t, `{"summary":"s","components":[{"role":"server"}]}`), []string{"app"}, "app"); err == nil || !strings.Contains(err.Error(), "name") {
		t.Errorf("nameless: %v", err)
	}
	if _, err := ValidateScanOutput("nope", []string{"app"}, "app"); !errors.As(err, &verr) {
		t.Errorf("string result: %v", err)
	}
	if out, err := ValidateScanOutput(parseRaw(t, `{"summary":"s"}`), []string{"app"}, "app"); err != nil || len(out.Components) != 0 || out.Components == nil {
		t.Errorf("no components: %+v %v", out, err)
	}
}

func TestApplyHallucinationCheck(t *testing.T) {
	out := model.ScanOutput{Summary: "s", Components: []model.Component{
		comp(model.Ptr("9.0.85")), comp(model.Ptr("v7.10.2")), comp(model.Ptr("1.2.3")), comp(nil),
	}}
	checked := ApplyHallucinationCheck(out, "tomcat-catalina 9.0.85 ... pelican 7.10.2")
	var got []string
	for _, c := range checked.Components {
		got = append(got, fmt.Sprintf("%s/%v", c.Confidence, c.Unverified))
	}
	if !slices.Equal(got, []string{"high/false", "high/false", "low/true", "high/false"}) {
		t.Errorf("checked = %v", got)
	}
}
