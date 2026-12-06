package dtrack

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/export"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/ordjson"
)

func ep(mod func(*export.Row)) export.Row {
	r := export.Row{
		Key: "tiger/osg/Ingress/web/web.example.org", Address: "https://web.example.org", Hosts: []string{"web.example.org"},
		Ports: []model.PortInfo{{Port: 443, Protocol: "TCP"}}, Type: "http", Cluster: "tiger", Namespace: "osg",
		Summary: model.Ptr("A web site."), Software: []export.Software{}, Image: model.Ptr("docker.io/grafana/grafana:11.2.0"),
		Source: "https://github.com/example/repo/tree/abc/manifests/web",
	}
	if mod != nil {
		mod(&r)
	}
	return r
}

func sw(mod func(*export.Software)) export.Software {
	s := export.Software{Name: "grafana", Version: model.Ptr("11.2.0"), Role: "server", Confidence: "high", Evidence: "binary", Container: "grafana"}
	if mod != nil {
		mod(&s)
	}
	return s
}

type comp struct {
	Name       string `json:"name"`
	Group      string `json:"group"`
	Version    string `json:"version"`
	Type       string `json:"type"`
	Cpe        string `json:"cpe"`
	Purl       string `json:"purl"`
	Ref        string `json:"bom-ref"`
	Properties []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"properties"`
}

type bomDoc struct {
	Components []comp `json:"components"`
	Services   []struct {
		Name      string   `json:"name"`
		Endpoints []string `json:"endpoints"`
	} `json:"services"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
}

func prepBom(t *testing.T, text *string, important []export.Software, image *string, service *ordjson.Object) bomDoc {
	t.Helper()
	s, err := PrepareBom(text, important, image, service)
	if err != nil {
		t.Fatal(err)
	}
	var b bomDoc
	if err := json.Unmarshal([]byte(s), &b); err != nil {
		t.Fatal(err)
	}
	return b
}

func propOf(c comp, name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

func groupComp(b bomDoc) comp {
	for _, c := range b.Components {
		if c.Group == ProductGroup {
			return c
		}
	}
	return comp{}
}

func TestProjectNames(t *testing.T) {
	names := ProjectNames([]export.Row{
		ep(func(r *export.Row) { r.Key, r.Address = "tiger/osg/Ingress/a/a.org", "https://a.org" }),
		ep(func(r *export.Row) { r.Key, r.Address = "tiger/osg/Ingress/b/shared.org", "https://shared.org" }),
		ep(func(r *export.Row) { r.Key, r.Address = "tiger/osg/Ingress/c/shared.org", "https://shared.org" }),
		ep(func(r *export.Row) { r.Key, r.Address = "tiger/osg/Service/lb", "(dynamic IP)" }),
	})
	got := []string{names["tiger/osg/Ingress/a/a.org"], names["tiger/osg/Ingress/b/shared.org"], names["tiger/osg/Ingress/c/shared.org"], names["tiger/osg/Service/lb"]}
	want := []string{"https://a.org", "https://shared.org (tiger/osg/Ingress/b)", "https://shared.org (tiger/osg/Ingress/c)", "tiger/osg/lb"}
	if !slices.Equal(got, want) {
		t.Errorf("names = %v", got)
	}
	a := ep(func(r *export.Row) { r.Key, r.Address = "tiger/osg/Ingress/b/x", "https://x" })
	b := ep(func(r *export.Row) { r.Key, r.Address = "tiger/osg/Ingress/c/x", "https://x" })
	if ProjectNames([]export.Row{a, b})[a.Key] != ProjectNames([]export.Row{b, a})[a.Key] {
		t.Error("names depend on order")
	}
}

func TestProjectNamesAcrossRepos(t *testing.T) {
	row := func(repo, key, address string) export.Row {
		return ep(func(r *export.Row) { r.Repo, r.Key, r.Address = repo, repo+"/"+key, address })
	}
	eps := []export.Row{
		row("a", "tiger/osg/Ingress/web/x.org", "https://x.org"),
		row("b", "tiger/osg/Ingress/web/x.org", "https://x.org"),
		row("a", "tiger/osg/Service/lb", "(dynamic IP)"),
		row("b", "tiger/osg/Service/lb", "(dynamic IP)"),
		row("b", "tiger/osg/Ingress/only/y.org", "https://y.org"),
	}
	names := ProjectNames(eps)
	var got []string
	for _, e := range eps {
		got = append(got, names[e.Key])
	}
	want := []string{"https://x.org (a:tiger/osg/Ingress/web)", "https://x.org (b:tiger/osg/Ingress/web)", "a:tiger/osg/lb", "b:tiger/osg/lb", "https://y.org"}
	if !slices.Equal(got, want) {
		t.Errorf("names = %q\nwant %q", got, want)
	}
}

func TestServiceFor(t *testing.T) {
	e := ep(nil)
	if got := ordjson.MustString(ServiceFor(&e, "n").Get("endpoints")); got != `["https://web.example.org"]` {
		t.Errorf("web endpoints = %s", got)
	}
	tcp := ep(func(r *export.Row) {
		r.Type, r.Address, r.Hosts, r.Ports = "tcp", "2001:db8::1", []string{"2001:db8::1"}, []model.PortInfo{{Port: 1094, Protocol: "TCP"}}
	})
	if got := ordjson.MustString(ServiceFor(&tcp, "n").Get("endpoints")); got != `["tcp://[2001:db8::1]:1094"]` {
		t.Errorf("tcp endpoints = %s", got)
	}
}

const syftBom = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` +
	`{"type":"library","name":"grafana","version":"","bom-ref":"g","purl":"pkg:golang/github.com/grafana/grafana","cpe":"cpe:2.3:a:grafana:grafana:*"},` +
	`{"type":"library","name":"openssl","version":"3.0.1","bom-ref":"o","purl":"pkg:apk/alpine/openssl@3.0.1"},` +
	`{"type":"file","name":"/etc/x","bom-ref":"f"}],"dependencies":[{"ref":"o","dependsOn":["f"]}]}`

func TestPrepareBomSyftPackages(t *testing.T) {
	text := syftBom
	b := prepBom(t, &text, nil, nil, nil)
	var names []string
	for _, c := range b.Components {
		names = append(names, c.Name)
	}
	if !slices.Equal(names, []string{"grafana", "openssl"}) || len(b.Dependencies) != 1 || b.Dependencies[0].Ref != "o" || len(b.Dependencies[0].DependsOn) != 0 {
		t.Errorf("bom = %+v", b)
	}
	g := b.Components[0]
	if g.Cpe != "" || g.Purl != "" || !strings.Contains(propOf(g, "osg:note"), "version unknown") {
		t.Errorf("grafana = %+v", g)
	}
	s, _ := PrepareBom(&text, nil, nil, nil)
	if !strings.HasPrefix(s, `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"grafana","version":"","bom-ref":"g","properties":[`) ||
		!strings.HasSuffix(s, `"dependencies":[{"ref":"o","dependsOn":[]}]}`) {
		t.Errorf("layout = %s", s)
	}
}

func TestPrepareBomScanProduct(t *testing.T) {
	g := groupComp(prepBom(t, nil, []export.Software{sw(nil)}, nil, nil))
	if g.Name != "grafana" || g.Version != "11.2.0" || g.Cpe != "cpe:2.3:a:grafana:grafana:11.2.0:*:*:*:*:*:*:*" ||
		g.Purl != "pkg:golang/github.com/grafana/grafana@v11.2.0" || propOf(g, "osg:source") != "OSG inventory AI scan" {
		t.Errorf("product = %+v", g)
	}
}

func TestPrepareBomTagVersion(t *testing.T) {
	g := groupComp(prepBom(t, nil, []export.Software{sw(func(s *export.Software) { s.Version = nil })}, model.Ptr("grafana/grafana:11.2.0"), nil))
	if g.Version != "11.2.0" || !slices.ContainsFunc(g.Properties, func(p struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}) bool {
		return p.Name == "osg:source" && p.Value == "image tag"
	}) {
		t.Errorf("product = %+v", g)
	}
}

func TestPrepareBomService(t *testing.T) {
	e := ep(nil)
	service := ServiceFor(&e, "https://web.example.org")
	b := prepBom(t, nil, []export.Software{sw(nil)}, model.Ptr("grafana/grafana:11.2.0"), service)
	if len(b.Services) != 1 || !slices.Equal(b.Services[0].Endpoints, []string{"https://web.example.org"}) {
		t.Errorf("services = %+v", b.Services)
	}
	last := b.Dependencies[len(b.Dependencies)-1]
	if last.Ref != "osg-service:"+e.Key || !slices.Equal(last.DependsOn, []string{"osg-inventory:grafana:11.2.0"}) {
		t.Errorf("dependencies = %+v", b.Dependencies)
	}
}

func TestDesiredProject(t *testing.T) {
	e := ep(func(r *export.Row) {
		r.Summary = model.Ptr(strings.Repeat("x", 400))
		r.Software = []export.Software{sw(nil), sw(func(s *export.Software) { s.Name, s.Role = "oauth2-proxy", "sidecar" })}
		r.ScannedAt = model.Ptr("2026-11-20T00:00:00Z")
		r.Model = model.Ptr("qwen3")
	})
	p, err := NewDesiredProject(&e, "https://web.example.org", model.Ptr("sha256:abc"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Version != "11.2.0" || ordjson.UTF16Len(p.Description) > 255 {
		t.Errorf("version %s, description %d", p.Version, len(p.Description))
	}
	if !slices.Equal(p.Tags, []string{"sbom:none", "cluster:tiger", "namespace:osg", "type:http", "scanned", "sw:grafana"}) {
		t.Errorf("tags = %v", p.Tags)
	}
	props := map[string]string{}
	for _, x := range p.Properties {
		props[x.Name] = x.Value
	}
	if props["digest"] != "sha256:abc" || props["endpoint"] != e.Key || props["scan"] != "2026-11-20T00:00:00Z with qwen3" ||
		props["important-software"] != "grafana 11.2.0 (high)" {
		t.Errorf("properties = %v", props)
	}
	if len(p.ExternalReferences) != 1 || p.ExternalReferences[0] != (ExternalReference{Type: "vcs", URL: e.Source}) {
		t.Errorf("external references = %v", p.ExternalReferences)
	}
	noImage := ep(func(r *export.Row) { r.Image = nil })
	if p, _ := NewDesiredProject(&noImage, "n", nil, nil); p.Version != "no image" {
		t.Errorf("version without image = %s", p.Version)
	}
	plain := ep(nil)
	if p, _ := NewDesiredProject(&plain, "n", model.Ptr("sha256:abc"), model.Ptr("{}")); p.Tags[0] != "sbom:syft" {
		t.Errorf("tags with sbom = %v", p.Tags)
	}
}

func TestClip(t *testing.T) {
	if got := Clip("hello wonderful world", 12); got != "hello…" {
		t.Errorf("Clip = %q", got)
	}
	if got := Clip("short", 12); got != "short" {
		t.Errorf("Clip = %q", got)
	}
	if got := Clip(strings.Repeat("x", 20), 10); got != strings.Repeat("x", 9)+"…" {
		t.Errorf("Clip = %q", got)
	}
}
