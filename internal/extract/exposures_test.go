package extract

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/render"
)

// locAt parses a YAML stream into located objects.
func locAt(t *testing.T, text, cluster, namespace, rootPath string) []render.Located {
	t.Helper()
	docs, err := manifest.ParseAll([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	var out []render.Located
	for _, d := range docs {
		if m := manifest.AsMap(d); m != nil {
			out = append(out, render.Located{Obj: m, Cluster: cluster, Namespace: namespace, RootPath: rootPath})
		}
	}
	return out
}

func loc(t *testing.T, text string) []render.Located {
	return locAt(t, text, "tiger", "osg", "manifests/production")
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func keyTypeAddr(ex []Exposure) [][3]string {
	var out [][3]string
	for _, e := range ex {
		out = append(out, [3]string{e.Key, string(e.Type), e.Address})
	}
	return out
}

const ingressTwoHostsOneTLS = `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: web }
spec:
  tls:
    - hosts: [a.example.org]
      secretName: a-tls
  rules:
    - host: a.example.org
      http:
        paths:
          - path: /
            backend: { service: { name: web, port: { name: http } } }
          - path: /api
            backend: { service: { name: api, port: { number: 8080 } } }
    - host: b.example.org
      http:
        paths:
          - path: /
            backend: { service: { name: web, port: { number: 80 } } }
`

func TestIngressPerHost(t *testing.T) {
	ex := Exposures(loc(t, ingressTwoHostsOneTLS))
	want := [][3]string{
		{"tiger/osg/Ingress/web/a.example.org", "http", "https://a.example.org"},
		{"tiger/osg/Ingress/web/b.example.org", "http", "http://b.example.org"},
	}
	if got := keyTypeAddr(ex); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if got := asJSON(t, ex[0].ServiceRefs); got != `[{"name":"web","port":"http"},{"name":"api","port":8080}]` {
		t.Errorf("refs = %s", got)
	}
	if got := asJSON(t, ex[0].Detail); got != `{"hosts":["a.example.org"],"paths":["/","/api"],"ports":[],"tls":true}` {
		t.Errorf("detail = %s", got)
	}
	if e := ex[0]; e.SourceKind != "Ingress" || e.SourceName != "web" || e.SourcePath != "manifests/production" || e.Cluster != "tiger" || e.Namespace != "osg" {
		t.Errorf("exposure = %+v", e)
	}
	if got := asJSON(t, ex[1].ServiceRefs); got != `[{"name":"web","port":80}]` {
		t.Errorf("refs = %s", got)
	}
}

func TestIngressAnyHostAndDefaultBackend(t *testing.T) {
	ex := Exposures(loc(t, `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: collector }
spec:
  defaultBackend: { service: { name: fallback, port: { number: 81 } } }
  rules:
    - http:
        paths:
          - path: /
            backend: { service: { name: gracc-collector-itb, port: { number: 80 } } }
`))
	if len(ex) != 1 || ex[0].Key != "tiger/osg/Ingress/collector/*" || ex[0].Address != "(any host)" {
		t.Fatalf("got %+v", ex)
	}
	if got := asJSON(t, ex[0].ServiceRefs); got != `[{"name":"gracc-collector-itb","port":80},{"name":"fallback","port":81}]` {
		t.Errorf("refs = %s", got)
	}
}

func TestParseTraefikRule(t *testing.T) {
	cases := []struct {
		rule string
		want TraefikRule
	}{
		{"Host(`a.org`) && PathPrefix(`/x`)", TraefikRule{Hosts: []string{"a.org"}, Paths: []string{"/x"}}},
		{"Host(`a.org`, `b.org`) || Host(`c.org`)", TraefikRule{Hosts: []string{"a.org", "b.org", "c.org"}}},
		{"HostSNI(`x.org`, `y.org`)", TraefikRule{SNI: []string{"x.org", "y.org"}}},
		{"Host(`a.org`) && Path(`/exact`)", TraefikRule{Hosts: []string{"a.org"}, Paths: []string{"/exact"}}},
		{`Host("q.org")`, TraefikRule{Hosts: []string{"q.org"}}},
	}
	for _, c := range cases {
		got := ParseTraefikRule(c.rule)
		if !reflect.DeepEqual(got.Hosts, c.want.Hosts) || !reflect.DeepEqual(got.SNI, c.want.SNI) || !reflect.DeepEqual(got.Paths, c.want.Paths) {
			t.Errorf("ParseTraefikRule(%q) = %+v, want %+v", c.rule, got, c.want)
		}
	}
}

func TestTraefikIngressRoute(t *testing.T) {
	ex := Exposures(loc(t, "apiVersion: traefik.containo.us/v1alpha1\nkind: IngressRoute\nmetadata: { name: es }\nspec:\n  tls: { secretName: es-cert }\n  routes:\n"+
		"    - kind: Rule\n      match: Host(`elastic.example.org`) && PathPrefix(`/q`)\n      services: [{ name: es-http, port: 9200 }]\n"+
		"    - kind: Rule\n      match: Host(`kibana.example.org`)\n      services: [{ name: kb-http, port: 5601 }]\n"+
		"---\napiVersion: traefik.io/v1alpha1\nkind: IngressRoute\nmetadata: { name: plain }\nspec:\n  routes:\n    - match: Host(`plain.example.org`)\n      services: [{ name: plain, port: 80 }]\n"))
	want := [][3]string{
		{"tiger/osg/IngressRoute/es/elastic.example.org", "http", "https://elastic.example.org"},
		{"tiger/osg/IngressRoute/es/kibana.example.org", "http", "https://kibana.example.org"},
		{"tiger/osg/IngressRoute/plain/plain.example.org", "http", "http://plain.example.org"},
	}
	if got := keyTypeAddr(ex); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if asJSON(t, ex[0].ServiceRefs) != `[{"name":"es-http","port":9200}]` || asJSON(t, ex[0].Detail.Paths) != `["/q"]` ||
		asJSON(t, ex[1].ServiceRefs) != `[{"name":"kb-http","port":5601}]` {
		t.Errorf("exposures = %+v", ex)
	}
}

func TestTraefikIngressRouteTCP(t *testing.T) {
	ex := Exposures(loc(t, "apiVersion: traefik.containo.us/v1alpha1\nkind: IngressRouteTCP\nmetadata: { name: topo }\nspec:\n  tls: { passthrough: true }\n  routes:\n"+
		"    - match: HostSNI(`topology.example.org`, `my.example.org`)\n      services: [{ name: osg-topology-service, port: 8443 }]\n"+
		"---\napiVersion: traefik.io/v1alpha1\nkind: IngressRouteTCP\nmetadata: { name: any }\nspec:\n  routes:\n    - match: HostSNI(`*`)\n      services: [{ name: x, port: 1 }]\n"))
	want := [][3]string{
		{"tiger/osg/IngressRouteTCP/topo/topology.example.org", "tcp", "topology.example.org"},
		{"tiger/osg/IngressRouteTCP/topo/my.example.org", "tcp", "my.example.org"},
		{"tiger/osg/IngressRouteTCP/any/*", "tcp", "(any SNI)"},
	}
	if got := keyTypeAddr(ex); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if asJSON(t, ex[0].ServiceRefs) != `[{"name":"osg-topology-service","port":8443}]` {
		t.Errorf("refs = %+v", ex[0].ServiceRefs)
	}
}

func TestNonTraefikIngressRouteIgnored(t *testing.T) {
	if ex := Exposures(loc(t, "apiVersion: example.com/v1\nkind: IngressRoute\nmetadata: {name: x}\nspec: {}")); len(ex) != 0 {
		t.Errorf("got %+v", ex)
	}
}

func lb(t *testing.T, annotations, spec string) []render.Located {
	t.Helper()
	o := loc(t, `
apiVersion: v1
kind: Service
metadata: {name: svc}
spec: {type: LoadBalancer, selector: {app: x}, ports: [{name: condor, port: 9618, protocol: TCP}, {port: 53, protocol: UDP}]}
`)
	md := manifest.AsMap(o[0].Obj.Get("metadata"))
	md.Set("annotations", manifest.AsMap(mustParse(t, annotations)))
	s := manifest.AsMap(o[0].Obj.Get("spec"))
	extra := manifest.AsMap(mustParse(t, spec))
	for _, k := range extra.Keys() {
		s.Set(k, extra.Get(k))
	}
	return o
}

func mustParse(t *testing.T, text string) any {
	t.Helper()
	v, err := manifest.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestLoadBalancerAddressPrecedence(t *testing.T) {
	cases := []struct {
		ann, spec, addr string
		hosts           []string
	}{
		{"{external-dns.alpha.kubernetes.io/hostname: 'a.org, b.org'}", "{}", "a.org", []string{"a.org", "b.org"}},
		{"{metallb.universe.tf/loadBalancerIPs: 10.0.0.5}", "{}", "10.0.0.5", []string{"10.0.0.5"}},
		{"{metallb.io/loadBalancerIPs: '10.0.0.7,10.0.0.8'}", "{}", "10.0.0.7", []string{"10.0.0.7", "10.0.0.8"}},
		{"{}", "{loadBalancerIP: 10.0.0.6}", "10.0.0.6", []string{"10.0.0.6"}},
		{"{}", "{}", "(dynamic IP)", []string{}},
	}
	for _, c := range cases {
		e := Exposures(lb(t, c.ann, c.spec))[0]
		if e.Address != c.addr || !reflect.DeepEqual(e.Detail.Hosts, c.hosts) {
			t.Errorf("%s %s: address %q hosts %v", c.ann, c.spec, e.Address, e.Detail.Hosts)
		}
	}
}

func TestLoadBalancerPortsAndRefs(t *testing.T) {
	e := Exposures(lb(t, "{external-dns.alpha.kubernetes.io/hostname: a.org}", "{}"))[0]
	if e.Key != "tiger/osg/Service/svc" || e.Type != model.TypeLoadBalancer || e.SourceKind != "Service" {
		t.Errorf("exposure = %+v", e)
	}
	if got := asJSON(t, e.Detail.Ports); got != `[{"port":9618,"protocol":"TCP","name":"condor"},{"port":53,"protocol":"UDP"}]` {
		t.Errorf("ports = %s", got)
	}
	if got := asJSON(t, e.ServiceRefs); got != `[{"name":"svc","port":"*"}]` {
		t.Errorf("refs = %s", got)
	}
}

func TestOtherServiceTypesIgnored(t *testing.T) {
	for _, typ := range []string{"ClusterIP", "NodePort"} {
		if ex := Exposures(lb(t, "{}", "{type: "+typ+"}")); len(ex) != 0 {
			t.Errorf("%s: %+v", typ, ex)
		}
	}
}

func TestFirstOccurrenceWins(t *testing.T) {
	a := locAt(t, ingressTwoHostsOneTLS, "tiger", "osg", "manifests/production")
	b := locAt(t, ingressTwoHostsOneTLS, "tiger", "osg", "manifests/other")
	ex := Exposures(append(a, b...))
	if len(ex) != 2 || ex[0].SourcePath != "manifests/production" || ex[1].SourcePath != "manifests/production" {
		t.Errorf("got %+v", ex)
	}
}
