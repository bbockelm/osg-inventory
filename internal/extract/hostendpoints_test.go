package extract

import (
	"reflect"
	"testing"

	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/render"
)

const originPod = `
hostNetwork: true
containers:
  - name: pelican
    image: hub.example.org/pelican/origin:v7.10.2
    ports: [{containerPort: 8443}]
    env: [{name: PELICAN_SERVER_HOSTNAME, value: origin.example.org}]
    volumeMounts: [{name: tls, mountPath: /certs}]
volumes: [{name: tls, secret: {secretName: origin-tls}}]
`

const originCert = `
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: origin-cert}
spec: {secretName: origin-tls, dnsNames: [origin-cert.example.org, alt.example.org]}
`

func podEnv(t *testing.T, env, extra string) any {
	return mustParse(t, "hostNetwork: true\ncontainers: [{name: c, image: 'c:1', env: "+env+"}]\n"+extra)
}

func TestInferHostAddress(t *testing.T) {
	cert := objOf(t, originCert)
	cases := []struct {
		name  string
		pod   any
		scope []*manifest.Map
		want  HostAddress
	}{
		{"certificate wins", mustParse(t, originPod), []*manifest.Map{cert},
			HostAddress{"origin-cert.example.org", []string{"origin-cert.example.org", "alt.example.org"}, "certificate:origin-cert"}},
		{"unmounted certificate ignored", mustParse(t, originPod),
			[]*manifest.Map{objOf(t, "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata: {name: x}\nspec: {secretName: nope, dnsNames: [x.example.org]}")},
			HostAddress{"origin.example.org", []string{"origin.example.org"}, "env:PELICAN_SERVER_HOSTNAME"}},
		{"env var", mustParse(t, originPod), nil, HostAddress{"origin.example.org", []string{"origin.example.org"}, "env:PELICAN_SERVER_HOSTNAME"}},
		{"_HOST env var", podEnv(t, "[{name: XRD_HOST, value: xrd.example.edu}]", ""), nil, HostAddress{"xrd.example.edu", []string{"xrd.example.edu"}, "env:XRD_HOST"}},
		{"non-FQDN env ignored", podEnv(t, "[{name: XRD_HOST, value: localhost}, {name: MY_HOSTNAME, value: $(POD_IP)}, {name: OTHER, value: a.example.org}]", ""), nil,
			HostAddress{"(unknown host)", []string{}, "none"}},
		{"nodeSelector", podEnv(t, "[]", "nodeSelector: {kubernetes.io/hostname: fiona.example.edu}"), nil,
			HostAddress{"fiona.example.edu", []string{"fiona.example.edu"}, "nodeSelector"}},
		{"node affinity", podEnv(t, "[]", "affinity: {nodeAffinity: {requiredDuringSchedulingIgnoredDuringExecution: {nodeSelectorTerms: [{matchExpressions: [{key: kubernetes.io/hostname, operator: In, values: [node1.example.edu]}]}]}}}"), nil,
			HostAddress{"node1.example.edu", []string{"node1.example.edu"}, "nodeSelector"}},
		{"short node name ignored", podEnv(t, "[]", "nodeSelector: {kubernetes.io/hostname: node7}"), nil, HostAddress{"(unknown host)", []string{}, "none"}},
	}
	for _, c := range cases {
		if got := InferHostAddress(c.pod, c.scope); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func workload(t *testing.T, kind, name, podSpec string) *manifest.Map {
	return objOf(t, "apiVersion: apps/v1\nkind: "+kind+"\nmetadata: {name: "+name+"}\nspec: {template: {metadata: {labels: {app: "+name+"}}, spec: "+podSpec+"}}")
}

func at(o *manifest.Map) render.Located {
	return render.Located{Obj: o, Cluster: "edge", Namespace: "svc", RootPath: "manifests/edge/svc"}
}

func flowPod(t *testing.T, text string) string {
	return string(manifest.JSON(mustParse(t, text)))
}

func TestExtractHostEndpoints(t *testing.T) {
	hostPortDs := workload(t, "DaemonSet", "xrootd", "{containers: [{name: sidecar, image: 'side:1', ports: [{containerPort: 9100}]}, {name: xrootd, image: 'xrootd:5.7', ports: [{containerPort: 1094, hostPort: 1094, protocol: TCP}]}]}")
	plain := workload(t, "Deployment", "plain", "{containers: [{name: p, image: 'p:1', ports: [{containerPort: 80}]}]}")
	eps := HostEndpoints([]render.Located{at(workload(t, "Deployment", "origin", flowPod(t, originPod))), at(hostPortDs), at(plain), at(objOf(t, originCert))})
	var got [][3]any
	for _, e := range eps {
		var ports []int
		for _, p := range e.Detail.Ports {
			ports = append(ports, p.Port)
		}
		got = append(got, [3]any{e.Key, string(e.Type), ports})
	}
	want := [][3]any{{"edge/svc/Deployment/origin", "host", []int{8443}}, {"edge/svc/DaemonSet/xrootd", "host", []int{1094}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	e := eps[0]
	if e.Cluster != "edge" || e.Namespace != "svc" || e.SourceKind != "Deployment" || e.SourceName != "origin" || e.SourcePath != "manifests/edge/svc" ||
		e.Address != "origin-cert.example.org" || e.AddressSource != "certificate:origin-cert" || e.PrimaryImage != "hub.example.org/pelican/origin:v7.10.2" {
		t.Errorf("origin = %+v", e)
	}
	if len(e.Backend.Services) != 0 || e.Backend.Workloads[0].Kind != "Deployment" || e.Backend.Workloads[0].Name != "origin" || len(e.ContextHash) != 64 {
		t.Errorf("origin backend = %+v hash %q", e.Backend, e.ContextHash)
	}
	if primaryName(eps[1].Backend.Workloads[0].Containers) != "xrootd" || eps[1].PrimaryImage != "xrootd:5.7" || eps[1].AddressSource != "none" {
		t.Errorf("xrootd = %+v", eps[1])
	}
}

func TestHostEndpointHashFollowsCertificate(t *testing.T) {
	w := at(workload(t, "Deployment", "origin", flowPod(t, originPod)))
	a := HostEndpoints([]render.Located{w, at(objOf(t, originCert))})[0].ContextHash
	changed := objOf(t, originCert)
	manifest.AsMap(changed.Get("spec")).Set("dnsNames", []any{"new.example.org"})
	b := HostEndpoints([]render.Located{w, at(changed)})[0].ContextHash
	if a == b {
		t.Error("certificate change did not change the hash")
	}
}

func TestHostEndpointsScopedByClusterAndNamespace(t *testing.T) {
	w := at(workload(t, "Deployment", "origin", flowPod(t, originPod)))
	elsewhere := render.Located{Obj: objOf(t, originCert), Cluster: "tiger", Namespace: "svc", RootPath: "x"}
	if got := HostEndpoints([]render.Located{w, elsewhere})[0].AddressSource; got != "env:PELICAN_SERVER_HOSTNAME" {
		t.Errorf("address source = %s", got)
	}
}
