package extract

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/render"
)

func webScope(t *testing.T) []*manifest.Map {
	t.Helper()
	objs, err := render.KustomizeBuild(filepath.Join("..", "..", "testdata", "repo"), "manifests/tiger/osg")
	if err != nil {
		t.Fatal(err)
	}
	return objs
}

func objOf(t *testing.T, text string) *manifest.Map {
	t.Helper()
	m := manifest.AsMap(mustParse(t, text))
	if m == nil {
		t.Fatalf("%q is not a mapping", text)
	}
	return m
}

func deploy(t *testing.T, name, labels, podSpec string) *manifest.Map {
	return objOf(t, "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: "+name+"}\nspec: {selector: {matchLabels: "+labels+"}, template: {metadata: {labels: "+labels+"}, spec: "+podSpec+"}}")
}

func service(t *testing.T, name, selector, ports string) *manifest.Map {
	sel := ""
	if selector != "" {
		sel = "selector: " + selector + ", "
	}
	return objOf(t, "apiVersion: v1\nkind: Service\nmetadata: {name: "+name+"}\nspec: {"+sel+"ports: "+ports+"}")
}

func refs(rs ...model.ServiceRef) []model.ServiceRef { return rs }

func ref(name string, port any) model.ServiceRef {
	switch p := port.(type) {
	case int:
		return model.ServiceRef{Name: name, Port: model.PortNumber(p)}
	default:
		return model.ServiceRef{Name: name, Port: model.PortName(p.(string))}
	}
}

func kindNames(objs []*manifest.Map) []string {
	var out []string
	for _, o := range objs {
		out = append(out, manifest.Str(o.Get("kind"))+"/"+render.ObjName(o))
	}
	slices.Sort(out)
	return out
}

func TestResolveBackendNamedPort(t *testing.T) {
	backend, related := ResolveBackend(refs(ref("web", "http")), webScope(t))
	if backend.Unresolved != "" || len(backend.Workloads) != 1 {
		t.Fatalf("backend = %+v", backend)
	}
	if asJSON(t, backend.Services) != `[{"name":"web","port":"http"}]` {
		t.Errorf("services = %+v", backend.Services)
	}
	w := backend.Workloads[0]
	if w.Kind != "Deployment" || w.Name != "web" {
		t.Errorf("workload = %+v", w)
	}
	var prim [][2]any
	for _, c := range w.Containers {
		prim = append(prim, [2]any{c.Name, c.Primary})
	}
	if !reflect.DeepEqual(prim, [][2]any{{"web", false}, {"oauth2-proxy", true}}) {
		t.Errorf("containers = %v", prim)
	}
	if got := kindNames(related); !slices.Equal(got, []string{"ConfigMap/web-conf", "Deployment/web", "Service/web"}) {
		t.Errorf("related = %v", got)
	}
}

func primaryName(cs []model.ContainerInfo) string {
	for _, c := range cs {
		if c.Primary {
			return c.Name
		}
	}
	return ""
}

func TestResolveBackendNumericPorts(t *testing.T) {
	scope := []*manifest.Map{
		service(t, "app", "{app: a}", "[{port: 80, targetPort: 8080}]"),
		deploy(t, "app", "{app: a, tier: x}", "{containers: [{name: side, image: 'side:1', ports: [{containerPort: 9000}]}, {name: main, image: 'main:1', ports: [{containerPort: 8080}]}]}"),
	}
	b, _ := ResolveBackend(refs(ref("app", 80)), scope)
	if got := primaryName(b.Workloads[0].Containers); got != "main" {
		t.Errorf("primary = %s", got)
	}
}

func TestResolveBackendTargetPortDefaults(t *testing.T) {
	scope := []*manifest.Map{
		service(t, "app", "{app: a}", "[{port: 7777}]"),
		deploy(t, "app", "{app: a}", "{containers: [{name: one, image: 'one:1'}, {name: two, image: 'two:1'}]}"),
	}
	b, _ := ResolveBackend(refs(ref("app", 7777)), scope)
	cs := b.Workloads[0].Containers
	if !cs[0].Primary || cs[1].Primary {
		t.Errorf("containers = %+v", cs)
	}
}

func TestResolveBackendPerPodService(t *testing.T) {
	sts := deploy(t, "central-collector", "{app: central-collector}", "{containers: [{name: condor, image: 'htcondor/cm:24', ports: [{containerPort: 9618}]}]}")
	sts.Set("kind", "StatefulSet")
	svc := service(t, "central-collector-0", "{statefulset.kubernetes.io/pod-name: central-collector-0}", "[{port: 9618}]")
	b, _ := ResolveBackend(refs(ref("central-collector-0", "*")), []*manifest.Map{svc, sts})
	if b.Unresolved != "" || b.Workloads[0].Kind != "StatefulSet" || b.Workloads[0].Name != "central-collector" {
		t.Errorf("backend = %+v", b)
	}
	other := service(t, "x-0", "{statefulset.kubernetes.io/pod-name: other-0}", "[{port: 1}]")
	b, _ = ResolveBackend(refs(ref("x-0", "*")), []*manifest.Map{other, sts})
	if !strings.Contains(b.Unresolved, "no workload") {
		t.Errorf("unresolved = %q", b.Unresolved)
	}
}

func TestResolveBackendStatefulSet(t *testing.T) {
	sts := deploy(t, "db", "{app: db}", "{containers: [{name: db, image: 'pg:16'}]}")
	sts.Set("kind", "StatefulSet")
	b, _ := ResolveBackend(refs(ref("db", 5432)), []*manifest.Map{service(t, "db", "{app: db}", "[{port: 5432}]"), sts})
	if b.Workloads[0].Kind != "StatefulSet" {
		t.Errorf("backend = %+v", b)
	}
}

func TestResolveBackendUnresolved(t *testing.T) {
	cases := []struct {
		scope []*manifest.Map
		name  string
		want  string
	}{
		{nil, "ghost", "service ghost not found"},
		{[]*manifest.Map{service(t, "ext", "", "[{port: 80}]")}, "ext", "service ext has no selector"},
		{[]*manifest.Map{service(t, "app", "{app: zzz}", "[{port: 80}]")}, "app", "no workload matches the selector of service app"},
	}
	for _, c := range cases {
		b, _ := ResolveBackend(refs(ref(c.name, 80)), c.scope)
		if !strings.Contains(b.Unresolved, c.want) {
			t.Errorf("%s: unresolved = %q", c.name, b.Unresolved)
		}
	}
	if b, _ := ResolveBackend(nil, nil); b.Unresolved != "no backend services" {
		t.Errorf("no refs: unresolved = %q", b.Unresolved)
	}
}

func TestResolveBackendOperator(t *testing.T) {
	es := objOf(t, "apiVersion: elasticsearch.k8s.elastic.co/v1\nkind: Elasticsearch\nmetadata: {name: elasticsearch}\nspec: {version: 7.17.9}")
	b, related := ResolveBackend(refs(ref("elasticsearch-es-http", 9200)), []*manifest.Map{es})
	if b.Unresolved != "" {
		t.Fatalf("unresolved = %q", b.Unresolved)
	}
	w := b.Workloads[0]
	if w.Kind != "Elasticsearch" || w.Name != "elasticsearch" || w.CustomResource == nil || w.CustomResource.Kind != "Elasticsearch" || w.CustomResource.Version != "7.17.9" {
		t.Errorf("workload = %+v", w)
	}
	if string(w.CustomResource.Spec) != `{"version":"7.17.9"}` {
		t.Errorf("spec = %s", w.CustomResource.Spec)
	}
	if !slices.Contains(related, es) {
		t.Error("custom resource not related")
	}
}

func TestResolveBackendMergesWorkloads(t *testing.T) {
	scope := []*manifest.Map{
		service(t, "a", "{app: x}", "[{port: 80}]"),
		service(t, "b", "{app: x}", "[{port: 81}]"),
		deploy(t, "x", "{app: x}", "{containers: [{name: c, image: 'c:1'}]}"),
	}
	b, _ := ResolveBackend(refs(ref("a", 80), ref("b", 81)), scope)
	if len(b.Workloads) != 1 {
		t.Errorf("workloads = %+v", b.Workloads)
	}
}

func TestContainerInfosBasics(t *testing.T) {
	podSpec := mustParse(t, `
containers:
  - name: app
    image: app:1
    command: [/bin/app]
    args: [--port, "80"]
    ports: [{name: http, containerPort: 80, protocol: TCP}]
    env:
      - {name: PW, valueFrom: {secretKeyRef: {name: s, key: k}}}
      - {name: CFG, valueFrom: {configMapKeyRef: {name: c, key: k2}}}
      - {name: POD_IP, valueFrom: {fieldRef: {fieldPath: status.podIP}}}
      - {name: NUM, value: 5}
      - {name: PLAIN}
    envFrom: [{secretRef: {name: sec}}, {configMapRef: {name: cm}}, {}]
`)
	env := manifest.AsSlice(manifest.Path(podSpec, "containers"))[0].(*manifest.Map).Get("env").([]any)
	env = append([]any{manifest.MapOf("name", "BIG", "value", strings.Repeat("x", 600))}, env...)
	manifest.AsSlice(manifest.Path(podSpec, "containers"))[0].(*manifest.Map).Set("env", env)
	c := ContainerInfos(podSpec, nil, nil)[0]
	if c.Name != "app" || c.Image != "app:1" || !c.Primary || !slices.Equal(c.Command, []string{"/bin/app"}) || !slices.Equal(c.Args, []string{"--port", "80"}) {
		t.Errorf("container = %+v", c)
	}
	if got := asJSON(t, c.Ports); got != `[{"containerPort":80,"name":"http","protocol":"TCP"}]` {
		t.Errorf("ports = %s", got)
	}
	if *c.Env[0].Value != strings.Repeat("x", 512)+Truncated {
		t.Errorf("BIG = %q", *c.Env[0].Value)
	}
	want := `[{"name":"PW","from":"secret:s/k"},{"name":"CFG","from":"configMap:c/k2"},{"name":"POD_IP","from":"field:status.podIP"},` +
		`{"name":"NUM","value":"5"},{"name":"PLAIN"},{"name":"*","from":"secret:sec"},{"name":"*","from":"configMap:cm"},{"name":"*","from":"configMap:undefined"}]`
	if got := asJSON(t, c.Env[1:]); got != want {
		t.Errorf("env = %s\nwant  %s", got, want)
	}
}

func TestContainerInfosConfigMapCaps(t *testing.T) {
	big := strings.Repeat("y", 8000)
	cm := manifest.MapOf("apiVersion", "v1", "kind", "ConfigMap", "metadata", manifest.MapOf("name", "conf"),
		"data", manifest.MapOf("a", big, "b", big, "c", big, "d", big, "e", big))
	podSpec := mustParse(t, `
containers:
  - name: app
    image: app:1
    volumeMounts: [{name: conf, mountPath: /etc/conf}, {name: certs, mountPath: /certs}, {name: scratch, mountPath: /tmp}]
volumes: [{name: conf, configMap: {name: conf}}, {name: certs, secret: {secretName: tls}}, {name: scratch, emptyDir: {}}]
`)
	c := ContainerInfos(podSpec, []*manifest.Map{cm}, nil)[0]
	if len(c.Mounts) != 2 || c.Mounts[0].MountPath != "/etc/conf" || c.Mounts[0].ConfigMap != "conf" || c.Mounts[1].MountPath != "/certs" || c.Mounts[1].Secret != "tls" {
		t.Fatalf("mounts = %+v", c.Mounts)
	}
	data := c.Mounts[0].ConfigMapData
	if data["a"] != strings.Repeat("y", 4096)+Truncated {
		t.Errorf("a = %d chars", len(data["a"]))
	}
	total := 0
	for _, v := range data {
		total += len(v)
	}
	if total > 16384+len(data)*len(Truncated) || len(data) >= 5 {
		t.Errorf("captured %d keys, %d bytes", len(data), total)
	}
}

func TestContainerInfosPrimaryByPort(t *testing.T) {
	spec := mustParse(t, "containers: [{name: a, image: a, ports: [{name: metrics, containerPort: 9090}]}, {name: b, image: b, ports: [{name: web, containerPort: 8080}]}]")
	if got := primaryName(ContainerInfos(spec, nil, "web")); got != "b" {
		t.Errorf("by name: %s", got)
	}
	if got := primaryName(ContainerInfos(spec, nil, 9090.0)); got != "a" {
		t.Errorf("by number: %s", got)
	}
}

func cr(t *testing.T, apiVersion, kind, name, spec string) *manifest.Map {
	return objOf(t, "apiVersion: "+apiVersion+"\nkind: "+kind+"\nmetadata: {name: "+name+"}\nspec: "+spec)
}

func TestMatchOperator(t *testing.T) {
	es := cr(t, "elasticsearch.k8s.elastic.co/v1", "Elasticsearch", "elastic", "{version: 8.19.7}")
	kb := cr(t, "kibana.k8s.elastic.co/v1", "Kibana", "kibana", "{version: 8.19.7}")
	osc := cr(t, "opensearch.opster.io/v1", "OpenSearchCluster", "prod1", "{general: {version: 2.11.1, serviceName: opensearch-prod1}, dashboards: {enable: true, version: 2.11.1}}")
	oscNoSvc := cr(t, "opensearch.opster.io/v1", "OpenSearchCluster", "test1", "{general: {version: 2.11.1}}")
	pg := cr(t, "postgres-operator.crunchydata.com/v1beta1", "PostgresCluster", "db", "{postgresVersion: 16, image: 'registry.developers.crunchydata.com/crunchydata/crunchy-postgres:ubi8-16.2-0'}")
	pgNoImage := cr(t, "postgres-operator.crunchydata.com/v1beta1", "PostgresCluster", "db2", "{postgresVersion: 13}")
	custom := cr(t, "elasticsearch.k8s.elastic.co/v1", "Elasticsearch", "e", "{version: '8', image: 'my/es:8-custom'}")

	img := func(svc string, scope ...*manifest.Map) string {
		m, ok := MatchOperator(svc, scope)
		if !ok {
			t.Fatalf("%s did not match", svc)
		}
		return m.Workload.Containers[0].Image
	}
	if img("elastic-es-http", es) != "docker.elastic.co/elasticsearch/elasticsearch:8.19.7" {
		t.Error("ECK elasticsearch image")
	}
	k, _ := MatchOperator("kibana-kb-http", []*manifest.Map{kb})
	if k.Workload.CustomResource.Kind != "Kibana" || k.Workload.CustomResource.Name != "kibana" || k.Workload.CustomResource.Version != "8.19.7" ||
		k.Workload.Containers[0].Image != "docker.elastic.co/kibana/kibana:8.19.7" || k.CR != kb {
		t.Errorf("kibana = %+v", k)
	}
	if img("opensearch-prod1", osc) != "docker.io/opensearchproject/opensearch:2.11.1" ||
		img("opensearch-prod1-dashboards", osc) != "docker.io/opensearchproject/opensearch-dashboards:2.11.1" {
		t.Error("opensearch images")
	}
	if m, _ := MatchOperator("test1", []*manifest.Map{oscNoSvc}); m.Workload.CustomResource == nil || m.Workload.CustomResource.Version != "2.11.1" {
		t.Error("opensearch falls back to the cluster name")
	}
	if _, ok := MatchOperator("prod1", []*manifest.Map{osc}); ok {
		t.Error("serviceName ignored")
	}
	if img("e-es-http", custom) != "my/es:8-custom" {
		t.Error("spec.image override")
	}
	for _, svc := range []string{"db-primary", "db-replicas", "db-pgbouncer", "db-ha"} {
		if m, _ := MatchOperator(svc, []*manifest.Map{pg}); m.Workload.CustomResource.Version != "16" {
			t.Errorf("%s version", svc)
		}
	}
	if !strings.Contains(img("db-primary", pg), "crunchy-postgres") || img("db2-primary", pgNoImage) != "" {
		t.Error("postgres images")
	}
	if _, ok := MatchOperator("unrelated", []*manifest.Map{es, kb, osc, pg}); ok {
		t.Error("unrelated matched")
	}
}

func TestTruncateUTF16(t *testing.T) {
	if Truncate("abc", 3) != "abc" || Truncate("abcd", 3) != "abc"+Truncated {
		t.Error("ASCII")
	}
	// An astral character is two UTF-16 code units.
	if Truncate("😀😀", 4) != "😀😀" || Truncate("😀😀", 2) != "😀"+Truncated {
		t.Error("astral")
	}
}
