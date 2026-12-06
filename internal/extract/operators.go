package extract

import (
	"encoding/json"
	"strings"

	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/render"
)

// operatorCandidate is what runs behind one Service an operator generates for a custom resource.
type operatorCandidate struct {
	containerName string
	image         string
	version       string
}

func groupOf(o *manifest.Map) string {
	g, _, _ := strings.Cut(manifest.JSString(o.Get("apiVersion")), "/")
	return g
}

// optStr is String(v), with "" for undefined, null and "".
func optStr(v any) string {
	if v == nil {
		return ""
	}
	return manifest.JSString(v)
}

// image is the explicit image, else repo:version, else "".
func image(explicit any, repo, version string) string {
	if s := optStr(explicit); s != "" {
		return s
	}
	if version != "" {
		return repo + ":" + version
	}
	return ""
}

// operatorCandidates lists the Services an operator generates for custom resource o and what
// runs behind each.
func operatorCandidates(o *manifest.Map) map[string]operatorCandidate {
	m := map[string]operatorCandidate{}
	s := manifest.AsMap(o.Get("spec"))
	name := render.ObjName(o)
	g := groupOf(o)
	switch kind := manifest.Str(o.Get("kind")); {
	case kind == "OpenSearchCluster" && g == "opensearch.opster.io":
		svc := optStr(manifest.Path(s, "general", "serviceName"))
		if svc == "" {
			svc = name
		}
		v := optStr(manifest.Path(s, "general", "version"))
		m[svc] = operatorCandidate{"opensearch", image(manifest.Path(s, "general", "image"), "docker.io/opensearchproject/opensearch", v), v}
		dv := optStr(manifest.Path(s, "dashboards", "version"))
		if dv == "" {
			dv = v
		}
		m[svc+"-dashboards"] = operatorCandidate{
			"opensearch-dashboards", image(manifest.Path(s, "dashboards", "image"), "docker.io/opensearchproject/opensearch-dashboards", dv), dv,
		}
	case kind == "Elasticsearch" && g == "elasticsearch.k8s.elastic.co":
		v := optStr(s.Get("version"))
		m[name+"-es-http"] = operatorCandidate{"elasticsearch", image(s.Get("image"), "docker.elastic.co/elasticsearch/elasticsearch", v), v}
	case kind == "Kibana" && g == "kibana.k8s.elastic.co":
		v := optStr(s.Get("version"))
		m[name+"-kb-http"] = operatorCandidate{"kibana", image(s.Get("image"), "docker.elastic.co/kibana/kibana", v), v}
	case kind == "PostgresCluster" && g == "postgres-operator.crunchydata.com":
		c := operatorCandidate{"postgres", optStr(s.Get("image")), optStr(s.Get("postgresVersion"))}
		for _, suffix := range []string{"primary", "replicas", "pgbouncer", "ha"} {
			m[name+"-"+suffix] = c
		}
	}
	return m
}

// OperatorMatch is an operator-managed Service resolved through its custom resource.
type OperatorMatch struct {
	Workload model.BackendWorkload
	// CR is the custom resource.
	CR *manifest.Map
}

// MatchOperator resolves a Service that a known operator (OpenSearch, ECK, Crunchy Postgres)
// generates for a custom resource in scope.
func MatchOperator(serviceName string, scope []*manifest.Map) (OperatorMatch, bool) {
	for _, o := range scope {
		c, ok := operatorCandidates(o)[serviceName]
		if !ok {
			continue
		}
		cr := &model.CustomResource{Kind: manifest.Str(o.Get("kind")), Name: render.ObjName(o), Version: c.version}
		if o.Has("spec") {
			cr.Spec = json.RawMessage(manifest.JSON(o.Get("spec")))
		}
		return OperatorMatch{
			CR: o,
			Workload: model.BackendWorkload{
				Kind: cr.Kind,
				Name: cr.Name,
				Containers: []model.ContainerInfo{{
					Name: c.containerName, Image: c.image, Primary: true,
					Ports: []model.ContainerPort{}, Env: []model.EnvVar{}, Mounts: []model.Mount{},
				}},
				CustomResource: cr,
			},
		}, true
	}
	return OperatorMatch{}, false
}
