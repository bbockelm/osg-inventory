package extract

import (
	"regexp"
	"strings"

	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/render"
)

var (
	fqdnRe    = regexp.MustCompile(`(?i)^([a-z0-9-]+\.)+[a-z]{2,}$`)
	hostEnvRe = regexp.MustCompile(`(HOSTNAME|_HOST)$`)
)

// isFQDN reports whether s looks like a fully qualified host name (4 to 253 characters).
func isFQDN(s string) bool {
	return len(s) >= 4 && len(s) <= 253 && fqdnRe.MatchString(s)
}

func mountedSecretNames(podSpec any) map[string]bool {
	names := map[string]bool{}
	for _, v := range manifest.AsSlice(manifest.Path(podSpec, "volumes")) {
		if n := manifest.Path(v, "secret", "secretName"); manifest.Truthy(n) {
			names[manifest.JSString(n)] = true
		}
		for _, s := range manifest.AsSlice(manifest.Path(v, "projected", "sources")) {
			if n := manifest.Path(s, "secret", "name"); manifest.Truthy(n) {
				names[manifest.JSString(n)] = true
			}
		}
	}
	return names
}

// matchingCertificate is the first cert-manager Certificate in scope whose secret the pod mounts
// and that names at least one DNS name.
func matchingCertificate(podSpec any, scope []*manifest.Map) *manifest.Map {
	secrets := mountedSecretNames(podSpec)
	for _, o := range scope {
		if manifest.Str(o.Get("kind")) != "Certificate" {
			continue
		}
		if !strings.HasPrefix(manifest.JSString(o.Get("apiVersion")), "cert-manager.io/") {
			continue
		}
		secret, ok := manifest.Path(o, "spec", "secretName").(string)
		if !ok || !secrets[secret] {
			continue
		}
		if len(manifest.AsSlice(manifest.Path(o, "spec", "dnsNames"))) > 0 {
			return o
		}
	}
	return nil
}

func nodeHostname(podSpec any) any {
	if sel := manifest.Path(podSpec, "nodeSelector", "kubernetes.io/hostname"); manifest.Truthy(sel) {
		return sel
	}
	terms := manifest.Path(podSpec, "affinity", "nodeAffinity", "requiredDuringSchedulingIgnoredDuringExecution", "nodeSelectorTerms")
	for _, t := range manifest.AsSlice(terms) {
		for _, e := range manifest.AsSlice(manifest.Path(t, "matchExpressions")) {
			values := manifest.AsSlice(manifest.Path(e, "values"))
			if manifest.StrictEqual(manifest.Path(e, "key"), "kubernetes.io/hostname") && len(values) > 0 {
				return values[0]
			}
		}
	}
	return nil
}

// HostAddress is where a host-network workload is reached, and how that was inferred.
type HostAddress struct {
	Address string
	Hosts   []string
	// Source is "certificate:<name>", "env:<var>", "nodeSelector" or "none".
	Source string
}

// InferHostAddress guesses the host name of a host-network or host-port workload: the DNS names
// of a Certificate whose secret it mounts, else an FQDN-valued *HOSTNAME or *_HOST environment
// variable, else the node it is pinned to.
func InferHostAddress(podSpec any, scope []*manifest.Map) HostAddress {
	if cert := matchingCertificate(podSpec, scope); cert != nil {
		hosts := stringList(manifest.Path(cert, "spec", "dnsNames"))
		return HostAddress{Address: hosts[0], Hosts: hosts, Source: "certificate:" + render.ObjName(cert)}
	}
	for _, c := range manifest.AsSlice(manifest.Path(podSpec, "containers")) {
		for _, e := range manifest.AsSlice(manifest.Path(c, "env")) {
			name := manifest.JSString(manifest.Path(e, "name"))
			if v, ok := manifest.Path(e, "value").(string); ok && hostEnvRe.MatchString(name) && isFQDN(v) {
				return HostAddress{Address: v, Hosts: []string{v}, Source: "env:" + name}
			}
		}
	}
	if node := nodeHostname(podSpec); node != nil && isFQDN(manifest.JSString(node)) {
		n := manifest.JSString(node)
		return HostAddress{Address: n, Hosts: []string{n}, Source: "nodeSelector"}
	}
	return HostAddress{Address: "(unknown host)", Hosts: []string{}, Source: "none"}
}

// hostPorts lists the ports a pod exposes on its node, and the container port of the first one.
func hostPorts(podSpec *manifest.Map) ([]model.PortInfo, any) {
	ports := []model.PortInfo{}
	var primaryPort any
	seen := map[string]bool{}
	hostNetwork := manifest.Truthy(podSpec.Get("hostNetwork"))
	for _, c := range manifest.AsSlice(podSpec.Get("containers")) {
		for _, p := range manifest.AsSlice(manifest.Path(c, "ports")) {
			pm := manifest.AsMap(p)
			var exposed float64
			switch {
			case hostNetwork:
				exposed = num(pm, "containerPort")
			case pm.Has("hostPort"):
				exposed = num(pm, "hostPort")
			default:
				continue
			}
			if exposed != exposed { // NaN
				continue
			}
			if primaryPort == nil {
				primaryPort = num(pm, "containerPort")
			}
			protocol := "TCP"
			if v := pm.Get("protocol"); v != nil {
				protocol = manifest.JSString(v)
			}
			k := manifest.JSString(exposed) + "/" + protocol
			if seen[k] {
				continue
			}
			seen[k] = true
			info := model.PortInfo{Port: jsInt(exposed), Protocol: protocol}
			if v := pm.Get("name"); manifest.Truthy(v) {
				info.Name = manifest.JSString(v)
			}
			ports = append(ports, info)
		}
	}
	return ports, primaryPort
}

func usesHostPort(podSpec *manifest.Map) bool {
	for _, c := range manifest.AsSlice(podSpec.Get("containers")) {
		for _, p := range manifest.AsSlice(manifest.Path(c, "ports")) {
			if manifest.AsMap(p).Has("hostPort") {
				return true
			}
		}
	}
	return false
}

// Scopes groups objects by "cluster|namespace", the scope Services and workloads resolve in.
func Scopes(objects []render.Located) map[string][]*manifest.Map {
	out := map[string][]*manifest.Map{}
	for _, l := range objects {
		k := l.Cluster + "|" + l.Namespace
		out[k] = append(out[k], l.Obj)
	}
	return out
}

// HostEndpoints lists workloads on the host network or with host ports as endpoints
// (without notes, which the caller adds).
func HostEndpoints(objects []render.Located) []model.EndpointRecord {
	sc := Scopes(objects)
	var out []model.EndpointRecord
	seen := map[string]bool{}
	for _, l := range objects {
		w := l.Obj
		kind := manifest.Str(w.Get("kind"))
		if !workloadKinds[kind] {
			continue
		}
		podSpec := manifest.AsMap(manifest.Path(w, "spec", "template", "spec"))
		if podSpec == nil {
			continue
		}
		if !manifest.Truthy(podSpec.Get("hostNetwork")) && !usesHostPort(podSpec) {
			continue
		}
		key := l.Cluster + "/" + l.Namespace + "/" + kind + "/" + render.ObjName(w)
		if seen[key] {
			continue
		}
		seen[key] = true

		scope := sc[l.Cluster+"|"+l.Namespace]
		addr := InferHostAddress(podSpec, scope)
		ports, primaryPort := hostPorts(podSpec)
		containers := ContainerInfos(podSpec, scope, primaryPort)
		cert := matchingCertificate(podSpec, scope)
		hashed := []any{w, nil}
		if cert != nil {
			hashed[1] = cert
		}
		for _, cm := range MountedConfigMaps(podSpec, scope) {
			hashed = append(hashed, cm)
		}
		chain := l.RootChain
		if chain == nil {
			chain = []string{l.RootPath}
		}
		rec := model.EndpointRecord{
			Key: key, Cluster: l.Cluster, Namespace: l.Namespace, SourceKind: kind, SourceName: render.ObjName(w),
			SourcePath: l.RootPath, Type: model.TypeHost, Address: addr.Address, AddressSource: addr.Source,
			Detail:      model.EndpointDetail{Hosts: addr.Hosts, Paths: []string{}, Ports: ports, TLS: false},
			Backend:     model.Backend{Services: []model.ServiceRef{}, Workloads: []model.BackendWorkload{{Kind: kind, Name: render.ObjName(w), Containers: containers}}},
			ContextHash: manifest.StableHash(hashed),
			RootChain:   chain,
		}
		for _, c := range containers {
			if c.Primary {
				rec.PrimaryImage = c.Image
				break
			}
		}
		out = append(out, rec)
	}
	return out
}
