// Package extract derives the inventory's endpoints from rendered manifests: what is reachable
// from outside (Ingresses, Traefik routes, LoadBalancer Services, host-network and host-port
// workloads), and the workloads and containers serving each.
package extract

import (
	"regexp"
	"strings"

	"github.com/djw8605/osg-inventory/internal/jscompat"
	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/render"
)

// Exposure is one externally reachable address an object creates, with the Services it routes
// to.
type Exposure struct {
	Key         string
	Cluster     string
	Namespace   string
	SourceKind  string
	SourceName  string
	SourcePath  string
	Type        model.EndpointType
	Address     string
	Detail      model.EndpointDetail
	ServiceRefs []model.ServiceRef
	// Source is the object that creates the exposure.
	Source    *manifest.Map
	RootChain []string
}

var traefikGroups = []string{"traefik.io/", "traefik.containo.us/"}

func isTraefik(o *manifest.Map) bool {
	api := manifest.JSString(o.Get("apiVersion"))
	for _, g := range traefikGroups {
		if strings.HasPrefix(api, g) {
			return true
		}
	}
	return false
}

var quotedArgRe = regexp.MustCompile("[`\"']([^`\"']*)[`\"']")

func quotedArgs(argList string) []string {
	var out []string
	for _, m := range quotedArgRe.FindAllStringSubmatch(argList, -1) {
		out = append(out, m[1])
	}
	return out
}

// TraefikRule is what a Traefik router rule matches.
type TraefikRule struct {
	Hosts []string
	SNI   []string
	Paths []string
}

var ruleFuncRes = map[string]*regexp.Regexp{}

func init() {
	for _, fn := range []string{"Host", "HostSNI", "PathPrefix", "Path"} {
		ruleFuncRes[fn] = regexp.MustCompile(`\b` + fn + `\(([^)]*)\)`)
	}
}

func grabRuleArgs(rule, fn string) []string {
	var out []string
	for _, m := range ruleFuncRes[fn].FindAllStringSubmatch(rule, -1) {
		out = append(out, quotedArgs(m[1])...)
	}
	return out
}

// ParseTraefikRule extracts the hosts (Host), SNI names (HostSNI) and paths (PathPrefix, Path)
// of a Traefik router rule.
func ParseTraefikRule(rule string) TraefikRule {
	return TraefikRule{
		Hosts: grabRuleArgs(rule, "Host"),
		SNI:   grabRuleArgs(rule, "HostSNI"),
		Paths: append(grabRuleArgs(rule, "PathPrefix"), grabRuleArgs(rule, "Path")...),
	}
}

func uniq(xs []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// portRef converts a manifest port (number or name) to a PortRef.
func portRef(v any) model.PortRef {
	if f, ok := v.(float64); ok {
		return model.PortNumber(int(f))
	}
	return model.PortName(manifest.JSString(v))
}

// serviceRef reads an Ingress backend's service reference.
func serviceRef(backend any) (model.ServiceRef, bool) {
	svc := manifest.AsMap(manifest.Path(backend, "service"))
	if !manifest.Truthy(svc.Get("name")) {
		return model.ServiceRef{}, false
	}
	port := manifest.Path(svc, "port", "number")
	if port == nil {
		port = manifest.Path(svc, "port", "name")
	}
	if port == nil {
		port = "*"
	}
	return model.ServiceRef{Name: manifest.JSString(svc.Get("name")), Port: portRef(port)}, true
}

func uniqRefs(refs []model.ServiceRef) []model.ServiceRef {
	out := []model.ServiceRef{}
	seen := map[string]bool{}
	for _, r := range refs {
		k := r.Name + "|" + r.Port.String()
		if !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out
}

func base(l render.Located, sourceKind string) Exposure {
	chain := l.RootChain
	if chain == nil {
		chain = []string{l.RootPath}
	}
	return Exposure{
		Cluster: l.Cluster, Namespace: l.Namespace, SourceKind: sourceKind, SourceName: render.ObjName(l.Obj),
		SourcePath: l.RootPath, Source: l.Obj, RootChain: chain,
	}
}

// hostRoutes collects paths and service references per host, keeping the order hosts first
// appear in.
type hostRoutes struct {
	order []string
	by    map[string]*routeSet
}

type routeSet struct {
	paths []string
	refs  []model.ServiceRef
}

func newHostRoutes() *hostRoutes { return &hostRoutes{by: map[string]*routeSet{}} }

func (h *hostRoutes) get(host string) *routeSet {
	if e, ok := h.by[host]; ok {
		return e
	}
	e := &routeSet{}
	h.by[host] = e
	h.order = append(h.order, host)
	return e
}

func detail(host string, paths []string, tls bool) model.EndpointDetail {
	hosts := []string{}
	if host != "*" {
		hosts = []string{host}
	}
	return model.EndpointDetail{Hosts: hosts, Paths: uniq(paths), Ports: []model.PortInfo{}, TLS: tls}
}

func fromIngress(l render.Located) []Exposure {
	spec := manifest.AsMap(l.Obj.Get("spec"))
	tlsHosts := map[string]bool{}
	for _, t := range manifest.AsSlice(spec.Get("tls")) {
		for _, h := range manifest.AsSlice(manifest.Path(t, "hosts")) {
			tlsHosts[manifest.JSString(h)] = true
		}
	}
	routes := newHostRoutes()
	for _, rule := range manifest.AsSlice(spec.Get("rules")) {
		host := "*"
		if h := manifest.Path(rule, "host"); h != nil {
			host = manifest.JSString(h)
		}
		entry := routes.get(host)
		for _, p := range manifest.AsSlice(manifest.Path(rule, "http", "paths")) {
			if path := manifest.Path(p, "path"); manifest.Truthy(path) {
				entry.paths = append(entry.paths, manifest.JSString(path))
			}
			if ref, ok := serviceRef(manifest.Path(p, "backend")); ok {
				entry.refs = append(entry.refs, ref)
			}
		}
	}
	def, hasDef := serviceRef(spec.Get("defaultBackend"))
	if len(routes.order) == 0 && hasDef {
		routes.get("*")
	}
	var out []Exposure
	for _, host := range routes.order {
		e := routes.by[host]
		refs := e.refs
		if hasDef {
			refs = append(append([]model.ServiceRef(nil), refs...), def)
		}
		tls := tlsHosts[host]
		ex := base(l, "Ingress")
		ex.Key = l.Cluster + "/" + l.Namespace + "/Ingress/" + render.ObjName(l.Obj) + "/" + host
		ex.Type = model.TypeHTTP
		switch {
		case host == "*":
			ex.Address = "(any host)"
		case tls:
			ex.Address = "https://" + host
		default:
			ex.Address = "http://" + host
		}
		ex.Detail = detail(host, e.paths, tls)
		ex.ServiceRefs = uniqRefs(refs)
		out = append(out, ex)
	}
	return out
}

func fromTraefik(l render.Located) []Exposure {
	kind := manifest.Str(l.Obj.Get("kind"))
	tcp := kind == "IngressRouteTCP"
	spec := manifest.AsMap(l.Obj.Get("spec"))
	tls := manifest.Truthy(spec.Get("tls"))
	routes := newHostRoutes()
	for _, route := range manifest.AsSlice(spec.Get("routes")) {
		match := manifest.Path(route, "match")
		if match == nil {
			match = ""
		}
		parsed := ParseTraefikRule(manifest.JSString(match))
		hosts := parsed.Hosts
		if tcp {
			hosts = parsed.SNI
		}
		var refs []model.ServiceRef
		for _, s := range manifest.AsSlice(manifest.Path(route, "services")) {
			sm := manifest.AsMap(s)
			if !manifest.Truthy(sm.Get("name")) || (sm.Has("kind") && !manifest.StrictEqual(sm.Get("kind"), "Service")) {
				continue
			}
			port := sm.Get("port")
			if port == nil {
				port = "*"
			}
			refs = append(refs, model.ServiceRef{Name: manifest.JSString(sm.Get("name")), Port: portRef(port)})
		}
		if len(hosts) == 0 {
			hosts = []string{"*"}
		}
		for _, h := range hosts {
			entry := routes.get(h)
			entry.paths = append(entry.paths, parsed.Paths...)
			entry.refs = append(entry.refs, refs...)
		}
	}
	var out []Exposure
	for _, host := range routes.order {
		e := routes.by[host]
		var address string
		switch {
		case host == "*" && tcp:
			address = "(any SNI)"
		case host == "*":
			address = "(any host)"
		case tcp:
			address = host
		case tls:
			address = "https://" + host
		default:
			address = "http://" + host
		}
		ex := base(l, kind)
		ex.Key = l.Cluster + "/" + l.Namespace + "/" + kind + "/" + render.ObjName(l.Obj) + "/" + host
		ex.Type = model.TypeHTTP
		if tcp {
			ex.Type = model.TypeTCP
		}
		ex.Address = address
		ex.Detail = detail(host, e.paths, tls)
		ex.ServiceRefs = uniqRefs(e.refs)
		out = append(out, ex)
	}
	return out
}

func splitList(v any) []string {
	s := ""
	if v != nil {
		s = manifest.JSString(v)
	}
	out := []string{}
	for _, x := range strings.Split(s, ",") {
		if x = jscompat.Trim(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func fromLoadBalancer(l render.Located) []Exposure {
	ann := manifest.AsMap(manifest.Path(l.Obj, "metadata", "annotations"))
	spec := manifest.AsMap(l.Obj.Get("spec"))
	hosts := splitList(ann.Get("external-dns.alpha.kubernetes.io/hostname"))
	if len(hosts) == 0 {
		ips := ann.Get("metallb.universe.tf/loadBalancerIPs")
		if ips == nil {
			ips = ann.Get("metallb.io/loadBalancerIPs")
		}
		hosts = splitList(ips)
	}
	if len(hosts) == 0 && manifest.Truthy(spec.Get("loadBalancerIP")) {
		hosts = []string{manifest.JSString(spec.Get("loadBalancerIP"))}
	}
	ports := []model.PortInfo{}
	for _, p := range manifest.AsSlice(spec.Get("ports")) {
		pm := manifest.AsMap(p)
		info := model.PortInfo{Port: jsInt(num(pm, "port")), Protocol: "TCP"}
		if v := pm.Get("protocol"); v != nil {
			info.Protocol = manifest.JSString(v)
		}
		if v := pm.Get("name"); manifest.Truthy(v) {
			info.Name = manifest.JSString(v)
		}
		ports = append(ports, info)
	}
	address := "(dynamic IP)"
	if len(hosts) > 0 {
		address = hosts[0]
	}
	ex := base(l, "Service")
	name := render.ObjName(l.Obj)
	ex.Key = l.Cluster + "/" + l.Namespace + "/Service/" + name
	ex.Type = model.TypeLoadBalancer
	ex.Address = address
	ex.Detail = model.EndpointDetail{Hosts: hosts, Paths: []string{}, Ports: ports, TLS: false}
	ex.ServiceRefs = []model.ServiceRef{{Name: name, Port: model.PortName("*")}}
	return []Exposure{ex}
}

// Exposures lists the exposures of all objects; the first occurrence of a key wins.
func Exposures(objects []render.Located) []Exposure {
	var out []Exposure
	seen := map[string]bool{}
	for _, l := range objects {
		o := l.Obj
		kind := manifest.Str(o.Get("kind"))
		var ex []Exposure
		switch {
		case kind == "Ingress" && strings.HasPrefix(manifest.JSString(o.Get("apiVersion")), "networking.k8s.io/"):
			ex = fromIngress(l)
		case (kind == "IngressRoute" || kind == "IngressRouteTCP") && isTraefik(o):
			ex = fromTraefik(l)
		case kind == "Service" && manifest.StrictEqual(o.Get("apiVersion"), "v1") &&
			manifest.StrictEqual(manifest.Path(o, "spec", "type"), "LoadBalancer"):
			ex = fromLoadBalancer(l)
		}
		for _, e := range ex {
			if seen[e.Key] {
				continue
			}
			seen[e.Key] = true
			out = append(out, e)
		}
	}
	return out
}
