package extract

import (
	"math"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/render"
)

// Truncated marks a value cut short.
const Truncated = "…[truncated]"

const (
	envCap          = 512
	cmFileCap       = 4096
	cmContainerCap  = 16384
	podNameLabel    = "statefulset.kubernetes.io/pod-name"
	notFoundPortRef = "*"
)

var workloadKinds = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true}

// jsInt converts a JavaScript number to an int for the stored types (NaN and infinities become
// 0).
func jsInt(f float64) int {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0
	}
	return int(f)
}

// num is Number(m[key]): NaN when the key is missing.
func num(m *manifest.Map, key string) float64 {
	if !m.Has(key) {
		return math.NaN()
	}
	return manifest.ToNumber(m.Get(key))
}

// utf16Len is the length of s in UTF-16 code units (JavaScript's String.prototype.length).
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// Truncate cuts s to limit UTF-16 code units and appends Truncated when it is longer.
func Truncate(s string, limit int) string {
	if utf16Len(s) <= limit {
		return s
	}
	u := utf16.Encode([]rune(s))
	return string(utf16.Decode(u[:limit])) + Truncated
}

// tmpl is how a property reads inside a JavaScript template literal: "undefined" when missing.
func tmpl(m *manifest.Map, key string) string {
	if !m.Has(key) {
		return "undefined"
	}
	return manifest.JSString(m.Get(key))
}

func envEntry(e *manifest.Map) model.EnvVar {
	name := manifest.JSString(e.Get("name"))
	if e.Has("value") {
		v := Truncate(manifest.JSString(e.Get("value")), envCap)
		return model.EnvVar{Name: name, Value: &v}
	}
	vf := manifest.AsMap(e.Get("valueFrom"))
	switch {
	case manifest.Truthy(vf.Get("secretKeyRef")):
		r := manifest.AsMap(vf.Get("secretKeyRef"))
		return model.EnvVar{Name: name, From: "secret:" + tmpl(r, "name") + "/" + tmpl(r, "key")}
	case manifest.Truthy(vf.Get("configMapKeyRef")):
		r := manifest.AsMap(vf.Get("configMapKeyRef"))
		return model.EnvVar{Name: name, From: "configMap:" + tmpl(r, "name") + "/" + tmpl(r, "key")}
	case manifest.Truthy(vf.Get("fieldRef")):
		return model.EnvVar{Name: name, From: "field:" + tmpl(manifest.AsMap(vf.Get("fieldRef")), "fieldPath")}
	case manifest.Truthy(vf.Get("resourceFieldRef")):
		return model.EnvVar{Name: name, From: "resource:" + tmpl(manifest.AsMap(vf.Get("resourceFieldRef")), "resource")}
	}
	return model.EnvVar{Name: name}
}

func findConfigMap(scope []*manifest.Map, name any) *manifest.Map {
	for _, o := range scope {
		if manifest.Str(o.Get("kind")) == "ConfigMap" && manifest.StrictEqual(manifest.Path(o, "metadata", "name"), name) {
			return o
		}
	}
	return nil
}

// budget is how much ConfigMap content a container may still capture. It is a JavaScript
// number: a non-string ConfigMap value makes it NaN, which lifts the limit.
type budget struct{ left float64 }

func jsMin(a, b float64) float64 {
	if math.IsNaN(a) || math.IsNaN(b) {
		return math.NaN()
	}
	return math.Min(a, b)
}

func configMapData(cm *manifest.Map, items []any, b *budget) map[string]string {
	data := manifest.AsMap(cm.Get("data"))
	var keys []string
	if len(items) > 0 {
		for _, it := range items {
			keys = append(keys, tmpl(manifest.AsMap(it), "key"))
		}
	} else {
		keys = data.Keys()
	}
	out := map[string]string{}
	for _, k := range keys {
		if b.left <= 0 {
			break
		}
		if !data.Has(k) {
			continue
		}
		v := data.Get(k)
		limit := jsMin(cmFileCap, b.left)
		s, isString := v.(string)
		if !isString {
			// A non-string has no length: it is kept whole and the budget becomes NaN.
			out[k] = manifest.JSString(v)
			b.left = math.NaN()
			continue
		}
		if math.IsNaN(limit) {
			out[k] = s
			continue
		}
		out[k] = Truncate(s, int(limit))
		b.left -= math.Min(float64(utf16Len(s)), limit)
	}
	return out
}

func mountFromConfigMap(mountPath string, cmRef *manifest.Map, scope []*manifest.Map, b *budget) model.Mount {
	m := model.Mount{MountPath: mountPath, ConfigMap: manifest.JSString(cmRef.Get("name"))}
	if cm := findConfigMap(scope, cmRef.Get("name")); cm != nil {
		m.ConfigMapData = configMapData(cm, manifest.AsSlice(cmRef.Get("items")), b)
	}
	return m
}

func mountsFor(c, podSpec *manifest.Map, scope []*manifest.Map) []model.Mount {
	volumes := map[string]*manifest.Map{}
	for _, v := range manifest.AsSlice(podSpec.Get("volumes")) {
		vm := manifest.AsMap(v)
		volumes[manifest.JSString(vm.Get("name"))] = vm
	}
	b := &budget{left: cmContainerCap}
	out := []model.Mount{}
	for _, item := range manifest.AsSlice(c.Get("volumeMounts")) {
		vm := manifest.AsMap(item)
		vol, ok := volumes[manifest.JSString(vm.Get("name"))]
		if !ok || vol == nil {
			continue
		}
		mountPath := manifest.JSString(vm.Get("mountPath"))
		switch {
		case manifest.Truthy(manifest.Path(vol, "configMap", "name")):
			out = append(out, mountFromConfigMap(mountPath, manifest.AsMap(vol.Get("configMap")), scope, b))
		case manifest.Truthy(manifest.Path(vol, "secret", "secretName")):
			out = append(out, model.Mount{MountPath: mountPath, Secret: manifest.JSString(manifest.Path(vol, "secret", "secretName"))})
		case manifest.Truthy(manifest.Path(vol, "projected", "sources")):
			for _, src := range manifest.AsSlice(manifest.Path(vol, "projected", "sources")) {
				switch {
				case manifest.Truthy(manifest.Path(src, "configMap", "name")):
					out = append(out, mountFromConfigMap(mountPath, manifest.AsMap(manifest.Path(src, "configMap")), scope, b))
				case manifest.Truthy(manifest.Path(src, "secret", "name")):
					out = append(out, model.Mount{MountPath: mountPath, Secret: manifest.JSString(manifest.Path(src, "secret", "name"))})
				}
			}
		}
	}
	return out
}

// ownsPort reports whether container c declares port: by containerPort when port is a number,
// by port name otherwise.
func ownsPort(c *manifest.Map, port any) bool {
	_, numeric := port.(float64)
	for _, p := range manifest.AsSlice(c.Get("ports")) {
		pm := manifest.AsMap(p)
		if numeric && manifest.StrictEqual(pm.Get("containerPort"), port) ||
			!numeric && manifest.StrictEqual(pm.Get("name"), port) {
			return true
		}
	}
	return false
}

func containerPorts(c *manifest.Map) []model.ContainerPort {
	out := []model.ContainerPort{}
	for _, p := range manifest.AsSlice(c.Get("ports")) {
		pm := manifest.AsMap(p)
		cp := model.ContainerPort{ContainerPort: jsInt(num(pm, "containerPort"))}
		if v := pm.Get("name"); manifest.Truthy(v) {
			cp.Name = manifest.JSString(v)
		}
		if pm.Has("hostPort") {
			hp := jsInt(num(pm, "hostPort"))
			cp.HostPort = &hp
		}
		if v := pm.Get("protocol"); manifest.Truthy(v) {
			cp.Protocol = manifest.JSString(v)
		}
		out = append(out, cp)
	}
	return out
}

// stringList is a list's elements as strings, or nil when v is not a list.
func stringList(v any) []string {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, len(list))
	for i, x := range list {
		out[i] = manifest.JSString(x)
	}
	return out
}

// ContainerInfos describes the containers of a pod spec. The primary container is the one
// declaring primaryPort (a number or a port name; nil for none), else the first.
func ContainerInfos(podSpec any, scope []*manifest.Map, primaryPort any) []model.ContainerInfo {
	ps := manifest.AsMap(podSpec)
	containers := manifest.AsSlice(ps.Get("containers"))
	primaryIdx := -1
	if primaryPort != nil {
		for i, c := range containers {
			if ownsPort(manifest.AsMap(c), primaryPort) {
				primaryIdx = i
				break
			}
		}
	}
	if primaryIdx < 0 {
		primaryIdx = 0
	}
	out := make([]model.ContainerInfo, 0, len(containers))
	for i, item := range containers {
		c := manifest.AsMap(item)
		info := model.ContainerInfo{
			Name:    manifest.JSString(c.Get("name")),
			Primary: i == primaryIdx,
			Ports:   containerPorts(c),
			Env:     []model.EnvVar{},
			Mounts:  mountsFor(c, ps, scope),
		}
		if v := c.Get("image"); v != nil {
			info.Image = manifest.JSString(v)
		}
		for _, e := range manifest.AsSlice(c.Get("env")) {
			info.Env = append(info.Env, envEntry(manifest.AsMap(e)))
		}
		for _, item := range manifest.AsSlice(c.Get("envFrom")) {
			ef := manifest.AsMap(item)
			from := "configMap:" + tmpl(manifest.AsMap(ef.Get("configMapRef")), "name")
			if manifest.Truthy(ef.Get("secretRef")) {
				from = "secret:" + tmpl(manifest.AsMap(ef.Get("secretRef")), "name")
			}
			info.Env = append(info.Env, model.EnvVar{Name: "*", From: from})
		}
		if manifest.Truthy(c.Get("command")) {
			info.Command = stringList(c.Get("command"))
		}
		if manifest.Truthy(c.Get("args")) {
			info.Args = stringList(c.Get("args"))
		}
		out = append(out, info)
	}
	return out
}

func labelsMatch(selector *manifest.Map, labels *manifest.Map, skip string) bool {
	for _, k := range selector.Keys() {
		if k == skip {
			continue
		}
		if !manifest.StrictEqual(labels.Get(k), selector.Get(k)) {
			return false
		}
	}
	return true
}

var digitsRe = regexp.MustCompile(`^\d+$`)

// workloadMatches matches a Service selector against a workload's pod template, understanding
// the per-pod label StatefulSets add at runtime.
func workloadMatches(selector *manifest.Map, w *manifest.Map) bool {
	labels := manifest.AsMap(manifest.Path(w, "spec", "template", "metadata", "labels"))
	if selector.Has(podNameLabel) {
		podName := manifest.JSString(selector.Get(podNameLabel))
		prefix := render.ObjName(w) + "-"
		if manifest.Str(w.Get("kind")) != "StatefulSet" || !strings.HasPrefix(podName, prefix) ||
			!digitsRe.MatchString(podName[len(prefix):]) {
			return false
		}
		return labelsMatch(selector, labels, podNameLabel)
	}
	return labelsMatch(selector, labels, "")
}

// MountedConfigMaps returns the ConfigMaps in scope a pod spec mounts (directly or projected).
func MountedConfigMaps(podSpec any, scope []*manifest.Map) []*manifest.Map {
	var names []any
	seen := map[string]bool{}
	add := func(v any) {
		if !manifest.Truthy(v) {
			return
		}
		k := manifest.JSString(v)
		if !seen[k] {
			seen[k] = true
			names = append(names, v)
		}
	}
	for _, v := range manifest.AsSlice(manifest.Path(podSpec, "volumes")) {
		add(manifest.Path(v, "configMap", "name"))
		for _, s := range manifest.AsSlice(manifest.Path(v, "projected", "sources")) {
			add(manifest.Path(s, "configMap", "name"))
		}
	}
	var out []*manifest.Map
	for _, n := range names {
		if cm := findConfigMap(scope, n); cm != nil {
			out = append(out, cm)
		}
	}
	return out
}

// related collects the objects an endpoint depends on, each once, in the order found.
type related struct{ objs []*manifest.Map }

func (r *related) add(o *manifest.Map) {
	for _, x := range r.objs {
		if x == o {
			return
		}
	}
	r.objs = append(r.objs, o)
}

// servicePort finds the Service port a reference names ("*" or no match: the first port).
func servicePort(ports []any, ref model.PortRef) *manifest.Map {
	if len(ports) == 0 {
		return nil
	}
	if !ref.Named || ref.Name != notFoundPortRef {
		for _, p := range ports {
			pm := manifest.AsMap(p)
			if !ref.Named && manifest.StrictEqual(pm.Get("port"), float64(ref.Number)) ||
				ref.Named && manifest.StrictEqual(pm.Get("name"), ref.Name) {
				return pm
			}
		}
	}
	return manifest.AsMap(ports[0])
}

// ResolveBackend finds the workloads behind Service references within one cluster/namespace
// scope, and the objects (Services, workloads, mounted ConfigMaps, operator resources) the
// endpoint's context hash covers.
func ResolveBackend(refs []model.ServiceRef, scope []*manifest.Map) (model.Backend, []*manifest.Map) {
	workloads := []model.BackendWorkload{}
	rel := &related{}
	var reasons []string
	seenWorkloads := map[string]bool{}

	for _, ref := range refs {
		var svc *manifest.Map
		for _, o := range scope {
			if manifest.Str(o.Get("kind")) == "Service" && manifest.StrictEqual(manifest.Path(o, "metadata", "name"), ref.Name) {
				svc = o
				break
			}
		}
		if svc == nil {
			if op, ok := MatchOperator(ref.Name, scope); ok {
				rel.add(op.CR)
				k := op.Workload.Kind + "/" + op.Workload.Name + "/" + op.Workload.Containers[0].Name
				if !seenWorkloads[k] {
					seenWorkloads[k] = true
					workloads = append(workloads, op.Workload)
				}
			} else {
				reasons = append(reasons, "service "+ref.Name+" not found")
			}
			continue
		}
		rel.add(svc)
		selector := manifest.AsMap(manifest.Path(svc, "spec", "selector"))
		if selector.Len() == 0 {
			reasons = append(reasons, "service "+ref.Name+" has no selector")
			continue
		}
		var targetPort any
		if sp := servicePort(manifest.AsSlice(manifest.Path(svc, "spec", "ports")), ref.Port); sp != nil {
			targetPort = sp.Get("targetPort")
			if targetPort == nil {
				targetPort = sp.Get("port")
			}
		}
		var matches []*manifest.Map
		for _, o := range scope {
			if workloadKinds[manifest.Str(o.Get("kind"))] && workloadMatches(selector, o) {
				matches = append(matches, o)
			}
		}
		if len(matches) == 0 {
			reasons = append(reasons, "no workload matches the selector of service "+ref.Name)
			continue
		}
		for _, w := range matches {
			k := manifest.Str(w.Get("kind")) + "/" + render.ObjName(w)
			if seenWorkloads[k] {
				continue
			}
			seenWorkloads[k] = true
			rel.add(w)
			podSpec := manifest.Path(w, "spec", "template", "spec")
			for _, cm := range MountedConfigMaps(podSpec, scope) {
				rel.add(cm)
			}
			workloads = append(workloads, model.BackendWorkload{
				Kind: manifest.Str(w.Get("kind")), Name: render.ObjName(w), Containers: ContainerInfos(podSpec, scope, targetPort),
			})
		}
	}

	backend := model.Backend{Services: refs, Workloads: workloads}
	if len(workloads) == 0 {
		backend.Unresolved = strings.Join(reasons, "; ")
		if backend.Unresolved == "" {
			backend.Unresolved = "no backend services"
		}
	}
	return backend, rel.objs
}
