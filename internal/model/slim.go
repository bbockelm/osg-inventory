package model

// SlimEndpoint returns what a browser (or an MCP client) receives for an endpoint: everything the
// table and the detail view show, without environment values, mounted ConfigMap contents or
// custom resource specs. Those stay server-side and only feed the scanner. ep is not modified.
func SlimEndpoint(ep EndpointView) EndpointView {
	out := ep
	if ep.Backend.Workloads != nil {
		out.Backend.Workloads = make([]BackendWorkload, len(ep.Backend.Workloads))
	}
	for i, w := range ep.Backend.Workloads {
		sw := w
		if w.CustomResource != nil {
			cr := *w.CustomResource
			cr.Spec = nil
			sw.CustomResource = &cr
		}
		if w.Containers != nil {
			sw.Containers = make([]ContainerInfo, len(w.Containers))
		}
		for j, c := range w.Containers {
			sc := c
			sc.Env = []EnvVar{}
			if c.Mounts != nil {
				sc.Mounts = make([]Mount, len(c.Mounts))
			}
			for k, m := range c.Mounts {
				sc.Mounts[k] = Mount{MountPath: m.MountPath, ConfigMap: m.ConfigMap, Secret: m.Secret}
			}
			sw.Containers[j] = sc
		}
		out.Backend.Workloads[i] = sw
	}
	return out
}
