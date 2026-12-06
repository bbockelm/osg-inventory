// Package livecheck probes what the inventory's endpoints expose on the network: DNS, TCP, TLS
// (version, certificate, whether TLS 1.0/1.1 are still accepted) and HTTP (status, redirect,
// software-identifying headers, HSTS). It only probes addresses the inventory lists, resolves
// them itself and connects only to publicly routable IPs, one probe at a time per host, with a
// global cap on concurrent hosts.
//
// The worker runs it (off unless LIVECHECK_ENABLED is set) and stores the latest result per
// endpoint and host:port; Report reads them back with findings derived at read time.
package livecheck

import (
	"net/netip"
	"strings"

	"github.com/djw8605/osg-inventory/internal/external"
	"github.com/djw8605/osg-inventory/internal/model"
)

// Target is one host:port to probe, and how.
type Target struct {
	Host string
	// Port is 0 for ProbeDNS.
	Port  int
	Probe string
}

// hostLike reports whether an endpoint address names a host (not a placeholder such as
// "(any host)" or "(dynamic IP)").
func hostLike(s string) bool {
	if s == "" || strings.ContainsAny(s, "()* /") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	return strings.Contains(s, ".")
}

// tlsNames are port-name fragments of TLS services that do not speak HTTP.
var tlsNames = []string{"ldaps", "amqps", "amqp-tls", "tls", "ssl", "imaps", "pop3s", "smtps"}

// httpsNames are port-name fragments of HTTPS services. Pelican and XRootD-over-HTTPS ports
// (pelican, pelican-webui, davs) speak HTTPS.
var httpsNames = []string{"https", "pelican", "webui", "davs", "webport"}

// httpNames are port-name fragments of plain-HTTP services.
var httpNames = []string{"http", "www", "web", "prometheus", "metrics", "cvmfs"}

func containsAny(s string, parts []string) bool {
	for _, p := range parts {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// ClassifyPort decides how to probe a TCP port from its number and (Service or container)
// name. Ports whose protocol is not recognizably TLS or HTTP get a plain TCP connect, so that
// no TLS or HTTP is sent to, say, SSH or HTCondor.
func ClassifyPort(port int, name string) string {
	n := strings.ToLower(name)
	switch {
	case port == 80:
		return model.ProbeHTTP
	case strings.Contains(n, "cvmfs"):
		return model.ProbeHTTP
	case containsAny(n, tlsNames):
		return model.ProbeTLS
	case containsAny(n, httpsNames):
		return model.ProbeHTTPS
	case containsAny(n, httpNames):
		return model.ProbeHTTP
	}
	switch port {
	case 443, 8443, 8444, 8445:
		return model.ProbeHTTPS
	case 636, 5671, 993, 995, 465:
		return model.ProbeTLS
	case 8080:
		return model.ProbeHTTP
	}
	return model.ProbeTCP
}

// endpointHost is the host an endpoint is reached at: the host of its address (without the
// http:// or https:// of HTTP endpoints), or "" when the address is a placeholder.
func endpointHost(ep *model.EndpointRecord) string {
	a := ep.Address
	a = strings.TrimPrefix(strings.TrimPrefix(a, "https://"), "http://")
	if !hostLike(a) {
		return ""
	}
	return strings.ToLower(a)
}

// TargetsFor lists what to probe for an endpoint:
//
//   - http (Ingress, IngressRoute): https://host on 443 when the route has TLS, else http://host
//     on 80;
//   - tcp (IngressRouteTCP with HostSNI): a TLS handshake on 443 with that SNI;
//   - loadbalancer and host: each TCP port of the Service or pod, classified by ClassifyPort;
//     a host with no TCP port gets a DNS-only check.
//
// External endpoints (OSG services from Topology and observations) are probed by service: a
// port that speaks HTTPS (a Pelican origin's, cache's or director's URL port, named
// external.PortNameHTTPS) gets TLS and HTTP; every other port (HTCondor-CE 9619, schedd and
// collector 9618, XRootD 1094, Squid 3128, ...) a TCP connect only; an external endpoint with no
// port a DNS-only check.
//
// Endpoints without a concrete address ("(any host)", "(dynamic IP)", "(unknown host)") have
// no targets.
func TargetsFor(ep *model.EndpointRecord) []Target {
	if ep.Origin == model.OriginExternal {
		return externalTargets(ep)
	}
	host := endpointHost(ep)
	if host == "" {
		return nil
	}
	switch ep.Type {
	case model.TypeHTTP:
		if strings.HasPrefix(ep.Address, "https://") {
			return []Target{{Host: host, Port: 443, Probe: model.ProbeHTTPS}}
		}
		return []Target{{Host: host, Port: 80, Probe: model.ProbeHTTP}}
	case model.TypeTCP:
		if ep.Detail.TLS {
			return []Target{{Host: host, Port: 443, Probe: model.ProbeTLS}}
		}
		return []Target{{Host: host, Port: 443, Probe: model.ProbeTCP}}
	case model.TypeLoadBalancer, model.TypeHost:
		var out []Target
		seen := map[int]bool{}
		for _, p := range ep.Detail.Ports {
			if !strings.EqualFold(p.Protocol, "TCP") || p.Port <= 0 || p.Port > 65535 || seen[p.Port] {
				continue
			}
			seen[p.Port] = true
			out = append(out, Target{Host: host, Port: p.Port, Probe: ClassifyPort(p.Port, p.Name)})
		}
		if len(out) == 0 {
			out = []Target{{Host: host, Probe: model.ProbeDNS}}
		}
		return out
	}
	return nil
}

// externalTargets are the targets of an external endpoint (see TargetsFor).
func externalTargets(ep *model.EndpointRecord) []Target {
	if len(ep.Detail.Hosts) == 0 || !hostLike(ep.Detail.Hosts[0]) {
		return nil
	}
	host := strings.ToLower(ep.Detail.Hosts[0])
	var out []Target
	seen := map[int]bool{}
	for _, p := range ep.Detail.Ports {
		if p.Port <= 0 || p.Port > 65535 || seen[p.Port] {
			continue
		}
		seen[p.Port] = true
		probe := model.ProbeTCP
		if p.Name == external.PortNameHTTPS {
			probe = model.ProbeHTTPS
		}
		out = append(out, Target{Host: host, Port: p.Port, Probe: probe})
	}
	if len(out) == 0 {
		out = []Target{{Host: host, Probe: model.ProbeDNS}}
	}
	return out
}
