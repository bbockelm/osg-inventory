package livecheck

import (
	"reflect"
	"testing"

	"github.com/djw8605/osg-inventory/internal/model"
)

func TestClassifyPort(t *testing.T) {
	for _, tc := range []struct {
		port int
		name string
		want string
	}{
		{80, "", model.ProbeHTTP},
		{80, "web", model.ProbeHTTP},
		{443, "", model.ProbeHTTPS},
		{443, "webport", model.ProbeHTTPS},
		{8443, "pelican", model.ProbeHTTPS},
		{1094, "pelican-webui", model.ProbeHTTPS},
		{8000, "pelican-cvmfs", model.ProbeHTTP},
		{8000, "prometheus", model.ProbeHTTP},
		{8080, "", model.ProbeHTTP},
		{636, "", model.ProbeTLS},
		{5671, "amqp-tls", model.ProbeTLS},
		{2880, "ucdavs", model.ProbeHTTPS},
		{22, "ssh", model.ProbeTCP},
		{9618, "ospool-htcondor", model.ProbeTCP},
		{9619, "htcondor-ce", model.ProbeTCP},
		{873, "rsync", model.ProbeTCP},
		{5432, "", model.ProbeTCP},
		{50099, "", model.ProbeTCP},
	} {
		if got := ClassifyPort(tc.port, tc.name); got != tc.want {
			t.Errorf("ClassifyPort(%d, %q) = %s, want %s", tc.port, tc.name, got, tc.want)
		}
	}
}

func TestTargetsFor(t *testing.T) {
	ports := func(ps ...model.PortInfo) model.EndpointDetail { return model.EndpointDetail{Ports: ps} }
	for _, tc := range []struct {
		name string
		ep   model.EndpointRecord
		want []Target
	}{
		{"https ingress", model.EndpointRecord{Type: model.TypeHTTP, Address: "https://Web.Example.org"},
			[]Target{{Host: "web.example.org", Port: 443, Probe: model.ProbeHTTPS}}},
		{"http ingress", model.EndpointRecord{Type: model.TypeHTTP, Address: "http://web.example.org"},
			[]Target{{Host: "web.example.org", Port: 80, Probe: model.ProbeHTTP}}},
		{"any host", model.EndpointRecord{Type: model.TypeHTTP, Address: "(any host)"}, nil},
		{"tcp route with SNI", model.EndpointRecord{Type: model.TypeTCP, Address: "my.example.org", Detail: model.EndpointDetail{TLS: true}},
			[]Target{{Host: "my.example.org", Port: 443, Probe: model.ProbeTLS}}},
		{"any SNI", model.EndpointRecord{Type: model.TypeTCP, Address: "(any SNI)"}, nil},
		{"dynamic IP", model.EndpointRecord{Type: model.TypeLoadBalancer, Address: "(dynamic IP)",
			Detail: ports(model.PortInfo{Port: 443, Protocol: "TCP"})}, nil},
		{"load balancer", model.EndpointRecord{Type: model.TypeLoadBalancer, Address: "cm.example.org", Detail: ports(
			model.PortInfo{Port: 9618, Protocol: "TCP", Name: "htcondor"},
			model.PortInfo{Port: 9619, Protocol: "UDP", Name: "htcondor-ce-udp"},
			model.PortInfo{Port: 443, Protocol: "TCP", Name: "https"},
			model.PortInfo{Port: 443, Protocol: "TCP", Name: "dup"},
		)}, []Target{
			{Host: "cm.example.org", Port: 9618, Probe: model.ProbeTCP},
			{Host: "cm.example.org", Port: 443, Probe: model.ProbeHTTPS},
		}},
		{"load balancer IP", model.EndpointRecord{Type: model.TypeLoadBalancer, Address: "128.104.103.155", Detail: ports(
			model.PortInfo{Port: 9619, Protocol: "UDP"})}, []Target{{Host: "128.104.103.155", Probe: model.ProbeDNS}}},
		{"host without ports", model.EndpointRecord{Type: model.TypeHost, Address: "origin.example.org"},
			[]Target{{Host: "origin.example.org", Probe: model.ProbeDNS}}},
		{"unknown host", model.EndpointRecord{Type: model.TypeHost, Address: "(unknown host)",
			Detail: ports(model.PortInfo{Port: 1094, Protocol: "TCP"})}, nil},
	} {
		if got := TargetsFor(&tc.ep); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}
