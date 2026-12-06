package config

import (
	"testing"
	"time"
)

func TestLoadTopologyEnv(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want *TopologyConfig
		err  bool
	}{
		{"off", map[string]string{"TOPOLOGY_ENABLED": "false"}, nil, false},
		{"off upper", map[string]string{"TOPOLOGY_ENABLED": " OFF "}, nil, false},
		{"overrides", map[string]string{
			"TOPOLOGY_ENABLED": "true", "TOPOLOGY_INTERVAL": "15m", "TOPOLOGY_REPO_URL": "https://example.org/t.git",
			"TOPOLOGY_BRANCH": "main", "TOPOLOGY_REPO_PATH": "/src/topology",
		}, &TopologyConfig{RepoURL: "https://example.org/t.git", Branch: "main", RepoPath: "/src/topology", Interval: 15 * time.Minute}, false},
		{"bad flag", map[string]string{"TOPOLOGY_ENABLED": "maybe"}, nil, true},
		{"bad interval", map[string]string{"TOPOLOGY_INTERVAL": "often"}, nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.env["INVENTORY_CONFIG"] = "/c.yaml"
			e, err := LoadWorkerEnv(MapEnv(c.env))
			if c.err {
				if err == nil || !IsConfigError(err) {
					t.Fatalf("error = %v, want a config error", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if (e.Topology == nil) != (c.want == nil) || (c.want != nil && *e.Topology != *c.want) {
				t.Errorf("topology = %+v, want %+v", e.Topology, c.want)
			}
		})
	}
}
