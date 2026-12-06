package config

import (
	"strings"
	"time"
)

// TopologyConfig is set unless TOPOLOGY_ENABLED is false: the worker keeps a copy of OSG
// Topology (the public opensciencegrid/topology repository) in the database.
type TopologyConfig struct {
	RepoURL string
	Branch  string
	// RepoPath is an existing checkout to read instead of cloning (local development).
	RepoPath string
	Interval time.Duration
}

func loadTopology(getenv Getenv) (*TopologyConfig, error) {
	switch v := strings.ToLower(strings.TrimSpace(getenv("TOPOLOGY_ENABLED"))); v {
	case "", "true", "1", "yes", "on":
	case "false", "0", "no", "off":
		return nil, nil
	default:
		return nil, errorf("TOPOLOGY_ENABLED must be true or false, not %q", v)
	}
	interval, err := durationVar(getenv, "TOPOLOGY_INTERVAL", "1h")
	if err != nil {
		return nil, err
	}
	return &TopologyConfig{
		RepoURL:  strings.TrimSpace(orDefault(opt(getenv, "TOPOLOGY_REPO_URL"), "https://github.com/opensciencegrid/topology.git")),
		Branch:   strings.TrimSpace(orDefault(opt(getenv, "TOPOLOGY_BRANCH"), "master")),
		RepoPath: strings.TrimSpace(opt(getenv, "TOPOLOGY_REPO_PATH")),
		Interval: interval,
	}, nil
}
