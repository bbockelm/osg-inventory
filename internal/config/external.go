package config

import (
	"strings"
	"time"
)

// ExternalConfig is set unless EXTERNAL_ENABLED is false: the worker lists the OSG services in
// the stored Topology copy and observations as external endpoints.
type ExternalConfig struct {
	// Interval is how often the worker checks whether Topology or the observations changed.
	Interval time.Duration
}

func loadExternal(getenv Getenv) (*ExternalConfig, error) {
	switch v := strings.ToLower(strings.TrimSpace(getenv("EXTERNAL_ENABLED"))); v {
	case "", "true", "1", "yes", "on":
	case "false", "0", "no", "off":
		return nil, nil
	default:
		return nil, errorf("EXTERNAL_ENABLED must be true or false, not %q", v)
	}
	interval, err := durationVar(getenv, "EXTERNAL_INTERVAL", "5m")
	if err != nil {
		return nil, err
	}
	return &ExternalConfig{Interval: interval}, nil
}
