package config

import (
	"strconv"
	"strings"
	"time"
)

// LiveCheckConfig is set when LIVECHECK_ENABLED is: the worker probes the listed endpoints'
// addresses (DNS, TCP, TLS, HTTP) every Interval.
type LiveCheckConfig struct {
	Interval time.Duration
	// Timeout bounds each connection, handshake and HTTP exchange.
	Timeout time.Duration
	// Concurrency is how many hosts are probed at once (1 to MaxLiveCheckConcurrency).
	Concurrency int
	// Scope is LiveCheckScopeGitOps (the GitOps endpoints only) or LiveCheckScopeAll (external
	// endpoints too).
	Scope string
}

// LIVECHECK_SCOPE values.
const (
	LiveCheckScopeGitOps = "gitops"
	LiveCheckScopeAll    = "all"
)

// MaxLiveCheckConcurrency caps LIVECHECK_CONCURRENCY.
const MaxLiveCheckConcurrency = 16

func envFlag(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// loadLiveCheck reads the LIVECHECK_* variables; nil when live checks are off.
func loadLiveCheck(getenv Getenv) (*LiveCheckConfig, error) {
	if !envFlag(getenv("LIVECHECK_ENABLED")) {
		return nil, nil
	}
	c := &LiveCheckConfig{}
	var err error
	if c.Interval, err = durationVar(getenv, "LIVECHECK_INTERVAL", "1h"); err != nil {
		return nil, err
	}
	if c.Timeout, err = durationVar(getenv, "LIVECHECK_TIMEOUT", "5s"); err != nil {
		return nil, err
	}
	c.Concurrency = 4
	if v := strings.TrimSpace(opt(getenv, "LIVECHECK_CONCURRENCY")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > MaxLiveCheckConcurrency {
			return nil, errorf("LIVECHECK_CONCURRENCY must be an integer from 1 to %d, got %q", MaxLiveCheckConcurrency, v)
		}
		c.Concurrency = n
	}
	switch v := strings.ToLower(strings.TrimSpace(opt(getenv, "LIVECHECK_SCOPE"))); v {
	case "", LiveCheckScopeGitOps:
		c.Scope = LiveCheckScopeGitOps
	case LiveCheckScopeAll:
		c.Scope = LiveCheckScopeAll
	default:
		return nil, errorf("LIVECHECK_SCOPE must be %q or %q, got %q", LiveCheckScopeGitOps, LiveCheckScopeAll, v)
	}
	return c, nil
}
