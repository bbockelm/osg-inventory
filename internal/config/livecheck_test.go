package config

import (
	"reflect"
	"testing"
	"time"
)

func TestLiveCheckEnv(t *testing.T) {
	base := map[string]string{"INVENTORY_CONFIG": "x.yaml"}
	with := func(kv ...string) Getenv {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return MapEnv(m)
	}
	for _, tc := range []struct {
		name string
		env  Getenv
		want *LiveCheckConfig
		err  bool
	}{
		{"off by default", with(), nil, false},
		{"off when false", with("LIVECHECK_ENABLED", "false"), nil, false},
		{"defaults", with("LIVECHECK_ENABLED", "true"), &LiveCheckConfig{Interval: time.Hour, Timeout: 5 * time.Second, Concurrency: 4, Scope: "gitops"}, false},
		{"set", with("LIVECHECK_ENABLED", "1", "LIVECHECK_INTERVAL", "6h", "LIVECHECK_TIMEOUT", "10s", "LIVECHECK_CONCURRENCY", "2", "LIVECHECK_SCOPE", "All"),
			&LiveCheckConfig{Interval: 6 * time.Hour, Timeout: 10 * time.Second, Concurrency: 2, Scope: "all"}, false},
		{"gitops scope", with("LIVECHECK_ENABLED", "true", "LIVECHECK_SCOPE", "gitops"), &LiveCheckConfig{Interval: time.Hour, Timeout: 5 * time.Second, Concurrency: 4, Scope: "gitops"}, false},
		{"bad scope", with("LIVECHECK_ENABLED", "true", "LIVECHECK_SCOPE", "external"), nil, true},
		{"concurrency too high", with("LIVECHECK_ENABLED", "yes", "LIVECHECK_CONCURRENCY", "64"), nil, true},
		{"bad interval", with("LIVECHECK_ENABLED", "on", "LIVECHECK_INTERVAL", "soon"), nil, true},
	} {
		e, err := LoadWorkerEnv(tc.env)
		if (err != nil) != tc.err {
			t.Errorf("%s: error %v", tc.name, err)
			continue
		}
		if err == nil && !reflect.DeepEqual(e.LiveCheck, tc.want) {
			t.Errorf("%s: got %+v, want %+v", tc.name, e.LiveCheck, tc.want)
		}
	}
}
