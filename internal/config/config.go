// Package config reads the inventory configuration file (inventory.yaml) and the environment
// variables the worker and the web server are configured with.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/djw8605/osg-inventory/internal/model"
)

// Error is a configuration problem: a bad or missing field, variable or duration. Its message
// names the offending field.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

func errorf(format string, args ...any) error { return &Error{Msg: fmt.Sprintf(format, args...)} }

// IsConfigError reports whether err is (or wraps) a configuration Error.
func IsConfigError(err error) bool {
	var ce *Error
	return errors.As(err, &ce)
}

func requireString(obj map[string]any, key, where string) (string, error) {
	v, ok := obj[key].(string)
	if !ok || strings.TrimSpace(v) == "" {
		return "", errorf("%s.%s is required", where, key)
	}
	return v, nil
}

func optionalString(obj map[string]any, key, where string) (string, bool, error) {
	v, present := obj[key]
	if !present || v == nil {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", false, errorf("%s.%s must be a string", where, key)
	}
	return s, true, nil
}

// truthy is JavaScript's Boolean(v) for decoded YAML values.
func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case int:
		return x != 0
	case int64:
		return x != 0
	case uint64:
		return x != 0
	case float64:
		return x != 0 && !math.IsNaN(x)
	}
	return true
}

// Parse parses inventory.yaml. The error for a bad field names it ("entrypoints[0].path is
// required"); a YAML syntax error is returned as is.
func Parse(text []byte) (model.InventoryConfig, error) {
	var cfg model.InventoryConfig
	var raw any
	if err := yaml.Unmarshal(text, &raw); err != nil {
		return cfg, fmt.Errorf("parse inventory config: %w", err)
	}
	if raw == nil {
		raw = map[string]any{}
	}
	top, ok := asMap(raw)
	if !ok {
		return cfg, errorf("config must be a mapping")
	}

	repoRaw, ok := asMap(top["repo"])
	if !ok {
		return cfg, errorf("repo.url is required")
	}
	url, err := requireString(repoRaw, "url", "repo")
	if err != nil {
		return cfg, err
	}
	branch, ok, err := optionalString(repoRaw, "branch", "repo")
	if err != nil {
		return cfg, err
	}
	if !ok {
		branch = "master"
	}
	cfg.Repo = model.RepoConfig{URL: url, Branch: branch}

	if cfg.Entrypoints, err = parseEntrypoints(top["entrypoints"]); err != nil {
		return cfg, err
	}

	cfg.Kubeconfigs = map[string]string{}
	if kc := top["kubeconfigs"]; kc != nil {
		m, ok := asMap(kc)
		if !ok {
			return cfg, errorf("kubeconfigs must be a mapping")
		}
		for _, k := range sortedKeys(m) {
			s, ok := m[k].(string)
			if !ok {
				return cfg, errorf("kubeconfigs.%s must be a string", k)
			}
			cfg.Kubeconfigs[k] = s
		}
	}

	if cfg.HelmRepositories, err = parseHelmRepositories(top["helmRepositories"]); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func parseEntrypoints(v any) ([]model.EntryPoint, error) {
	if v == nil {
		return []model.EntryPoint{}, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, errorf("entrypoints must be a list")
	}
	out := make([]model.EntryPoint, 0, len(list))
	for i, e := range list {
		where := fmt.Sprintf("entrypoints[%d]", i)
		m, ok := asMap(e)
		if !ok {
			return nil, errorf("%s must be a mapping", where)
		}
		var ep model.EntryPoint
		var err error
		if ep.Cluster, err = requireString(m, "cluster", where); err != nil {
			return nil, err
		}
		if ep.Namespace, err = requireString(m, "namespace", where); err != nil {
			return nil, err
		}
		if ep.Path, err = requireString(m, "path", where); err != nil {
			return nil, err
		}
		enabled, present := m["enabled"]
		ep.Enabled = !present || truthy(enabled)
		if ep.Note, _, err = optionalString(m, "note", where); err != nil {
			return nil, err
		}
		out = append(out, ep)
	}
	return out, nil
}

func parseHelmRepositories(v any) ([]model.HelmRepoConfig, error) {
	if v == nil {
		return []model.HelmRepoConfig{}, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, errorf("helmRepositories must be a list")
	}
	out := make([]model.HelmRepoConfig, 0, len(list))
	for i, h := range list {
		where := fmt.Sprintf("helmRepositories[%d]", i)
		m, ok := asMap(h)
		if !ok {
			return nil, errorf("%s must be a mapping", where)
		}
		var r model.HelmRepoConfig
		var err error
		if r.Name, err = requireString(m, "name", where); err != nil {
			return nil, err
		}
		if r.URL, err = requireString(m, "url", where); err != nil {
			return nil, err
		}
		if r.Namespace, _, err = optionalString(m, "namespace", where); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// asMap accepts a decoded YAML mapping, turning non-string keys into their string form.
func asMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, val := range m {
			out[fmt.Sprint(k)] = val
		}
		return out, true
	}
	return nil, false
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Load reads and parses the config file. Hash is the hex SHA-256 of the file's bytes: a sync
// re-renders everything when it changes.
func Load(path string) (cfg model.InventoryConfig, hash string, err error) {
	text, err := os.ReadFile(path) // #nosec G304 -- the path is the operator's INVENTORY_CONFIG
	if err != nil {
		return cfg, "", fmt.Errorf("read inventory config: %w", err)
	}
	sum := sha256.Sum256(text)
	cfg, err = Parse(text)
	return cfg, hex.EncodeToString(sum[:]), err
}

var durationRe = regexp.MustCompile(`^\s*(\d+(?:\.\d+)?)\s*([smhd])\s*$`)

var durationUnits = map[string]float64{"s": 1_000, "m": 60_000, "h": 3_600_000, "d": 86_400_000}

// ParseDuration reads a duration such as 90s, 10m, 1.5h or 7d, rounded to the millisecond.
func ParseDuration(s string) (time.Duration, error) {
	m := durationRe.FindStringSubmatch(s)
	if m == nil {
		return 0, errorf("invalid duration \"%s\" (use e.g. 90s, 10m, 1h, 7d)", s)
	}
	n, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, errorf("invalid duration \"%s\" (use e.g. 90s, 10m, 1h, 7d)", s)
	}
	return time.Duration(math.Round(n*durationUnits[m[2]])) * time.Millisecond, nil
}
