// Package config reads the inventory configuration file (inventory.yaml) and the environment
// variables the worker and the web server are configured with.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path"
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

	var err error
	if repos, present := top["repos"]; present {
		for _, k := range []string{"repo", "entrypoints", "kubeconfigs"} {
			if _, ok := top[k]; ok {
				return cfg, errorf("repos cannot be combined with %s: list each repository's entry points and kubeconfigs under it", k)
			}
		}
		if cfg.Repos, err = parseRepos(repos); err != nil {
			return cfg, err
		}
	} else {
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

		if cfg.Entrypoints, err = parseEntrypoints(top["entrypoints"], "entrypoints"); err != nil {
			return cfg, err
		}
		if cfg.Kubeconfigs, err = parseKubeconfigs(top["kubeconfigs"], "kubeconfigs"); err != nil {
			return cfg, err
		}
	}

	if cfg.HelmRepositories, err = parseHelmRepositories(top["helmRepositories"]); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// repoNameRe is what a repository name may be: it appears in endpoint keys, URLs and file names.
var repoNameRe = regexp.MustCompile(`^[a-z0-9-]+$`)

func parseRepos(v any) ([]model.RepoSpec, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, errorf("repos must be a list")
	}
	if len(list) == 0 {
		return nil, errorf("repos must list at least one repository")
	}
	out := make([]model.RepoSpec, 0, len(list))
	seen := map[string]bool{}
	for i, e := range list {
		where := fmt.Sprintf("repos[%d]", i)
		m, ok := asMap(e)
		if !ok {
			return nil, errorf("%s must be a mapping", where)
		}
		var r model.RepoSpec
		var err error
		if r.Name, err = requireString(m, "name", where); err != nil {
			return nil, err
		}
		if !repoNameRe.MatchString(r.Name) {
			return nil, errorf("%s.name must be lowercase letters, digits and dashes", where)
		}
		if seen[r.Name] {
			return nil, errorf("%s.name %s is used twice", where, r.Name)
		}
		seen[r.Name] = true
		if r.URL, err = requireString(m, "url", where); err != nil {
			return nil, err
		}
		branch, ok, err := optionalString(m, "branch", where)
		if err != nil {
			return nil, err
		}
		if !ok {
			branch = "master"
		}
		r.Branch = branch
		if r.SSHKeyPath, _, err = optionalString(m, "sshKeyPath", where); err != nil {
			return nil, err
		}
		if r.Entrypoints, err = parseEntrypoints(m["entrypoints"], where+".entrypoints"); err != nil {
			return nil, err
		}
		if r.Kubeconfigs, err = parseKubeconfigs(m["kubeconfigs"], where+".kubeconfigs"); err != nil {
			return nil, err
		}
		if r.Includes, err = parseIncludes(m["includes"], where+".includes"); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func parseIncludes(v any, field string) ([]model.RepoInclude, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, errorf("%s must be a list", field)
	}
	out := make([]model.RepoInclude, 0, len(list))
	for i, e := range list {
		where := fmt.Sprintf("%s[%d]", field, i)
		m, ok := asMap(e)
		if !ok {
			return nil, errorf("%s must be a mapping", where)
		}
		var in model.RepoInclude
		var err error
		if in.URL, err = requireString(m, "url", where); err != nil {
			return nil, err
		}
		if u, err := url.Parse(strings.TrimSpace(in.URL)); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return nil, errorf("%s.url must be an https URL without credentials: includes are fetched anonymously", where)
		}
		branch, ok, err := optionalString(m, "branch", where)
		if err != nil {
			return nil, err
		}
		if !ok {
			branch = "master"
		}
		in.Branch = branch
		if in.FromPath, _, err = optionalString(m, "fromPath", where); err != nil {
			return nil, err
		}
		if in.ToPath, err = requireString(m, "toPath", where); err != nil {
			return nil, err
		}
		for _, p := range []struct{ name, value string }{{"fromPath", in.FromPath}, {"toPath", in.ToPath}} {
			if !insideRelative(p.value) {
				return nil, errorf("%s.%s must be a relative path inside the repository", where, p.name)
			}
		}
		if path.Clean("/"+in.ToPath) == "/" {
			return nil, errorf("%s.toPath must not be the repository root", where)
		}
		out = append(out, in)
	}
	return out, nil
}

// insideRelative reports whether p is a relative path that stays inside its root.
func insideRelative(p string) bool {
	if strings.HasPrefix(p, "/") {
		return false
	}
	c := path.Clean(p)
	return c != ".." && !strings.HasPrefix(c, "../")
}

func parseKubeconfigs(v any, field string) (map[string]string, error) {
	out := map[string]string{}
	if v == nil {
		return out, nil
	}
	m, ok := asMap(v)
	if !ok {
		return nil, errorf("%s must be a mapping", field)
	}
	for _, k := range sortedKeys(m) {
		s, ok := m[k].(string)
		if !ok {
			return nil, errorf("%s.%s must be a string", field, k)
		}
		out[k] = s
	}
	return out, nil
}

func parseEntrypoints(v any, field string) ([]model.EntryPoint, error) {
	if v == nil {
		return []model.EntryPoint{}, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, errorf("%s must be a list", field)
	}
	out := make([]model.EntryPoint, 0, len(list))
	for i, e := range list {
		where := fmt.Sprintf("%s[%d]", field, i)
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
