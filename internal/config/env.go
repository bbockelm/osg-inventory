package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// DefaultDBPath is where the database lives when DB_PATH is unset.
const DefaultDBPath = "data/inventory.db"

// DependencyTrackConfig is set when DT_URL and DT_API_KEY are: the worker loads the inventory
// into Dependency-Track.
type DependencyTrackConfig struct {
	// URL has no trailing slash.
	URL      string
	APIKey   string
	Interval time.Duration
}

// BackupConfig is set when BACKUP_S3_URL is: the worker uploads snapshots of the database to an
// S3-compatible bucket (path-style addressing).
type BackupConfig struct {
	// Endpoint is scheme://host[:port] of the S3 service.
	Endpoint        string
	Bucket          string
	Prefix          string
	Region          string
	AccessKeyID     string
	SecretAccessKey string
	Interval        time.Duration
}

// WorkerEnv is the worker's configuration from the environment.
type WorkerEnv struct {
	InventoryConfig string
	GitSSHKeyPath   string
	// KnownHostsPath is GIT_KNOWN_HOSTS: the known_hosts file ssh fetches check host keys
	// against. Empty means ~/.ssh/known_hosts, where unknown hosts are recorded on first contact.
	KnownHostsPath string
	RepoPath       string
	// RepoPaths is REPO_PATHS: existing checkouts of the repositories of a multi-repository
	// inventory, "name=path,name=path", used as is (see RepoPathFor). Validated by
	// LoadWorkerEnv.
	RepoPaths    string
	SyncInterval time.Duration
	ScanInterval time.Duration
	RescanAfter  time.Duration
	NRPAPIBase   string
	// NRPAPIKey and NRPModel are both needed for scanning; it is off without them.
	NRPAPIKey string
	NRPModel  string
	DBPath    string
	WorkDir   string
	// TmpDir is scratch space for pulled image layouts; an emptyDir in Kubernetes, never the
	// database volume.
	TmpDir string
	// SbomDir holds the CycloneDX SBOMs the scans write, one per image digest, for
	// Dependency-Track.
	SbomDir         string
	RegistryAuth    string
	DependencyTrack *DependencyTrackConfig
	Backup          *BackupConfig
	// EventRetention is how long endpoint change events are kept; 0 keeps them forever.
	EventRetention time.Duration
	// Topology is nil when TOPOLOGY_ENABLED is false.
	Topology *TopologyConfig
	// Observe is nil when OBSERVE_SOURCES is "none".
	Observe *ObserveConfig
	// LiveCheck is nil unless LIVECHECK_ENABLED is set.
	LiveCheck *LiveCheckConfig
	// EOL is set unless EOL_ENABLED is false: the worker keeps an endoflife.date catalogue and
	// evaluates end-of-life status.
	EOL *EOLConfig
	// External is nil when EXTERNAL_ENABLED is false.
	External *ExternalConfig
}

// EOLConfig configures the end-of-life evaluation.
type EOLConfig struct {
	// API is the endoflife.date API v1 base URL, without a trailing slash.
	API string
	// RefreshInterval is how often the catalogue is fetched.
	RefreshInterval time.Duration
}

func loadEOL(getenv Getenv) (*EOLConfig, error) {
	switch strings.ToLower(strings.TrimSpace(opt(getenv, "EOL_ENABLED"))) {
	case "", "true", "1", "yes", "on":
	case "false", "0", "no", "off":
		return nil, nil
	default:
		return nil, errorf("EOL_ENABLED must be true or false")
	}
	interval, err := durationVar(getenv, "EOL_REFRESH_INTERVAL", "24h")
	if err != nil {
		return nil, err
	}
	api := strings.TrimRight(strings.TrimSpace(orDefault(opt(getenv, "EOL_API_URL"), "https://endoflife.date/api/v1")), "/")
	if u, err := url.Parse(api); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errorf("EOL_API_URL must be an http(s) URL")
	}
	return &EOLConfig{API: api, RefreshInterval: interval}, nil
}

// Getenv looks up an environment variable; os.Getenv fits.
type Getenv func(key string) string

// MapEnv adapts a map to Getenv (for tests).
func MapEnv(m map[string]string) Getenv {
	return func(k string) string { return m[k] }
}

// opt returns the variable when it is set to something other than whitespace (untrimmed).
func opt(getenv Getenv, key string) string {
	v := getenv(key)
	if strings.TrimSpace(v) == "" {
		return ""
	}
	return v
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func durationVar(getenv Getenv, key, def string) (time.Duration, error) {
	return ParseDuration(orDefault(opt(getenv, key), def))
}

// LoadWorkerEnv reads the worker's environment variables, applying the documented defaults.
func LoadWorkerEnv(getenv Getenv) (WorkerEnv, error) {
	var e WorkerEnv
	e.InventoryConfig = getenv("INVENTORY_CONFIG")
	if e.InventoryConfig == "" {
		return e, errorf("INVENTORY_CONFIG is required")
	}
	// Backup settings are validated before the durations: with several problems, that one is
	// reported.
	var err error
	if backupURL := opt(getenv, "BACKUP_S3_URL"); backupURL != "" {
		if e.Backup, err = loadBackup(getenv, backupURL); err != nil {
			return e, err
		}
	}
	if e.SyncInterval, err = durationVar(getenv, "SYNC_INTERVAL", "10m"); err != nil {
		return e, err
	}
	if e.ScanInterval, err = durationVar(getenv, "SCAN_INTERVAL", "5m"); err != nil {
		return e, err
	}
	if e.RescanAfter, err = durationVar(getenv, "RESCAN_AFTER", "7d"); err != nil {
		return e, err
	}
	if e.EventRetention, err = durationVar(getenv, "EVENT_RETENTION", "365d"); err != nil {
		return e, err
	}
	e.GitSSHKeyPath = opt(getenv, "GIT_SSH_KEY_PATH")
	e.KnownHostsPath = strings.TrimSpace(opt(getenv, "GIT_KNOWN_HOSTS"))
	e.RepoPath = opt(getenv, "REPO_PATH")
	e.RepoPaths = strings.TrimSpace(opt(getenv, "REPO_PATHS"))
	if _, err := ParseRepoPaths(e.RepoPaths); err != nil {
		return e, err
	}
	e.NRPAPIBase = orDefault(opt(getenv, "NRP_API_BASE"), "https://ellm.nrp-nautilus.io/v1")
	e.NRPAPIKey = opt(getenv, "NRP_API_KEY")
	e.NRPModel = opt(getenv, "NRP_MODEL")
	e.DBPath = orDefault(opt(getenv, "DB_PATH"), DefaultDBPath)
	e.WorkDir = orDefault(opt(getenv, "WORK_DIR"), "work")
	e.TmpDir = orDefault(opt(getenv, "TMP_DIR"), e.WorkDir+"/tmp")
	e.SbomDir = e.WorkDir + "/sboms"
	e.RegistryAuth = opt(getenv, "REGISTRY_AUTH")

	if e.LiveCheck, err = loadLiveCheck(getenv); err != nil {
		return e, err
	}
	if e.EOL, err = loadEOL(getenv); err != nil {
		return e, err
	}

	if dtURL, dtKey := opt(getenv, "DT_URL"), opt(getenv, "DT_API_KEY"); dtURL != "" && dtKey != "" {
		interval, err := durationVar(getenv, "DT_PUSH_INTERVAL", "1h")
		if err != nil {
			return e, err
		}
		e.DependencyTrack = &DependencyTrackConfig{
			URL:      strings.TrimRight(dtURL, "/"),
			APIKey:   strings.TrimSpace(dtKey),
			Interval: interval,
		}
	}
	if e.Topology, err = loadTopology(getenv); err != nil {
		return e, err
	}
	if e.Observe, err = loadObserve(getenv); err != nil {
		return e, err
	}
	if e.External, err = loadExternal(getenv); err != nil {
		return e, err
	}
	return e, nil
}

// ParseRepoPaths reads REPO_PATHS: comma-separated name=path pairs.
func ParseRepoPaths(s string) (map[string]string, error) {
	out := map[string]string{}
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, path, ok := strings.Cut(item, "=")
		name, path = strings.TrimSpace(name), strings.TrimSpace(path)
		if !ok || !repoNameRe.MatchString(name) || path == "" {
			return nil, errorf("REPO_PATHS must be name=path pairs separated by commas, not \"%s\"", item)
		}
		out[name] = path
	}
	return out, nil
}

// RepoPathFor is the checkout REPO_PATHS gives for a repository of a multi-repository
// inventory, or "" when it gives none.
func (e WorkerEnv) RepoPathFor(name string) string {
	m, err := ParseRepoPaths(e.RepoPaths)
	if err != nil {
		return ""
	}
	return m[name]
}

func loadBackup(getenv Getenv, backupURL string) (*BackupConfig, error) {
	accessKeyID := strings.TrimSpace(opt(getenv, "BACKUP_S3_ACCESS_KEY_ID"))
	secretAccessKey := strings.TrimSpace(opt(getenv, "BACKUP_S3_SECRET_ACCESS_KEY"))
	if accessKeyID == "" || secretAccessKey == "" {
		return nil, errorf("BACKUP_S3_URL is set but BACKUP_S3_ACCESS_KEY_ID or BACKUP_S3_SECRET_ACCESS_KEY is not")
	}
	where, err := ParseS3URL(strings.TrimSpace(backupURL))
	if err != nil {
		return nil, errorf("BACKUP_S3_URL: %s", err.Error())
	}
	interval, err := durationVar(getenv, "BACKUP_INTERVAL", "6h")
	if err != nil {
		return nil, err
	}
	region := strings.TrimSpace(opt(getenv, "BACKUP_S3_REGION"))
	if region == "" {
		region = "us-east-1"
	}
	return &BackupConfig{
		Endpoint:        where.Endpoint,
		Bucket:          where.Bucket,
		Prefix:          where.Prefix,
		Region:          region,
		AccessKeyID:     accessKeyID,
		SecretAccessKey: secretAccessKey,
		Interval:        interval,
	}, nil
}

// S3Location is a bucket (and key prefix) on an S3-compatible service.
type S3Location struct {
	Endpoint string
	Bucket   string
	Prefix   string
}

// ParseS3URL splits an S3 bucket URL, path-style: https://host/bucket[/prefix]. The prefix has
// no leading or trailing slash.
func ParseS3URL(raw string) (S3Location, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Opaque != "" {
		return S3Location{}, fmt.Errorf("invalid S3 URL \"%s\" (use https://host/bucket or https://host/bucket/prefix)", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return S3Location{}, fmt.Errorf("S3 URL must be http(s): \"%s\"", raw)
	}
	if u.Host == "" {
		return S3Location{}, fmt.Errorf("invalid S3 URL \"%s\" (use https://host/bucket or https://host/bucket/prefix)", raw)
	}
	hasCreds := false
	if u.User != nil {
		pw, _ := u.User.Password()
		hasCreds = u.User.Username() != "" || pw != ""
	}
	if hasCreds || u.RawQuery != "" || u.Fragment != "" {
		return S3Location{}, fmt.Errorf("S3 URL must not carry credentials, a query or a fragment")
	}
	var parts []string
	for _, p := range strings.Split(u.EscapedPath(), "/") {
		switch p {
		case "", ".":
		case "..":
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
		default:
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return S3Location{}, fmt.Errorf("S3 URL has no bucket: \"%s\" (use https://host/bucket)", raw)
	}
	return S3Location{
		Endpoint: scheme + "://" + normalizeHost(scheme, u.Host),
		Bucket:   parts[0],
		Prefix:   strings.Join(parts[1:], "/"),
	}, nil
}

// normalizeHost lowercases the host and drops the scheme's default port, as a browser does.
func normalizeHost(scheme, hostport string) string {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return strings.ToLower(hostport)
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") || port == "" {
		if strings.Contains(host, ":") {
			return "[" + strings.ToLower(host) + "]"
		}
		return strings.ToLower(host)
	}
	return strings.ToLower(net.JoinHostPort(host, port))
}

// ServeEnv is the web server's configuration from the environment. The HTTP server and the
// authentication layer read their own settings; this holds what is shared with the worker.
type ServeEnv struct {
	DBPath string
	// ListenAddr is LISTEN_ADDR, default ":3000".
	ListenAddr string
	// WebDir is WEB_DIR: a directory holding the web UI's static export, served when the binary
	// does not embed one. Empty when unset.
	WebDir string
}

// DefaultListenAddr is where the web server listens when LISTEN_ADDR is unset.
const DefaultListenAddr = ":3000"

// LoadServeEnv reads the web server's environment variables.
func LoadServeEnv(getenv Getenv) ServeEnv {
	return ServeEnv{
		DBPath:     DBPath(getenv),
		ListenAddr: strings.TrimSpace(orDefault(opt(getenv, "LISTEN_ADDR"), DefaultListenAddr)),
		WebDir:     strings.TrimSpace(opt(getenv, "WEB_DIR")),
	}
}

// DBPath is DB_PATH, or DefaultDBPath when it is unset or blank.
func DBPath(getenv Getenv) string {
	return orDefault(opt(getenv, "DB_PATH"), DefaultDBPath)
}
