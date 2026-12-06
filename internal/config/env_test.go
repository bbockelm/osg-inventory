package config

import (
	"regexp"
	"testing"
	"time"
)

func load(t *testing.T, env map[string]string) WorkerEnv {
	t.Helper()
	e, err := LoadWorkerEnv(MapEnv(env))
	if err != nil {
		t.Fatalf("LoadWorkerEnv(%v): %v", env, err)
	}
	return e
}

func TestLoadWorkerEnvDefaults(t *testing.T) {
	e := load(t, map[string]string{"INVENTORY_CONFIG": "/c.yaml"})
	e.Observe = nil // TestObserveDefaults
	if e.EOL == nil || *e.EOL != (EOLConfig{API: "https://endoflife.date/api/v1", RefreshInterval: 24 * time.Hour}) {
		t.Errorf("EOL defaults = %+v", e.EOL)
	}
	e.EOL = nil
	want := WorkerEnv{
		InventoryConfig: "/c.yaml",
		SyncInterval:    10 * time.Minute,
		ScanInterval:    5 * time.Minute,
		RescanAfter:     7 * 24 * time.Hour,
		NRPAPIBase:      "https://ellm.nrp-nautilus.io/v1",
		DBPath:          "data/inventory.db",
		WorkDir:         "work",
		TmpDir:          "work/tmp",
		SbomDir:         "work/sboms",
		EventRetention:  365 * 24 * time.Hour,
	}
	if e.Topology == nil || *e.Topology != (TopologyConfig{RepoURL: "https://github.com/opensciencegrid/topology.git", Branch: "master", Interval: time.Hour}) {
		t.Errorf("default topology = %+v", e.Topology)
	}
	e.Topology = nil
	if e.External == nil || *e.External != (ExternalConfig{Interval: 5 * time.Minute}) {
		t.Errorf("default external = %+v", e.External)
	}
	e.External = nil
	if e != want {
		t.Errorf("defaults = %+v\nwant %+v", e, want)
	}
}

func TestLoadWorkerEnvOverrides(t *testing.T) {
	e := load(t, map[string]string{
		"INVENTORY_CONFIG": "/c.yaml",
		"SYNC_INTERVAL":    "1m",
		"SCAN_INTERVAL":    "10s",
		"RESCAN_AFTER":     "1d",
		"NRP_MODEL":        "qwen3",
		"NRP_API_KEY":      "k",
		"REPO_PATH":        "/repo",
		"REPO_PATHS":       " a=/a, b-2=/b ",
		"GIT_SSH_KEY_PATH": "/key",
		"GIT_KNOWN_HOSTS":  "/etc/ssh/known_hosts",
		"REGISTRY_AUTH":    "/auth/config.json",
		"DB_PATH":          "/data/x.db",
		"WORK_DIR":         "/w",
		"TMP_DIR":          "/scratch",
		"NRP_API_BASE":     "http://llm/v1",
		"EVENT_RETENTION":  "0d",
		"OBSERVE_SOURCES":  "none",
		"EOL_ENABLED":      "false",
		"EXTERNAL_ENABLED": "false",
	})
	want := WorkerEnv{
		InventoryConfig: "/c.yaml",
		SyncInterval:    time.Minute,
		ScanInterval:    10 * time.Second,
		RescanAfter:     24 * time.Hour,
		NRPModel:        "qwen3",
		NRPAPIKey:       "k",
		NRPAPIBase:      "http://llm/v1",
		RepoPath:        "/repo",
		RepoPaths:       "a=/a, b-2=/b",
		GitSSHKeyPath:   "/key",
		KnownHostsPath:  "/etc/ssh/known_hosts",
		RegistryAuth:    "/auth/config.json",
		DBPath:          "/data/x.db",
		WorkDir:         "/w",
		TmpDir:          "/scratch",
		SbomDir:         "/w/sboms",
	}
	e.Topology = nil
	if e != want {
		t.Errorf("overrides = %+v\nwant %+v", e, want)
	}
}

func TestLoadWorkerEnvErrors(t *testing.T) {
	cases := []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{}, `INVENTORY_CONFIG`},
		{map[string]string{"INVENTORY_CONFIG": "/c.yaml", "SYNC_INTERVAL": "soon"}, `invalid duration "soon"`},
		{map[string]string{"INVENTORY_CONFIG": "/c.yaml", "EVENT_RETENTION": "forever"}, `invalid duration "forever"`},
		{map[string]string{"INVENTORY_CONFIG": "/c.yaml", "REPO_PATHS": "a=/a,b"}, `REPO_PATHS must be name=path pairs`},
		{map[string]string{"INVENTORY_CONFIG": "/c.yaml", "REPO_PATHS": "A=/a"}, `REPO_PATHS must be name=path pairs`},
	}
	for _, c := range cases {
		_, err := LoadWorkerEnv(MapEnv(c.env))
		if err == nil || !regexp.MustCompile(c.want).MatchString(err.Error()) || !IsConfigError(err) {
			t.Errorf("LoadWorkerEnv(%v) error = %v, want config error matching %s", c.env, err, c.want)
		}
	}
}

func TestRepoPathFor(t *testing.T) {
	e := load(t, map[string]string{"INVENTORY_CONFIG": "/c.yaml", "REPO_PATHS": "a=/x/a,b=/x/b=c"})
	if e.RepoPathFor("a") != "/x/a" || e.RepoPathFor("b") != "/x/b=c" || e.RepoPathFor("c") != "" {
		t.Errorf("RepoPathFor: a=%q b=%q c=%q", e.RepoPathFor("a"), e.RepoPathFor("b"), e.RepoPathFor("c"))
	}
}

func TestBlankVariablesAreUnset(t *testing.T) {
	e := load(t, map[string]string{"INVENTORY_CONFIG": "/c.yaml", "DB_PATH": "  ", "NRP_MODEL": ""})
	if e.DBPath != "data/inventory.db" || e.NRPModel != "" {
		t.Errorf("blank variables should fall back to defaults: %+v", e)
	}
}

func TestDependencyTrack(t *testing.T) {
	base := func(extra map[string]string) map[string]string {
		m := map[string]string{"INVENTORY_CONFIG": "/c.yaml"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	if load(t, base(nil)).DependencyTrack != nil {
		t.Error("DT should be off by default")
	}
	if load(t, base(map[string]string{"DT_URL": "http://dt:8080"})).DependencyTrack != nil {
		t.Error("DT should be off without an API key")
	}
	dt := load(t, base(map[string]string{"DT_URL": "http://dt:8080/", "DT_API_KEY": "odt_x"})).DependencyTrack
	if dt == nil || *dt != (DependencyTrackConfig{URL: "http://dt:8080", APIKey: "odt_x", Interval: time.Hour}) {
		t.Errorf("DT = %+v", dt)
	}
	dt = load(t, base(map[string]string{"DT_URL": "http://dt:8080", "DT_API_KEY": "odt_x", "DT_PUSH_INTERVAL": "15m"})).DependencyTrack
	if dt == nil || dt.Interval != 15*time.Minute {
		t.Errorf("DT interval = %+v", dt)
	}
}

func TestSbomDirUnderWorkDir(t *testing.T) {
	if got := load(t, map[string]string{"INVENTORY_CONFIG": "/c.yaml", "WORK_DIR": "/data/work"}).SbomDir; got != "/data/work/sboms" {
		t.Errorf("SbomDir = %q", got)
	}
}

func TestBackup(t *testing.T) {
	base := map[string]string{"INVENTORY_CONFIG": "/c.yaml"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{"BACKUP_S3_ACCESS_KEY_ID": "ak", "BACKUP_S3_SECRET_ACCESS_KEY": "sk"}
		for k, v := range base {
			m[k] = v
		}
		for len(kv) >= 2 {
			m[kv[0]] = kv[1]
			kv = kv[2:]
		}
		return m
	}
	if load(t, with()).Backup != nil {
		t.Error("backups should be off without BACKUP_S3_URL")
	}
	_, err := LoadWorkerEnv(MapEnv(map[string]string{"INVENTORY_CONFIG": "/c.yaml", "BACKUP_S3_URL": "https://s3.example.org/b"}))
	if err == nil || !regexp.MustCompile(`BACKUP_S3_ACCESS_KEY_ID`).MatchString(err.Error()) {
		t.Errorf("missing credentials error = %v", err)
	}
	b := load(t, with("BACKUP_S3_URL", "https://s3.example.org/inv-backup/osg/dev/")).Backup
	want := BackupConfig{
		Endpoint: "https://s3.example.org", Bucket: "inv-backup", Prefix: "osg/dev", Region: "us-east-1",
		AccessKeyID: "ak", SecretAccessKey: "sk", Interval: 6 * time.Hour,
	}
	if b == nil || *b != want {
		t.Errorf("backup = %+v\nwant %+v", b, want)
	}
	b = load(t, with("BACKUP_S3_URL", "http://127.0.0.1:9000/b", "BACKUP_S3_REGION", "west", "BACKUP_INTERVAL", "1d")).Backup
	if b == nil || b.Endpoint != "http://127.0.0.1:9000" || b.Bucket != "b" || b.Prefix != "" || b.Region != "west" || b.Interval != 24*time.Hour {
		t.Errorf("backup = %+v", b)
	}

	bad := []struct{ url, want string }{
		{"https://s3.example.org/", `BACKUP_S3_URL: S3 URL has no bucket`},
		{"https://ak:sk@s3.example.org/b", `must not carry credentials`},
		{"https://s3.example.org/b?x=1", `must not carry credentials, a query or a fragment`},
		{"s3://b/prefix", `must be http\(s\)`},
		{"not a url", `BACKUP_S3_URL: invalid S3 URL`},
	}
	for _, c := range bad {
		_, err := LoadWorkerEnv(MapEnv(with("BACKUP_S3_URL", c.url)))
		if err == nil || !IsConfigError(err) || !regexp.MustCompile(c.want).MatchString(err.Error()) {
			t.Errorf("BACKUP_S3_URL=%q error = %v, want config error matching %s", c.url, err, c.want)
		}
	}
}

func TestParseS3URLNormalizesHost(t *testing.T) {
	cases := map[string]S3Location{
		"https://S3.Example.org:443/b/p": {Endpoint: "https://s3.example.org", Bucket: "b", Prefix: "p"},
		"http://h:80/b":                  {Endpoint: "http://h", Bucket: "b"},
		"https://h:8443/b//x/":           {Endpoint: "https://h:8443", Bucket: "b", Prefix: "x"},
	}
	for raw, want := range cases {
		got, err := ParseS3URL(raw)
		if err != nil || got != want {
			t.Errorf("ParseS3URL(%q) = %+v, %v; want %+v", raw, got, err, want)
		}
	}
}

func TestServeEnv(t *testing.T) {
	if got := LoadServeEnv(MapEnv(nil)).DBPath; got != DefaultDBPath {
		t.Errorf("default DB path %q", got)
	}
	if got := LoadServeEnv(MapEnv(map[string]string{"DB_PATH": "/x.db"})).DBPath; got != "/x.db" {
		t.Errorf("DB path %q", got)
	}
	def := LoadServeEnv(MapEnv(map[string]string{"LISTEN_ADDR": "  ", "WEB_DIR": ""}))
	if def.ListenAddr != DefaultListenAddr || def.WebDir != "" {
		t.Errorf("defaults: %+v", def)
	}
	set := LoadServeEnv(MapEnv(map[string]string{"LISTEN_ADDR": "127.0.0.1:8080", "WEB_DIR": " /srv/web "}))
	if set.ListenAddr != "127.0.0.1:8080" || set.WebDir != "/srv/web" {
		t.Errorf("set: %+v", set)
	}
}

func TestEOL(t *testing.T) {
	e := load(t, map[string]string{"INVENTORY_CONFIG": "/c.yaml", "EOL_API_URL": "http://eol.test/api/v1/", "EOL_REFRESH_INTERVAL": "2d"})
	if e.EOL == nil || *e.EOL != (EOLConfig{API: "http://eol.test/api/v1", RefreshInterval: 48 * time.Hour}) {
		t.Errorf("EOL = %+v", e.EOL)
	}
	for _, bad := range []map[string]string{
		{"EOL_ENABLED": "maybe"}, {"EOL_API_URL": "ftp://x"}, {"EOL_REFRESH_INTERVAL": "often"},
	} {
		bad["INVENTORY_CONFIG"] = "/c.yaml"
		if _, err := LoadWorkerEnv(MapEnv(bad)); err == nil || !IsConfigError(err) {
			t.Errorf("LoadWorkerEnv(%v) error = %v, want a config error", bad, err)
		}
	}
}
