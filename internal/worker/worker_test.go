package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/ordjson"
	"github.com/djw8605/osg-inventory/internal/scan"
)

func TestLoopSurvivesErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	var errs []error
	Loop(ctx, time.Millisecond, func(context.Context) (time.Duration, error) {
		calls++
		switch calls {
		case 1:
			return 0, errors.New("first fails")
		case 2:
			panic("second panics")
		case 4:
			cancel()
		}
		return 0, nil
	}, func(err error) { errs = append(errs, err) })
	if calls != 4 || len(errs) != 2 || !strings.Contains(errs[1].Error(), "second panics") {
		t.Errorf("calls %d, errors %v", calls, errs)
	}
}

func TestLoopDelayOverride(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	started := time.Now()
	Loop(ctx, time.Minute, func(context.Context) (time.Duration, error) {
		calls++
		if calls == 3 {
			cancel()
		}
		return time.Millisecond, nil
	}, func(error) {})
	if calls != 3 || time.Since(started) > 5*time.Second {
		t.Errorf("calls %d in %v", calls, time.Since(started))
	}
}

func TestLoopCancelInterruptsSleep(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		Loop(ctx, time.Minute, func(context.Context) (time.Duration, error) { return 0, nil }, func(error) {})
		close(done)
	}()
	time.Sleep(20 * time.Millisecond) //nolint:forbidigo // let the loop reach its sleep
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not stop")
	}
}

func openDB(t *testing.T) *db.DB {
	t.Helper()
	d, err := db.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

var t1 = time.Date(2026, 11, 19, 1, 0, 0, 0, time.UTC)

func TestPrepareWorkerState(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmp, "img-abc", "oci"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "img-abc", "oci", "blob"), bytes.Repeat([]byte("x"), 1000), 0o600); err != nil {
		t.Fatal(err)
	}
	d := openDB(t)
	if _, err := d.StartSyncRun(ctx, "c1", "h", time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if err := PrepareWorkerState(ctx, d, tmp, t1); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("scratch %v", entries)
	}
	var status, msg, finished string
	if err := d.SQL().QueryRowContext(ctx, "SELECT status, error, finished_at FROM sync_runs").Scan(&status, &msg, &finished); err != nil ||
		status != "failed" || msg != "interrupted (worker restarted)" || finished != "2026-11-19T01:00:00.000Z" {
		t.Errorf("sync run %s %s %s %v", status, msg, finished, err)
	}
}

func TestPrepareWorkerStateMountPoint(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	// In Kubernetes TMP_DIR is an emptyDir mount: the worker may empty it but cannot remove it
	// from its parent. A read-only parent reproduces that.
	parent := t.TempDir()
	tmp := filepath.Join(parent, "scratch")
	if err := os.MkdirAll(filepath.Join(tmp, "img-abc", "oci"), 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(tmp, "img-abc", "oci", "blob"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(tmp, "stray-file"), []byte("x"), 0o600)
	if err := os.Chmod(parent, 0o555); err != nil { //nolint:gosec // test: a read-only parent
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(parent, 0o755) }() //nolint:gosec // restore for cleanup
	if err := PrepareWorkerState(context.Background(), openDB(t), tmp, t1); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("scratch %v", entries)
	}
}

func TestPrepareWorkerStateCreatesDir(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "nested")
	if err := PrepareWorkerState(context.Background(), openDB(t), tmp, t1); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tmp); err != nil {
		t.Error(err)
	}
}

func TestRecordSyncError(t *testing.T) {
	ctx := context.Background()
	d := openDB(t)
	if err := RecordSyncError(ctx, d, errors.New("git fetch: Permission denied (publickey)"), t1); err != nil {
		t.Fatal(err)
	}
	want := "2026-11-19T01:00:00.000Z git fetch: Permission denied (publickey)"
	if v, _ := d.GetState(ctx, db.StateLastSyncError); v == nil || *v != want {
		t.Errorf("state %v", v)
	}
	if st, _ := d.GetStatus(ctx, t1); st.LastSyncError == nil || *st.LastSyncError != want {
		t.Errorf("status %v", st.LastSyncError)
	}
	_ = RecordSyncError(ctx, d, nil, t1)
	if v, _ := d.GetState(ctx, db.StateLastSyncError); v != nil {
		t.Errorf("not cleared: %s", *v)
	}
}

func TestNewLogger(t *testing.T) {
	var buf bytes.Buffer
	NewLogger(&buf).Info("scan.done", "key", "a/b", "status", "ok")
	line := buf.String()
	if !strings.HasPrefix(line, `{"ts":"`) || !strings.Contains(line, `Z","event":"scan.done","key":"a/b","status":"ok"}`) {
		t.Errorf("log line %s", line)
	}
}

// syncBuffer is a log sink safe for the worker's goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) events() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(s.buf.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

func (s *syncBuffer) has(event string) bool {
	for _, e := range s.events() {
		if e["event"] == event {
			return true
		}
	}
	return false
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(10 * time.Millisecond) //nolint:forbidigo // polling a background goroutine
	}
}

func testEnv(t *testing.T) config.WorkerEnv {
	dir := t.TempDir()
	return config.WorkerEnv{
		SyncInterval: time.Hour, ScanInterval: time.Hour, RescanAfter: 7 * 24 * time.Hour,
		DBPath: filepath.Join(dir, "inventory.db"), WorkDir: filepath.Join(dir, "work"), TmpDir: filepath.Join(dir, "work", "tmp"),
		SbomDir: filepath.Join(dir, "work", "sboms"),
	}
}

func TestRunWithoutModel(t *testing.T) {
	var logs syncBuffer
	env := testEnv(t)
	var syncs atomic.Int32
	w := &Worker{Env: env, Log: NewLogger(&logs), Sync: func(context.Context, *db.DB) (SyncResult, error) {
		syncs.Add(1)
		return SyncResult{Fields: []any{"commit", "abc"}}, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- w.Run(ctx) }()
	waitFor(t, func() bool { return logs.has("sync.done") && logs.has("scan.disabled") })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	d, err := db.OpenReadOnly(context.Background(), env.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if v, _ := d.GetState(context.Background(), db.StateScanDisabled); v == nil || *v != "NRP_MODEL is not set" {
		t.Errorf("scan_disabled %v", v)
	}
	if syncs.Load() != 1 {
		t.Errorf("%d syncs", syncs.Load())
	}
}

func TestRunSyncErrorRecorded(t *testing.T) {
	var logs syncBuffer
	env := testEnv(t)
	w := &Worker{Env: env, Log: NewLogger(&logs), Sync: func(context.Context, *db.DB) (SyncResult, error) {
		return SyncResult{}, errors.New("git fetch: denied")
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- w.Run(ctx) }()
	waitFor(t, func() bool { return logs.has("sync.error") })
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run: %v", err)
	}
	d, _ := db.OpenReadOnly(context.Background(), env.DBPath)
	defer func() { _ = d.Close() }()
	if v, _ := d.GetState(context.Background(), db.StateLastSyncError); v == nil || !strings.HasSuffix(*v, " git fetch: denied") {
		t.Errorf("last_sync_error %v", v)
	}
}

// stubImages is scan.ImageTools without a registry: one empty image.
type stubImages struct{}

func (stubImages) Digest(context.Context, string) (string, error) { return "sha256:aaa", nil }
func (stubImages) Config(context.Context, string) (scan.ImageConfig, error) {
	c := scan.ImageConfig{}
	c.Normalize()
	return c, nil
}
func (stubImages) Pull(_ context.Context, _, dir string) error { return os.MkdirAll(dir, 0o750) }
func (stubImages) Sbom(context.Context, string, string) (scan.SbomResult, error) {
	return scan.SbomResult{SyftVersion: "1", Packages: []scan.Package{}}, nil
}

func TestRunRateLimited(t *testing.T) {
	var logs syncBuffer
	env := testEnv(t)
	env.NRPModel, env.NRPAPIKey = "m", "k"
	ctx := context.Background()
	d, err := db.Open(ctx, env.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	rec := model.EndpointRecord{Key: "tiger/osg/Ingress/a/a.org", Cluster: "tiger", Namespace: "osg", SourceKind: "Ingress", SourceName: "a",
		SourcePath: "p", Type: "http", Address: "https://a.org",
		Detail: model.EndpointDetail{Hosts: []string{"a.org"}, Paths: []string{}, Ports: []model.PortInfo{}},
		Backend: model.Backend{Services: []model.ServiceRef{}, Workloads: []model.BackendWorkload{{Kind: "Deployment", Name: "a",
			Containers: []model.ContainerInfo{{Name: "web", Image: "nginx:1", Primary: true, Ports: []model.ContainerPort{}, Env: []model.EnvVar{}, Mounts: []model.Mount{}}}}}},
		PrimaryImage: "nginx:1", Notes: []string{}, ContextHash: "h"}
	if _, err := d.UpsertEndpoints(ctx, []model.EndpointRecord{rec}, t1); err != nil {
		t.Fatal(err)
	}
	_ = d.Close()
	w := &Worker{Env: env, Log: NewLogger(&logs), Images: stubImages{}, Now: func() time.Time { return t1 },
		NewChat: func(string, string) scan.ChatCreate {
			return func(context.Context, *ordjson.Object) (*ordjson.Object, error) {
				return nil, &scan.APIError{Status: 429, Message: "429 slow down"}
			}
		}}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error)
	go func() { done <- w.Run(runCtx) }()
	waitFor(t, func() bool { return logs.has("scan.rate_limited") })
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run: %v", err)
	}
	ro, _ := db.OpenReadOnly(ctx, env.DBPath)
	defer func() { _ = ro.Close() }()
	if v, _ := ro.GetState(ctx, db.StateRateLimitedUntil); v == nil || *v != "2026-11-19T01:01:00.000Z" {
		t.Errorf("rate_limited_until %v", v)
	}
	var n int
	_ = ro.SQL().QueryRowContext(ctx, "SELECT count(*) FROM scans").Scan(&n)
	if n != 0 {
		t.Errorf("%d scans recorded", n)
	}
}
