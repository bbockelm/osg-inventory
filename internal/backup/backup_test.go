package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

const t0 = "2026-12-05T10:00:00.000Z"

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func target(endpoint string) Target {
	return Target{Endpoint: endpoint, Bucket: "inv-backup", Prefix: "osgdev", Region: "us-east-1", AccessKeyID: "AKID", SecretAccessKey: "SECRET"}
}

func record(key string) model.EndpointRecord {
	parts := strings.Split(key, "/")
	host := parts[len(parts)-1]
	return model.EndpointRecord{
		Key: key, Cluster: "tiger", Namespace: "osg", SourceKind: "Ingress", SourceName: "x", SourcePath: "manifests/production",
		Type: "http", Address: "https://" + host,
		Detail:       model.EndpointDetail{Hosts: []string{host}, Paths: []string{"/"}, Ports: []model.PortInfo{}, TLS: true},
		Backend:      model.Backend{Services: []model.ServiceRef{}, Workloads: []model.BackendWorkload{}},
		PrimaryImage: "docker.io/library/nginx:1.27", Notes: []string{}, ContextHash: "h",
	}
}

func openDB(t *testing.T, path string) *db.DB {
	t.Helper()
	d, err := db.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func synced(t *testing.T, d *db.DB, keys ...string) {
	t.Helper()
	if len(keys) == 0 {
		keys = []string{"tiger/osg/Ingress/a.example.org"}
	}
	ctx := context.Background()
	run, err := d.StartSyncRun(ctx, "abc123", "cfg", at(t0))
	if err != nil {
		t.Fatal(err)
	}
	var recs []model.EndpointRecord
	for _, k := range keys {
		recs = append(recs, record(k))
	}
	if _, err := d.UpsertEndpoints(ctx, recs, at(t0)); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishSyncRun(ctx, run, db.SyncRunResult{Status: db.SyncOK, RootsOK: 1}, at(t0)); err != nil {
		t.Fatal(err)
	}
}

type put struct {
	path    string
	headers http.Header
	body    []byte
}

// fakeS3 records PUTs; fail (when set) returns a status for a request path.
type fakeS3 struct {
	mu   sync.Mutex
	puts []put
	fail func(path string) int
	srv  *httptest.Server
}

func newFakeS3(t *testing.T, fail func(string) int) *fakeS3 {
	f := &fakeS3{fail: fail}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.fail != nil {
			if st := f.fail(r.URL.Path); st != 0 {
				w.WriteHeader(st)
				_, _ = w.Write([]byte("<Error><Code>AccessDenied</Code></Error>"))
				return
			}
		}
		b, _ := io.ReadAll(r.Body)
		f.puts = append(f.puts, put{path: r.URL.EscapedPath(), headers: r.Header.Clone(), body: b})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeS3) paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, p := range f.puts {
		out = append(out, p.path)
	}
	return out
}

func TestSignS3KnownAnswer(t *testing.T) {
	// "Example: GET Object" from the AWS S3 API reference (Signature Version 4, header auth).
	u, _ := url.Parse("https://examplebucket.s3.amazonaws.com/test.txt")
	h := SignS3(SignInput{ //nolint:gosec // AWS's published example credentials
		Method: "GET", URL: u, Region: "us-east-1",
		AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		PayloadHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		Headers:     map[string]string{"Range": "bytes=0-9"},
		Now:         at("2013-05-24T00:00:00Z"),
	})
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
		"SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, " +
		"Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if h["authorization"] != want || h["x-amz-date"] != "20130524T000000Z" {
		t.Errorf("headers = %v", h)
	}
	if _, ok := h["host"]; ok {
		t.Error("host header returned")
	}
}

func TestObjectURL(t *testing.T) {
	u, _ := ObjectURL(target("https://s3.example.org"), "daily/2026-12-05/inventory.db.gz")
	if u.String() != "https://s3.example.org/inv-backup/osgdev/daily/2026-12-05/inventory.db.gz" {
		t.Errorf("url = %s", u)
	}
	noPrefix := target("https://s3.example.org")
	noPrefix.Prefix = ""
	u, _ = ObjectURL(noPrefix, "a b/c+d")
	if u.String() != "https://s3.example.org/inv-backup/a%20b/c%2Bd" {
		t.Errorf("url = %s", u)
	}
}

func TestPutObjectError(t *testing.T) {
	s3 := newFakeS3(t, func(string) int { return 403 })
	err := PutObject(context.Background(), s3.srv.Client(), target(s3.srv.URL), "latest/x", []byte("x"), "text/plain", time.Now())
	want := "PUT " + s3.srv.URL + "/inv-backup/osgdev/latest/x: HTTP 403 AccessDenied"
	if err == nil || err.Error() != want || regexp.MustCompile("SECRET|AKID").MatchString(err.Error()) {
		t.Errorf("err = %v", err)
	}
}

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestMakeSnapshotBeforeSync(t *testing.T) {
	s, err := MakeSnapshot(context.Background(), openDB(t, ":memory:"), t.TempDir(), at(t0))
	if err != nil || s != nil {
		t.Errorf("snapshot %v, %v", s, err)
	}
}

func TestMakeSnapshot(t *testing.T) {
	ctx := context.Background()
	scratch := t.TempDir()
	d := openDB(t, filepath.Join(scratch, "live.db"))
	synced(t, d, "tiger/osg/Ingress/a.example.org", "tiger/osg/Ingress/b.example.org")
	snap, err := MakeSnapshot(ctx, d, filepath.Join(scratch, "tmp"), at(t0))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range snap.Files {
		names = append(names, f.Name)
	}
	if !slices.Equal(names, []string{"inventory.db.gz", "inventory.json.gz", "manifest.json"}) {
		t.Errorf("files %v", names)
	}
	if left, _ := os.ReadDir(filepath.Join(scratch, "tmp")); len(left) != 0 {
		t.Errorf("scratch left %v", left)
	}
	restored := filepath.Join(scratch, "restore")
	if err := os.Mkdir(restored, 0o750); err != nil {
		t.Fatal(err)
	}
	dbFile := filepath.Join(restored, "inventory.db")
	if err := os.WriteFile(dbFile, gunzip(t, snap.Files[0].Body), 0o600); err != nil {
		t.Fatal(err)
	}
	checkRestored(t, dbFile, []string{"tiger/osg/Ingress/a.example.org", "tiger/osg/Ingress/b.example.org"})
	if entries, _ := os.ReadDir(restored); len(entries) != 1 {
		t.Errorf("restore dir %v (a -wal or -shm appeared?)", entries)
	}
	var doc struct {
		Commit    string            `json:"commit"`
		Endpoints []json.RawMessage `json:"endpoints"`
	}
	if err := json.Unmarshal(gunzip(t, snap.Files[1].Body), &doc); err != nil || doc.Commit != "abc123" || len(doc.Endpoints) != 2 {
		t.Errorf("export %+v %v", doc, err)
	}
	var m struct {
		CreatedAt     string                     `json:"createdAt"`
		Commit        string                     `json:"commit"`
		Endpoints     int                        `json:"endpoints"`
		SchemaVersion int                        `json:"schemaVersion"`
		Files         map[string]json.RawMessage `json:"files"`
	}
	if err := json.Unmarshal(snap.Files[2].Body, &m); err != nil {
		t.Fatal(err)
	}
	if m.CreatedAt != t0 || m.Commit != "abc123" || m.Endpoints != 2 || m.SchemaVersion != db.SchemaVersion {
		t.Errorf("manifest %+v", m)
	}
	want := `{"sha256":"` + snap.Files[0].SHA256 + `","bytes":` + strconv.Itoa(len(snap.Files[0].Body)) + `}`
	var compact bytes.Buffer
	_ = json.Compact(&compact, m.Files["inventory.db.gz"])
	if compact.String() != want || !strings.HasPrefix(string(snap.Files[2].Body), "{\n  \"createdAt\"") || !strings.HasSuffix(string(snap.Files[2].Body), "}\n") {
		t.Errorf("manifest =\n%s", snap.Files[2].Body)
	}
}

// checkRestored opens a restored snapshot read-only and checks its journal mode and endpoints.
func checkRestored(t *testing.T, dbFile string, keys []string) {
	t.Helper()
	ctx := context.Background()
	c, err := db.OpenReadOnly(ctx, dbFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	var mode string
	if err := c.SQL().QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil || mode != "delete" {
		t.Errorf("journal mode %q, %v", mode, err)
	}
	rows, err := c.SQL().QueryContext(ctx, "SELECT key FROM endpoints ORDER BY key")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var k string
		_ = rows.Scan(&k)
		got = append(got, k)
	}
	if !slices.Equal(got, keys) {
		t.Errorf("endpoints %v", got)
	}
}

func TestUploadSnapshotOrder(t *testing.T) {
	ctx := context.Background()
	d := openDB(t, ":memory:")
	synced(t, d)
	snap, err := MakeSnapshot(ctx, d, t.TempDir(), at(t0))
	if err != nil {
		t.Fatal(err)
	}
	s3 := newFakeS3(t, nil)
	_, objects, err := UploadSnapshot(ctx, s3.srv.Client(), snap, target(s3.srv.URL), time.Now)
	if err != nil || objects != 6 {
		t.Fatalf("objects %d, %v", objects, err)
	}
	base := "/inv-backup/osgdev"
	want := []string{
		base + "/daily/2026-12-05/inventory.db.gz", base + "/daily/2026-12-05/inventory.json.gz", base + "/daily/2026-12-05/manifest.json",
		base + "/latest/inventory.db.gz", base + "/latest/inventory.json.gz", base + "/latest/manifest.json",
	}
	if got := s3.paths(); !slices.Equal(got, want) {
		t.Errorf("puts %v", got)
	}
	h := s3.puts[0].headers
	if !regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=AKID/\d{8}/us-east-1/s3/aws4_request, `).MatchString(h.Get("Authorization")) ||
		h.Get("X-Amz-Content-Sha256") != snap.Files[0].SHA256 || h.Get("Content-Type") != "application/gzip" {
		t.Errorf("headers %v", h)
	}
}

func deps(s3 *fakeS3, now string) Deps {
	return Deps{Target: target("https://s3.example.org"), Interval: 6 * time.Hour, ScratchDir: os.TempDir(),
		Now: func() time.Time { return at(now) }, HTTP: redirectTo(s3.srv)}
}

// redirectTo sends every request to the test server, whatever the URL's host.
func redirectTo(srv *httptest.Server) *http.Client {
	u, _ := url.Parse(srv.URL)
	return &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.URL.Scheme, r.URL.Host = u.Scheme, u.Host
		return srv.Client().Transport.RoundTrip(r)
	})}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func backupStatus(t *testing.T, d *db.DB) *model.BackupStatus {
	t.Helper()
	st, err := d.GetStatus(context.Background(), at(t0))
	if err != nil {
		t.Fatal(err)
	}
	return st.Backup
}

func once(t *testing.T, d *db.DB, dp Deps) time.Duration {
	t.Helper()
	wait, err := Once(context.Background(), d, dp)
	if err != nil {
		t.Fatal(err)
	}
	return wait
}

func TestOnceWaitsForFirstSync(t *testing.T) {
	d := openDB(t, ":memory:")
	s3 := newFakeS3(t, nil)
	if wait := once(t, d, deps(s3, t0)); wait != time.Minute || len(s3.puts) != 0 {
		t.Errorf("wait %v, puts %d", wait, len(s3.puts))
	}
	if b := backupStatus(t, d); b == nil || b.Target != "https://s3.example.org/inv-backup/osgdev" || b.LastOK != nil || b.LastError != nil {
		t.Errorf("status %+v", b)
	}
}

func TestOnceInterval(t *testing.T) {
	ctx := context.Background()
	d := openDB(t, ":memory:")
	synced(t, d)
	s3 := newFakeS3(t, nil)
	if wait := once(t, d, deps(s3, t0)); wait != 6*time.Hour || len(s3.puts) != 6 {
		t.Errorf("wait %v, puts %d", wait, len(s3.puts))
	}
	if v, _ := d.GetState(ctx, db.StateBackupLastOK); v == nil || *v != t0 {
		t.Errorf("last ok %v", v)
	}
	// Two hours later (say, after a restart): four hours to go, nothing uploaded.
	if wait := once(t, d, deps(s3, "2026-12-05T12:00:00.000Z")); wait != 4*time.Hour || len(s3.puts) != 6 {
		t.Errorf("wait %v, puts %d", wait, len(s3.puts))
	}
	once(t, d, deps(s3, "2026-12-05T16:00:00.000Z"))
	if len(s3.puts) != 12 {
		t.Errorf("puts %d", len(s3.puts))
	}
}

func TestOnceFailure(t *testing.T) {
	d := openDB(t, ":memory:")
	synced(t, d)
	if wait := once(t, d, deps(newFakeS3(t, func(string) int { return 403 }), t0)); wait != RetryAfter {
		t.Errorf("wait %v", wait)
	}
	b := backupStatus(t, d)
	want := t0 + " PUT https://s3.example.org/inv-backup/osgdev/daily/2026-12-05/inventory.db.gz: HTTP 403 AccessDenied"
	if b.LastError == nil || *b.LastError != want || b.LastOK != nil {
		t.Errorf("status %+v", b)
	}
	once(t, d, deps(newFakeS3(t, nil), "2026-12-05T10:15:00.000Z"))
	if b := backupStatus(t, d); b.LastOK == nil || *b.LastOK != "2026-12-05T10:15:00.000Z" || b.LastError != nil {
		t.Errorf("status %+v", b)
	}
}

func TestStatusWithoutTarget(t *testing.T) {
	d := openDB(t, ":memory:")
	_ = d.DeleteState(context.Background(), db.StateBackupTarget)
	if b := backupStatus(t, d); b != nil {
		t.Errorf("status %+v", b)
	}
}

// TestLiveS3 runs against a real S3 service when BACKUP_TEST_S3_URL is set, e.g. MinIO:
// BACKUP_TEST_S3_URL=http://127.0.0.1:9000/inv-backup/test BACKUP_TEST_S3_KEY=minio BACKUP_TEST_S3_SECRET=... go test ./internal/backup
func TestLiveS3(t *testing.T) {
	live := os.Getenv("BACKUP_TEST_S3_URL")
	if live == "" {
		t.Skip("BACKUP_TEST_S3_URL is not set")
	}
	ctx := context.Background()
	u, err := url.Parse(live)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	region := os.Getenv("BACKUP_TEST_S3_REGION")
	if region == "" {
		region = "us-east-1"
	}
	tg := Target{Endpoint: u.Scheme + "://" + u.Host, Bucket: parts[0], Prefix: strings.Join(parts[1:], "/"), Region: region,
		AccessKeyID: os.Getenv("BACKUP_TEST_S3_KEY"), SecretAccessKey: os.Getenv("BACKUP_TEST_S3_SECRET")}
	d := openDB(t, ":memory:")
	synced(t, d)
	snap, err := MakeSnapshot(ctx, d, t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := UploadSnapshot(ctx, http.DefaultClient, snap, tg, time.Now); err != nil {
		t.Fatal(err)
	}
	get := func(key string) []byte {
		ou, _ := ObjectURL(tg, key)
		h := SignS3(SignInput{Method: "GET", URL: ou, Region: tg.Region, AccessKeyID: tg.AccessKeyID, SecretAccessKey: tg.SecretAccessKey,
			PayloadHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", Now: time.Now()})
		req, _ := http.NewRequestWithContext(ctx, "GET", ou.String(), nil)
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("GET %s: %d %s", key, resp.StatusCode, b)
		}
		return b
	}
	man := get("latest/manifest.json")
	dbGz := get("latest/inventory.db.gz")
	if !bytes.Equal(man, snap.Files[2].Body) || !bytes.Equal(dbGz, snap.Files[0].Body) {
		t.Error("downloaded snapshot differs")
	}
	// The downloaded copy checks against its manifest and opens read-only on its own.
	var m struct {
		Endpoints int `json:"endpoints"`
		Files     map[string]struct {
			SHA256 string `json:"sha256"`
			Bytes  int    `json:"bytes"`
		} `json:"files"`
	}
	if err := json.Unmarshal(man, &m); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(dbGz)
	if f := m.Files["inventory.db.gz"]; f.SHA256 != hex.EncodeToString(sum[:]) || f.Bytes != len(dbGz) {
		t.Errorf("manifest %+v does not match the download", f)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "inventory.db")
	if err := os.WriteFile(file, gunzip(t, dbGz), 0o600); err != nil {
		t.Fatal(err)
	}
	checkRestored(t, file, []string{"tiger/osg/Ingress/a.example.org"})
	if m.Endpoints != 1 {
		t.Errorf("manifest endpoints %d", m.Endpoints)
	}
}
