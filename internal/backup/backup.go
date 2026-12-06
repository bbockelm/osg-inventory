package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/export"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/ordjson"
)

// RetryAfter is how soon a failed backup is tried again (unless the interval is shorter).
const RetryAfter = 15 * time.Minute

// File is one object of a snapshot.
type File struct {
	Name        string
	Body        []byte
	ContentType string
	SHA256      string
}

// Snapshot is a consistent copy of the database, the JSON export and a manifest.
type Snapshot struct {
	CreatedAt string
	Commit    string
	Files     []File
}

func newFile(name string, body []byte, contentType string) File {
	sum := sha256.Sum256(body)
	return File{Name: name, Body: body, ContentType: contentType, SHA256: hex.EncodeToString(sum[:])}
}

func gzipBytes(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, 6)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(b); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type fileSum struct {
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

type manifest struct {
	CreatedAt     string          `json:"createdAt"`
	Commit        string          `json:"commit"`
	SchemaVersion int             `json:"schemaVersion"`
	Endpoints     int             `json:"endpoints"`
	Files         *ordjson.Object `json:"files"`
}

// MakeSnapshot copies the database (standalone, rollback journal: it needs no -wal or -shm
// file) and renders the whole inventory as the JSON export, both gzipped, plus a manifest with
// their checksums. It returns nil before the first successful sync.
func MakeSnapshot(ctx context.Context, d *db.DB, scratchDir string, now time.Time) (*Snapshot, error) {
	sync, err := d.LastSuccessfulSync(ctx)
	if err != nil || sync == nil {
		return nil, err
	}
	if err := os.MkdirAll(scratchDir, 0o750); err != nil {
		return nil, fmt.Errorf("backup scratch directory: %w", err)
	}
	cp := filepath.Join(scratchDir, fmt.Sprintf("backup-%d-%d.db", os.Getpid(), now.UnixMilli()))
	_ = os.Remove(cp)
	defer func() { _ = os.Remove(cp) }()
	// VACUUM INTO reads in one transaction: the copy matches a single moment while the worker
	// keeps writing.
	if err := d.VacuumInto(ctx, cp); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(cp) //nolint:gosec // our own scratch file
	if err != nil {
		return nil, fmt.Errorf("read database copy: %w", err)
	}
	dbGz, err := gzipBytes(raw)
	if err != nil {
		return nil, err
	}
	inv, err := d.GetInventory(ctx, model.InventoryParams{}, now)
	if err != nil {
		return nil, err
	}
	ectx := export.Context{RepoURL: inv.Header.RepoURL, CommitSha: inv.Header.CommitSha}
	if ectx.TopologyRepoURL, ectx.TopologyCommit, err = d.TopologySource(ctx); err != nil {
		return nil, err
	}
	js, err := export.JSON(&inv, ectx)
	if err != nil {
		return nil, err
	}
	jsonGz, err := gzipBytes([]byte(js))
	if err != nil {
		return nil, err
	}
	version, err := d.UserVersion(ctx)
	if err != nil {
		return nil, err
	}
	files := []File{newFile("inventory.db.gz", dbGz, "application/gzip"), newFile("inventory.json.gz", jsonGz, "application/gzip")}
	sums := ordjson.NewObject()
	for _, f := range files {
		sums.Set(f.Name, fileSum{SHA256: f.SHA256, Bytes: len(f.Body)})
	}
	created := model.FormatTime(now)
	m, err := model.MarshalJSONIndent(manifest{CreatedAt: created, Commit: sync.CommitSha, SchemaVersion: version, Endpoints: inv.Header.Total, Files: sums}, "  ")
	if err != nil {
		return nil, err
	}
	files = append(files, newFile("manifest.json", append(m, '\n'), "application/json"))
	return &Snapshot{CreatedAt: created, Commit: sync.CommitSha, Files: files}, nil
}

// SnapshotKeys are the directories a snapshot is written to: a dated copy (one per UTC day,
// the day's last wins), then latest/.
func SnapshotKeys(createdAt string) []string {
	return []string{"daily/" + createdAt[:10], "latest"}
}

// UploadSnapshot uploads a snapshot. latest/ is written last and each manifest after its files,
// so a manifest never points at a half-written set.
func UploadSnapshot(ctx context.Context, hc *http.Client, snap *Snapshot, t Target, now func() time.Time) (bytesOut, objects int, err error) {
	var ordered []File
	var man []File
	for _, f := range snap.Files {
		if f.Name == "manifest.json" {
			man = append(man, f)
		} else {
			ordered = append(ordered, f)
		}
	}
	ordered = append(ordered, man...)
	for _, dir := range SnapshotKeys(snap.CreatedAt) {
		for _, f := range ordered {
			if err := PutObject(ctx, hc, t, dir+"/"+f.Name, f.Body, f.ContentType, now()); err != nil {
				return bytesOut, objects, err
			}
			bytesOut += len(f.Body)
			objects++
		}
	}
	return bytesOut, objects, nil
}

// Deps is what Once needs.
type Deps struct {
	Target     Target
	Interval   time.Duration
	ScratchDir string
	Now        func() time.Time
	HTTP       *http.Client
	Log        *slog.Logger
}

// Once is one turn of the backup loop; it returns the delay until the next turn. The time of
// the last good backup is kept in the database, so a restarted worker does not upload again
// until one is due. Upload failures are recorded for /status and retried after RetryAfter; the
// error is only for database failures.
func Once(ctx context.Context, d *db.DB, deps Deps) (time.Duration, error) {
	log := deps.Log
	if log == nil {
		log = slog.Default()
	}
	hc := deps.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	if err := d.SetState(ctx, db.StateBackupTarget, deps.Target.Describe()); err != nil {
		return 0, err
	}
	last, err := d.GetState(ctx, db.StateBackupLastOK)
	if err != nil {
		return 0, err
	}
	now := deps.Now()
	if last != nil {
		if t, err := model.ParseTime(*last); err == nil {
			if wait := t.Add(deps.Interval).Sub(now); wait > 0 {
				return wait, nil
			}
		}
	}
	started := time.Now()
	fail := func(err error) (time.Duration, error) {
		if serr := d.SetState(ctx, db.StateBackupLastError, model.FormatTime(now)+" "+err.Error()); serr != nil {
			return 0, serr
		}
		log.Error("backup.error", "target", deps.Target.Describe(), "error", err.Error())
		return min(RetryAfter, deps.Interval), nil
	}
	snap, err := MakeSnapshot(ctx, d, deps.ScratchDir, now)
	if err != nil {
		return fail(err)
	}
	if snap == nil {
		log.Info("backup.skipped", "reason", "no finished sync yet")
		return time.Minute, nil
	}
	n, objects, err := UploadSnapshot(ctx, hc, snap, deps.Target, time.Now)
	if err != nil {
		return fail(err)
	}
	if err := d.SetState(ctx, db.StateBackupLastOK, model.FormatTime(now)); err != nil {
		return 0, err
	}
	if err := d.DeleteState(ctx, db.StateBackupLastError); err != nil {
		return 0, err
	}
	log.Info("backup.done", "target", deps.Target.Describe(), "commit", snap.Commit, "bytes", n, "objects", objects,
		"seconds", int(time.Since(started).Round(time.Second).Seconds()))
	return deps.Interval, nil
}
