package sync

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
)

// TestRealData syncs a real GitOps checkout into a database, for comparing against what an
// earlier worker stored. It only runs when SYNC_REALDATA_DB is set:
//
//	SYNC_REALDATA_DB=<db file> SYNC_REALDATA_REPO=<checkout> SYNC_REALDATA_CONFIG=<inventory.yaml> \
//	SYNC_REALDATA_WORKDIR=<dir> go test ./internal/sync/ -run TestRealData -v
//
// The checkout is only read (REPO_PATH mode). For a multi-repository config, give the checkouts
// as SYNC_REALDATA_REPO_PATHS=name=path,name=path (REPO_PATHS mode); includes are fetched.
func TestRealData(t *testing.T) {
	dbPath := os.Getenv("SYNC_REALDATA_DB")
	if dbPath == "" {
		t.Skip("SYNC_REALDATA_DB is not set")
	}
	workDir := os.Getenv("SYNC_REALDATA_WORKDIR")
	if workDir == "" {
		workDir = t.TempDir()
	}
	env := config.WorkerEnv{
		InventoryConfig: os.Getenv("SYNC_REALDATA_CONFIG"),
		RepoPath:        os.Getenv("SYNC_REALDATA_REPO"),
		RepoPaths:       os.Getenv("SYNC_REALDATA_REPO_PATHS"),
		WorkDir:         workDir,
	}
	ctx := context.Background()
	d, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	deps := NewDeps(env)
	if os.Getenv("SYNC_REALDATA_FORCE") != "" {
		// Re-render even though the commit and config are unchanged.
		deps.RenderRetry = 1
		if _, err := d.SQL().ExecContext(ctx, "UPDATE sync_runs SET roots_failed=max(roots_failed,1)"); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Run(ctx, d, deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("result: %+v (db %s, helm cache %s)", res, dbPath, filepath.Join(workDir, "helm"))
}
