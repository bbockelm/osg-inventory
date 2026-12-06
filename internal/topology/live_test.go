package topology

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
)

// TestLiveSync clones the real topology repository from GitHub, ingests it, fetches again (no
// change) and checks the result. It needs the network: set TOPOLOGY_LIVE_TEST=1 to run it.
// TOPOLOGY_LIVE_DB names a copy of an inventory database to ingest into (it is migrated and
// written); the test then logs how many of its endpoints match Topology resources.
func TestLiveSync(t *testing.T) {
	if os.Getenv("TOPOLOGY_LIVE_TEST") == "" {
		t.Skip("set TOPOLOGY_LIVE_TEST=1 to clone the real topology repository")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "inventory.db")
	if p := os.Getenv("TOPOLOGY_LIVE_DB"); p != "" {
		dbPath = p
	}
	d, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	o := Options{RepoURL: DefaultRepoURL, Branch: DefaultBranch, Dir: filepath.Join(tmp, "topology")}
	start := time.Now()
	r, err := Sync(ctx, d, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("first sync %s: %+v", time.Since(start).Round(time.Millisecond), r)
	if r.Skipped || r.Resources < 500 || r.Services < 500 {
		t.Fatalf("unexpected first sync: %+v", r)
	}
	start = time.Now()
	r2, err := Sync(ctx, d, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("second sync %s: %+v", time.Since(start).Round(time.Millisecond), r2)
	if !r2.Skipped || r2.Commit != r.Commit {
		t.Fatalf("second sync should skip the same commit: %+v", r2)
	}
	st, err := d.GetTopologyStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("status: commit=%s time=%s counts=%+v warnings=%d", *st.Commit, *st.CommitTime, st.Counts, len(st.Warnings))
	for _, w := range st.Warnings {
		t.Log("warning:", w)
	}
	links, err := Links(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("links: %d, unmatched endpoints: %d", len(links.Links), len(links.Unmatched))
	for _, l := range links.Links {
		t.Logf("link: %s -> %s (%s, %v, ports %v)", l.Host, l.Resource, l.Match, l.ServiceTypes, l.Ports)
	}
}
