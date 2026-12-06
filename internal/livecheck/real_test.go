package livecheck

import (
	"context"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// TestRealNetwork probes the endpoints of a real inventory database over the network. It runs
// only when LIVECHECK_REAL_DB names a database file, which it migrates and writes the results
// to (use a copy). LIVECHECK_REAL_OUT, when set, receives the report as JSON.
func TestRealNetwork(t *testing.T) {
	file := os.Getenv("LIVECHECK_REAL_DB")
	if file == "" {
		t.Skip("LIVECHECK_REAL_DB is not set")
	}
	ctx := context.Background()
	d, err := db.Open(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	run, err := Run(ctx, d, Deps{Prober: &Prober{}, Concurrency: 2, Log: slog.New(slog.NewTextHandler(os.Stderr, nil))})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("run %+v", run)
	rep, err := Report(ctx, d, Filter{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("counts %v", rep.Counts)
	if out := os.Getenv("LIVECHECK_REAL_OUT"); out != "" {
		b, err := model.MarshalJSONIndent(rep, "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, b, 0o600); err != nil { //nolint:gosec // G703: a path the developer running the test chose
			t.Fatal(err)
		}
	}
}
