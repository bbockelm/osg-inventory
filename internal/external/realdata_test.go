package external

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
)

// TestRealData reconciles the external endpoints of a real database (one a worker filled with
// Topology and observations) and logs what it did. It only runs when EXTERNAL_REALDATA_DB is
// set, and writes to that file:
//
//	EXTERNAL_REALDATA_DB=<copy of a db file> go test ./internal/external/ -run TestRealData -v
func TestRealData(t *testing.T) {
	path := os.Getenv("EXTERNAL_REALDATA_DB")
	if path == "" {
		t.Skip("EXTERNAL_REALDATA_DB is not set")
	}
	ctx := context.Background()
	d, err := db.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	for i := range 2 {
		run, err := Reconcile(ctx, d, Options{Force: true, Now: time.Now})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("run %d: %+v", i+1, run)
	}
}
