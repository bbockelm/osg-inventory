package dbtest

import (
	"context"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/external"
)

// External stores the Topology and Observe fixtures and lists their services as external
// endpoints at T0 + 1h: KeyExternalCE (TOPO-CE, registered, not observed), KeyExternalOrigin
// (TOPO-WEB, registered) and the observed, unregistered CEs, access point, origin and cache.
func External(t testing.TB, d *db.DB) {
	t.Helper()
	Topology(t, d)
	Observe(t, d)
	if _, err := external.Reconcile(context.Background(), d, external.Options{Now: func() time.Time { return T0.Add(time.Hour) }}); err != nil {
		t.Fatal(err)
	}
}

// Keys of the external endpoints External lists.
const (
	KeyExternalCE      = "external/ce/ce.example.org"
	KeyExternalOrigin  = "external/origin/a.example.org"
	KeyExternalCE1     = "external/ce/ce1.example.org"
	KeyExternalCE2     = "external/ce/ce2.example.org"
	KeyExternalAP      = "external/ap/ap1.example.edu"
	KeyExternalPOrigin = "external/origin/origin1.example.org"
	KeyExternalCache   = "external/cache/cache1.example.org"
)
