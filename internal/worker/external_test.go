package worker

import (
	"context"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/model"
)

// runUntil starts the worker and stops it once done reports true.
func runUntil(t *testing.T, w *Worker, done func() bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error)
	go func() { errc <- w.Run(ctx) }()
	waitFor(t, done)
	cancel()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

func TestRunExternal(t *testing.T) {
	env := testEnv(t)
	d, err := db.Open(context.Background(), env.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	dbtest.Topology(t, d)
	dbtest.Observe(t, d)
	_ = d.Close()

	var logs syncBuffer
	env.External = &config.ExternalConfig{Interval: time.Hour}
	now := func() time.Time { return dbtest.T0.Add(time.Hour) }
	runUntil(t, &Worker{Env: env, Log: NewLogger(&logs), Now: now}, func() bool { return logs.has("external.done") })
	count := func() int {
		t.Helper()
		d, err := db.OpenReadOnly(context.Background(), env.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = d.Close() }()
		inv, err := d.GetInventory(context.Background(), model.InventoryParams{Origin: model.OriginExternal}, now())
		if err != nil {
			t.Fatal(err)
		}
		return len(inv.Rows)
	}
	if n := count(); n != 7 {
		t.Fatalf("external endpoints = %d", n)
	}

	// Turned off, the worker removes them.
	var offLogs syncBuffer
	env.External = nil
	runUntil(t, &Worker{Env: env, Log: NewLogger(&offLogs), Now: now}, func() bool { return offLogs.has("external.disabled") })
	if n := count(); n != 0 {
		t.Errorf("external endpoints after turning off = %d", n)
	}
}
