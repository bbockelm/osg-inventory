package worker

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
)

func TestRunTopologyErrorRecorded(t *testing.T) {
	var logs syncBuffer
	env := testEnv(t)
	env.Topology = &config.TopologyConfig{RepoPath: filepath.Join(t.TempDir(), "no-checkout"), Interval: time.Hour}
	w := &Worker{Env: env, Log: NewLogger(&logs)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- w.Run(ctx) }()
	waitFor(t, func() bool { return logs.has("topology.error") })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	d, err := db.OpenReadOnly(context.Background(), env.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	st, err := d.GetTopologyStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.LastError == nil || !strings.Contains(*st.LastError, "no-checkout") || st.Commit != nil {
		t.Errorf("topology status %+v", st)
	}
}
