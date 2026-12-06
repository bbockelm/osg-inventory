package worker

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
)

func TestEventPruneInterval(t *testing.T) {
	for keep, want := range map[time.Duration]time.Duration{
		365 * 24 * time.Hour: 24 * time.Hour,
		24 * time.Hour:       24 * time.Hour,
		time.Hour:            time.Hour,
	} {
		if got := eventPruneInterval(keep); got != want {
			t.Errorf("eventPruneInterval(%v) = %v, want %v", keep, got, want)
		}
	}
}

func TestEventPruneStep(t *testing.T) {
	ctx := context.Background()
	d := openDB(t)
	day := 24 * time.Hour
	for _, at := range []time.Time{t1.Add(-40 * day), t1.Add(-31 * day), t1.Add(-29 * day), t1} {
		if err := d.AppendEvent(ctx, db.Event{At: at, Kind: "changed", Source: "test", EndpointKey: "k"}); err != nil {
			t.Fatal(err)
		}
	}
	var logs bytes.Buffer
	w := &Worker{Log: slog.New(slog.NewTextHandler(&logs, nil)), Now: func() time.Time { return t1 }}
	next, err := w.eventPruneStep(d, 30*day)(ctx)
	if err != nil || next != 0 {
		t.Fatal(next, err)
	}
	res, err := d.ListChanges(ctx, db.ChangeQuery{Limit: 10})
	if err != nil || len(res.Changes) != 2 {
		t.Errorf("kept %+v %v", res.Changes, err)
	}
	if !strings.Contains(logs.String(), "events.pruned deleted=2") {
		t.Errorf("log %q", logs.String())
	}
}
