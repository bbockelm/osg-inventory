package worker

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

type refusingCollector struct{}

func (refusingCollector) Query(context.Context, string, string, []string, func(*classad.ClassAd) error) error {
	return errors.New("DENIED")
}

func TestRunObserves(t *testing.T) {
	dir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"name":"o1","type":"Origin","url":"https://o1.example.org:8443","version":"7.27.2"}]`))
	}))
	defer dir.Close()
	var logs syncBuffer
	env := testEnv(t)
	env.Observe = &config.ObserveConfig{Interval: time.Hour, Retention: time.Hour, CECollector: "ce.example.org:9619",
		PelicanDirectors: []string{dir.URL}}
	w := &Worker{Env: env, Log: NewLogger(&logs), ObserveCollector: refusingCollector{}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- w.Run(ctx) }()
	polled := func(source string) map[string]any {
		for _, e := range logs.events() {
			if e["event"] == "observe.poll" && e["source"] == source {
				return e
			}
		}
		return nil
	}
	waitFor(t, func() bool { return polled("pelican") != nil })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	d, err := db.OpenReadOnly(context.Background(), env.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	res, err := d.GetObservations(context.Background(), model.ObservationsParams{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Sources) != 2 || res.Sources[0].Source != "ce" || res.Sources[0].Latest.Status != db.ObserveFailed ||
		res.Sources[1].Latest.Status != db.ObserveOK {
		t.Errorf("sources %+v", res.Sources)
	}
	if len(res.Observations) != 2 { // the director and its origin
		t.Errorf("observations %+v", res.Observations)
	}
	if e := polled("ce"); e == nil || e["error"] != "query schedd ads from ce.example.org:9619: DENIED" || e["status"] != "failed" {
		t.Errorf("ce poll log %v", e)
	}
}
