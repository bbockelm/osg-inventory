package sync

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

func (f *fixture) changes(q db.ChangeQuery) []model.ChangeEvent {
	f.t.Helper()
	q.Limit = 1000
	res, err := f.db.ListChanges(context.Background(), q)
	if err != nil {
		f.t.Fatal(err)
	}
	return res.Changes
}

func TestSyncRecordsEvents(t *testing.T) {
	f := newFixture(t)
	f.run()
	added := f.changes(db.ChangeQuery{})
	if len(added) != 4 {
		t.Fatalf("first sync: %d events", len(added))
	}
	for _, e := range added {
		if e.Kind != model.EventAdded || e.SyncRunID == nil || *e.SyncRunID != 1 || e.Commit != "c1" || e.EndpointID == nil {
			t.Errorf("first sync event %+v", e)
		}
	}

	// A sync that renders the same endpoints (the config file changed) records nothing.
	fh, err := os.OpenFile(f.cfgPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fh.WriteString("\n# touched\n")
	_ = fh.Close()
	if f.run().Skipped {
		t.Fatal("sync skipped")
	}
	if n := len(f.changes(db.ChangeQuery{})); n != 4 {
		t.Errorf("a no-op sync recorded events: %d", n)
	}

	// A ConfigMap change: the context hash changes and the mounted contents are redacted.
	cm := filepath.Join(f.repo, "manifests/base/web/configmap.yaml")
	b, err := os.ReadFile(cm) // #nosec G304 -- test fixture
	if err != nil {
		t.Fatal(err)
	}
	f.write("manifests/base/web/configmap.yaml", strings.Replace(string(b), "listen 8080", "listen 8081", 1))
	f.commit = "c2"
	f.run()
	changed := f.changes(db.ChangeQuery{Kinds: []string{model.EventChanged}})
	if len(changed) != 1 || changed[0].EndpointKey != "tiger/osg/Ingress/web/web.example.org" || changed[0].Commit != "c2" || *changed[0].SyncRunID != 3 {
		t.Fatalf("changed events %+v", changed)
	}
	var fields []string
	for _, c := range changed[0].Changes {
		fields = append(fields, c.Field)
		if strings.Contains(string(c.Before)+string(c.After), "listen") {
			t.Errorf("change shows ConfigMap contents: %+v", c)
		}
	}
	if fields[0] != "contextHash" || !changed[0].Changes[len(fields)-1].Redacted ||
		!strings.HasSuffix(fields[len(fields)-1], ".configMapData") {
		t.Errorf("changed fields %v", fields)
	}

	// The collector goes away.
	if err := os.Remove(filepath.Join(f.repo, "manifests/production/collector.yaml")); err != nil {
		t.Fatal(err)
	}
	f.write("manifests/production/kustomization.yaml", "namespace: osg\nresources:\n  - ../base/web\n  - ingress.yaml\n")
	f.commit = "c3"
	f.run()
	removed := f.changes(db.ChangeQuery{Kinds: []string{model.EventRemoved}})
	if len(removed) != 1 || removed[0].EndpointKey != "tiger/osg/Service/collector" || removed[0].Commit != "c3" ||
		removed[0].Summary != "removed: collector.example.org" {
		t.Errorf("removed events %+v", removed)
	}
}
