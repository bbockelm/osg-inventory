package worker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
)

func TestRunEOL(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "eol", "testdata", "products-full.json"))
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/products/full" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	defer api.Close()
	var logs syncBuffer
	env := testEnv(t)
	env.EOL = &config.EOLConfig{API: api.URL + "/api/v1", RefreshInterval: 24 * time.Hour}
	w := &Worker{Env: env, Log: NewLogger(&logs), HTTP: api.Client()}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- w.Run(ctx) }()
	waitFor(t, func() bool { return logs.has("eol.refreshed") && logs.has("eol.evaluated") })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	d, err := db.OpenReadOnly(context.Background(), env.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if v, _ := d.GetState(context.Background(), db.StateEOLFetchedAt); v == nil {
		t.Error("catalogue not stored")
	}
}
