package eol

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"
)

// TestLiveCatalogue fetches the real catalogue. It runs only with EOL_LIVE_TEST=1.
func TestLiveCatalogue(t *testing.T) {
	if os.Getenv("EOL_LIVE_TEST") != "1" {
		t.Skip("set EOL_LIVE_TEST=1 to fetch from endoflife.date")
	}
	cat, err := Fetch(context.Background(), &http.Client{Timeout: time.Minute}, DefaultAPI)
	if err != nil {
		t.Fatal(err)
	}
	c := NewCatalog(cat.Products)
	t.Logf("%d products, generated %s", len(cat.Products), cat.GeneratedAt)
	for _, name := range distroProducts {
		if c.Product(name) == nil {
			t.Errorf("distribution product %s missing", name)
		}
	}
	for comp, o := range builtin.Components {
		if o.Product != "" && c.Product(o.Product) == nil {
			t.Errorf("products.json: %s maps to %s, which endoflife.date lacks", comp, o.Product)
		}
	}
	for _, s := range []string{"AlmaLinux9", "CentOS7", "Ubuntu22"} {
		h := c.HostOS(s, time.Now())
		t.Logf("%s: %s %s %s (%s)", s, h.Product, h.Cycle, h.Status, h.Reason)
	}
}
