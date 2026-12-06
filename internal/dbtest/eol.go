package dbtest

import (
	"context"
	"testing"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// EOLCatalog stores a two-product endoflife.date catalogue (fetched at T0): tomcat 9.0
// (supported until 2027-12-31) and nginx 1.25 (end of life 2024-05-29). The fixture's tomcat
// 9.0.85 then evaluates as supported and its nginx 1.25.3 as end-of-life.
func EOLCatalog(t testing.TB, d *db.DB) {
	t.Helper()
	products := []model.EOLProduct{
		{Name: "tomcat", Label: "Apache Tomcat", Category: "server-app", Aliases: []string{}, Identifiers: []model.EOLIdentifier{},
			Releases: []model.EOLRelease{{Name: "9.0", EOLFrom: "2027-12-31", IsMaintained: true}}},
		{Name: "nginx", Label: "nginx", Category: "server-app", Aliases: []string{},
			Identifiers: []model.EOLIdentifier{{Type: "purl", ID: "pkg:deb/debian/nginx"}},
			Releases:    []model.EOLRelease{{Name: "1.25", EOLFrom: "2024-05-29", IsEOL: true}}},
	}
	if err := d.ReplaceEOLCatalog(context.Background(), products, db.EOLCatalogMeta{Source: "https://eol.test/api/v1", GeneratedAt: T0String, FetchedAt: T0}); err != nil {
		t.Fatal(err)
	}
}
