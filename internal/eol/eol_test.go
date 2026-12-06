package eol

import (
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// now is the day the fixture catalogue (testdata/products-full.json, a trimmed copy of
// endoflife.date's /products/full) was fetched.
var now = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

var fixture = sync.OnceValues(func() (*Catalogue, error) {
	b, err := os.ReadFile("testdata/products-full.json")
	if err != nil {
		return nil, err
	}
	return ParseFull(b)
})

func catalog(t *testing.T) *Catalog {
	t.Helper()
	cat, err := fixture()
	if err != nil {
		t.Fatal(err)
	}
	return NewCatalog(cat.Products)
}

func TestParseFull(t *testing.T) {
	cat, err := fixture()
	if err != nil {
		t.Fatal(err)
	}
	if cat.GeneratedAt == "" || len(cat.Products) < 50 {
		t.Fatalf("catalogue: %q, %d products", cat.GeneratedAt, len(cat.Products))
	}
	c := NewCatalog(cat.Products)
	rhel := c.Product("redhat") // an alias
	if rhel == nil || rhel.Name != "rhel" {
		t.Fatalf("alias redhat: %+v", rhel)
	}
	r := Cycle(rhel, "8.10")
	if r == nil || r.Name != "8" || r.EOLFrom != "2029-05-31" || r.EOESFrom != "2033-05-31" {
		t.Errorf("rhel 8: %+v", r)
	}
	if c.Product("scientific-linux") == nil {
		t.Error("extra product scientific-linux missing")
	}
	for _, bad := range []string{`{`, `{"result":[]}`, `{"result":[{"name":"x"}]}`} {
		if _, err := ParseFull([]byte(bad)); err == nil {
			t.Errorf("ParseFull(%s): no error", bad)
		}
	}
}

func TestCycle(t *testing.T) {
	c := catalog(t)
	cases := []struct{ product, version, want string }{
		{"tomcat", "9.0.124", "9.0"},
		{"tomcat", "v10.1.2", "10.1"},
		{"rhel", "8.10", "8"},
		{"alpine-linux", "3.21.3", "3.21"},
		{"openssl", "1.1.1k", "1.1.1"},
		{"openssl", "3.0.13", "3.0"},
		{"python", "3.12.16", "3.12"},
		{"nginx", "1:1.27.5-1~bookworm", "1.27"},
		{"ubuntu", "22.04", "22.04"},
		{"amazon-linux", "2023.6.20250101", "2023"},
		{"python", "1.5.2", ""},
		{"tomcat", "latest", ""},
		{"tomcat", "", ""},
	}
	for _, tc := range cases {
		got := ""
		if r := Cycle(c.Product(tc.product), tc.version); r != nil {
			got = r.Name
		}
		if got != tc.want {
			t.Errorf("Cycle(%s, %q) = %q, want %q", tc.product, tc.version, got, tc.want)
		}
	}
}

func TestReleaseStatus(t *testing.T) {
	cases := []struct {
		r          model.EOLRelease
		want, date string
	}{
		{model.EOLRelease{EOLFrom: "2026-12-05"}, StatusEOL, "2026-12-05"},
		{model.EOLRelease{EOLFrom: "2027-03-01"}, StatusApproaching, "2027-03-01"},
		{model.EOLRelease{EOLFrom: "2028-01-01", IsEOL: true}, StatusSupported, "2028-01-01"},
		{model.EOLRelease{IsEOL: true}, StatusEOL, ""},
		{model.EOLRelease{}, StatusSupported, ""},
	}
	for _, tc := range cases {
		if st, d := releaseStatus(&tc.r, now); st != tc.want || d != tc.date {
			t.Errorf("releaseStatus(%+v) = %s %s, want %s %s", tc.r, st, d, tc.want, tc.date)
		}
	}
}

func TestOrigin(t *testing.T) {
	cases := []struct {
		name     string
		pkg      model.OSPackage
		product  string
		facts    bool
		covered  bool
		known    bool
		labelHas string
	}{
		{"rhel rpm", model.OSPackage{Name: "openssl", Version: "1:1.1.1k-14.el8_6", Type: "rpm", Vendor: "Red Hat, Inc."}, "rhel", true, true, true, ""},
		{"alma rpm", model.OSPackage{Name: "acl", Version: "2.4.0-1.el9_8", Type: "rpm", Vendor: "AlmaLinux"}, "almalinux", true, true, true, ""},
		{"centos 7 rpm", model.OSPackage{Name: "acl", Type: "rpm", Vendor: "CentOS"}, "centos", true, true, true, ""},
		{"epel", model.OSPackage{Name: "davix-libs", Version: "0.8.10-1.el9", Type: "rpm", Vendor: "Fedora Project"}, "almalinux", true, false, true, "EPEL"},
		{"fedora's own", model.OSPackage{Name: "bash", Type: "rpm", Vendor: "Fedora Project"}, "fedora", true, true, true, ""},
		{"osg koji", model.OSPackage{Name: "xrootd", Version: "1:5.9.7-1.2.osg25.el9", Type: "rpm", Vendor: "Koji"}, "almalinux", true, false, true, "vendor Koji"},
		{"no vendor", model.OSPackage{Name: "gpg-pubkey", Type: "rpm"}, "rhel", true, false, true, "without a vendor"},
		{"rpm before facts", model.OSPackage{Name: "openssl", Type: "rpm"}, "rhel", false, false, false, ""},
		{"debian", model.OSPackage{Name: "libssl3t64", Version: "3.5.9-1~deb13u1", Type: "deb", Maintainer: "Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>"}, "debian", true, true, true, ""},
		{"debian native", model.OSPackage{Name: "adduser", Version: "3.152", Type: "deb", Maintainer: "Debian Adduser Developers <adduser@packages.debian.org>"}, "debian", true, true, true, ""},
		{"nginx.org deb", model.OSPackage{Name: "nginx", Version: "1.27.5-1~bookworm", Type: "deb", Maintainer: "NGINX Packaging <nginx-packaging@f5.com>"}, "debian", true, false, true, "third-party"},
		{"docker deb", model.OSPackage{Name: "docker-ce", Version: "5:27.0.3-1~debian.12~bookworm", Type: "deb"}, "debian", true, false, true, "third-party"},
		{"pgdg deb", model.OSPackage{Name: "postgresql-16", Version: "16.4-1.pgdg120+1", Type: "deb"}, "debian", true, false, true, "third-party"},
		{"vendor deb without revision", model.OSPackage{Name: "grafana", Version: "12.4.1", Type: "deb", Maintainer: "contact@grafana.com"}, "ubuntu", true, false, true, "maintainer"},
		{"debian security update", model.OSPackage{Name: "openssl", Version: "3.0.15-1~deb12u1", Type: "deb"}, "debian", true, true, true, ""},
		{"ubuntu", model.OSPackage{Name: "openssl", Version: "3.0.13-0ubuntu3.4", Type: "deb", Maintainer: "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>"}, "ubuntu", true, true, true, ""},
		{"alpine", model.OSPackage{Name: "nginx", Version: "1.27.5-r1", Type: "apk"}, "alpine-linux", true, true, true, ""},
		{"rpm in debian", model.OSPackage{Name: "x", Type: "rpm", Vendor: "Red Hat, Inc."}, "debian", true, false, true, "rpm package"},
	}
	for _, tc := range cases {
		covered, known, label := origin(tc.pkg, tc.product, tc.facts)
		if covered != tc.covered || known != tc.known || !strings.Contains(label, tc.labelHas) {
			t.Errorf("%s: origin = %v %v %q, want %v %v ~%q", tc.name, covered, known, label, tc.covered, tc.known, tc.labelHas)
		}
	}
}

func TestConsistentVersions(t *testing.T) {
	cases := []struct {
		comp, pkg string
		want      bool
	}{
		{"1.1.1k", "1:1.1.1k-14.el8_6", true},
		{"1.1.1", "1:1.1.1k-14.el8_6", true},
		{"3.6.8", "3.6.8-69.el8_10", true},
		{"v1.27.5", "1.27.5-r1", true},
		{"1.25", "1.25.3-1~bookworm", true},
		{"3.0.13", "3.0.13-0ubuntu3.4", true},
		{"17.0.20.1", "1:17.0.20.1.1-1.2.el9.alma.1", true},
		{"1.2", "1.20.1-1.el9", false},
		{"3.12.16", "3.13.5-2", false},
		{"", "1.0-1", false},
	}
	for _, tc := range cases {
		if got := consistentVersions(tc.comp, tc.pkg); got != tc.want {
			t.Errorf("consistentVersions(%q, %q) = %v", tc.comp, tc.pkg, got)
		}
	}
}

// Images as syft records them (vendors, versions and module labels from real images).
var (
	rhel8 = &Image{Digest: "sha256:rhel8", HaveSbom: true, Facts: &model.OSFacts{
		Distro: &model.OSRelease{ID: "rhel", VersionID: "8.10", Name: "Red Hat Enterprise Linux"},
		Packages: []model.OSPackage{
			{Name: "openssl", Version: "1:1.1.1k-14.el8_6", Type: "rpm", Vendor: "Red Hat, Inc."},
			{Name: "openssl-libs", Version: "1:1.1.1k-14.el8_6", Type: "rpm", Vendor: "Red Hat, Inc."},
			{Name: "platform-python", Version: "3.6.8-69.el8_10", Type: "rpm", Vendor: "Red Hat, Inc."},
			{Name: "nodejs", Version: "1:18.20.8-1.module+el8.10.0+23091+f8fc3a53", Type: "rpm", Vendor: "Red Hat, Inc.", Module: "nodejs:18:8100020250506132245:489197e6"},
			{Name: "nginx", Version: "1.29.1-1.el8.ngx", Type: "rpm", Vendor: "Nginx, Inc."},
			{Name: "supervisor", Version: "4.2.0-1.el8", Type: "rpm", Vendor: "Fedora Project"},
		},
	}}
	centos7 = &Image{Digest: "sha256:c7", HaveSbom: true, Facts: &model.OSFacts{
		Distro: &model.OSRelease{ID: "centos", VersionID: "7", Name: "CentOS Linux"},
		Packages: []model.OSPackage{
			{Name: "openssl-libs", Version: "1:1.0.2k-19.el7", Type: "rpm", Vendor: "CentOS"},
		},
	}}
	debian13 = &Image{Digest: "sha256:d13", HaveSbom: true, Facts: &model.OSFacts{
		Distro: &model.OSRelease{ID: "debian", VersionID: "13.8", Name: "Debian GNU/Linux"},
		Packages: []model.OSPackage{
			{Name: "libssl3t64", Version: "3.5.9-1~deb13u1", Type: "deb", Maintainer: "Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>"},
			{Name: "nginx", Version: "1.27.5-1~trixie", Type: "deb", Maintainer: "NGINX Packaging <nginx-packaging@f5.com>"},
		},
	}}
	// alma9Old was catalogued before OS facts were kept: only sboms.packages_json.
	alma9Old = &Image{Digest: "sha256:a9", HaveSbom: true, Packages: []sbomPackage{
		{Name: "almalinux-release", Version: "9.8-1.el9", Type: "rpm"},
		{Name: "httpd", Version: "2.4.62-13.el9_8.9", Type: "rpm"},
	}}
	alpine321Old = &Image{Digest: "sha256:al", HaveSbom: true, Packages: []sbomPackage{
		{Name: "alpine-release", Version: "3.21.3-r0", Type: "apk"},
		{Name: "nginx", Version: "1.27.5-r1", Type: "apk"},
	}}
	static = &Image{Digest: "sha256:static", HaveSbom: true, Facts: &model.OSFacts{Packages: []model.OSPackage{}}}
)

func comp(name, version string, mods ...func(*model.Component)) model.Component {
	c := model.Component{Container: "app", Name: name, Confidence: model.ConfidenceHigh}
	if version != "" {
		c.Version = &version
	}
	for _, m := range mods {
		m(&c)
	}
	return c
}

func evaluate(t *testing.T, img *Image, comps ...model.Component) []model.EOLEvaluation {
	t.Helper()
	id := int64(7)
	ep := &model.EndpointView{EndpointRow: model.EndpointRow{ID: 3, CurrentScanID: &id}, Scanned: true, Digests: map[string]string{"app": img.Digest}, Components: comps}
	return catalog(t).Evaluate(ep, map[string]*Image{img.Digest: img}, now)
}

func deref2(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func TestEvaluate(t *testing.T) {
	type want struct {
		status, basis, product, cycle, eolDate, reasonHas string
	}
	cases := []struct {
		name string
		img  *Image
		comp model.Component
		os   want
		want want
	}{
		{
			// The case the rules exist for: upstream OpenSSL 1.1.1 is end-of-life, RHEL 8's is not.
			"openssl 1.1.1 from RHEL 8", rhel8, comp("openssl", "1.1.1k"),
			want{StatusSupported, BasisDistro, "rhel", "8", "2029-05-31", ""},
			want{StatusDistroSupported, BasisDistro, "rhel", "8", "2029-05-31", "backports"},
		},
		{
			"python 3.6 is RHEL 8's platform-python", rhel8, comp("python", "3.6.8"),
			want{}, want{StatusDistroSupported, BasisDistro, "rhel", "8", "2029-05-31", "platform-python"},
		},
		{
			"AppStream module stream", rhel8, comp("nodejs", "18.20.8"),
			want{}, want{StatusUnknown, BasisDistroModule, "rhel", "8", "2029-05-31", "Upstream Node.js 18 reached its end of life on 2025-04-30"},
		},
		{
			"third-party rpm repository", rhel8, comp("nginx", "1.29.1"),
			want{}, want{StatusEOL, BasisThirdParty, "nginx", "1.29", "2026-05-13", "vendor Nginx, Inc."},
		},
		{
			"EPEL package without a lifecycle", rhel8, comp("supervisor", "4.2.0"),
			want{}, want{StatusUnknown, BasisThirdParty, "", "", "", "EPEL"},
		},
		{
			"upstream build beside the distribution's package", rhel8, comp("openssl", "3.0.13"),
			want{}, want{StatusEOL, BasisUpstream, "openssl", "3.0", "2026-09-07", "a different version"},
		},
		{
			"CentOS 7", centos7, comp("openssl", "1.0.2k"),
			want{StatusEOL, BasisDistro, "centos", "7", "2024-06-30", ""},
			want{StatusEOL, BasisDistro, "centos", "7", "2024-06-30", "CentOS 7 reached its end of life"},
		},
		{
			"Debian package", debian13, comp("openssl", "3.5.9"),
			want{StatusSupported, BasisDistro, "debian", "13", "2030-06-30", ""},
			want{StatusDistroSupported, BasisDistro, "debian", "13", "2030-06-30", ""},
		},
		{
			"nginx.org deb", debian13, comp("nginx", "1.27.5"),
			want{}, want{StatusEOL, BasisThirdParty, "nginx", "1.27", "2025-06-24", "third-party"},
		},
		{
			"python built from source on Debian", debian13, comp("python", "3.12.16"),
			want{}, want{StatusSupported, BasisUpstream, "python", "3.12", "2028-10-31", "Not installed from a distribution package"},
		},
		{
			"no product", debian13, comp("pelican", "7.27.0"),
			want{}, want{StatusUnknown, BasisNone, "", "", "", "no lifecycle for pelican"},
		},
		{
			"unverified version", debian13, comp("tomcat", "8.5.1", func(c *model.Component) { c.Unverified = true }),
			want{}, want{StatusUnknown, BasisUpstream, "tomcat", "", "", "unverified"},
		},
		{
			"no version", debian13, comp("tomcat", ""),
			want{}, want{StatusUnknown, BasisUpstream, "tomcat", "", "", "no version"},
		},
		{
			"old SBOM: rpm origin unknown", alma9Old, comp("httpd", "2.4.62"),
			want{StatusSupported, BasisDistro, "almalinux", "9", "2032-05-31", "inferred from the almalinux-release package"},
			want{StatusUnknown, BasisDistro, "", "", "", "before package vendors were kept"},
		},
		{
			"old SBOM: apk needs no origin", alpine321Old, comp("nginx", "1.27.5"),
			want{StatusEOL, BasisDistro, "alpine-linux", "3.21", "2026-11-01", ""},
			want{StatusEOL, BasisDistro, "alpine-linux", "3.21", "2026-11-01", ""},
		},
		{
			"static image", static, comp("traefik", "2.10.7"),
			want{StatusUnknown, BasisDistro, "", "", "", "no OS release"},
			want{StatusEOL, BasisUpstream, "traefik", "2.10", "2024-02-12", ""},
		},
	}
	check := func(t *testing.T, what string, e model.EOLEvaluation, w want) {
		t.Helper()
		if w == (want{}) {
			return
		}
		got := want{e.Status, e.Basis, deref2(e.Product), deref2(e.Cycle), deref2(e.EOLDate), w.reasonHas}
		if got != w || !strings.Contains(e.Reason, w.reasonHas) {
			t.Errorf("%s = %+v\nreason %q\nwant %+v", what, got, e.Reason, w)
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			evs := evaluate(t, tc.img, tc.comp)
			if len(evs) != 2 || evs[0].Kind != KindOS || evs[1].Kind != KindComponent {
				t.Fatalf("evaluations: %+v", evs)
			}
			for _, e := range evs {
				if e.EndpointID != 3 || e.ScanID != 7 || e.Container != "app" || e.Digest != tc.img.Digest {
					t.Errorf("identity: %+v", e)
				}
			}
			check(t, "os", evs[0], tc.os)
			check(t, "component", evs[1], tc.want)
		})
	}
}

func TestEvaluateWithoutSbom(t *testing.T) {
	evs := evaluate(t, &Image{Digest: "sha256:none"}, comp("tomcat", "9.0.85"))
	if evs[0].Status != StatusUnknown || !strings.Contains(evs[0].Reason, "no stored SBOM") {
		t.Errorf("os: %+v", evs[0])
	}
	if evs[1].Status != StatusApproaching || evs[1].Basis != BasisUpstream || deref2(evs[1].EOLDate) != "2027-03-31" {
		t.Errorf("component: %+v", evs[1])
	}
	unscanned := &model.EndpointView{}
	if got := catalog(t).Evaluate(unscanned, nil, now); got != nil {
		t.Errorf("unscanned endpoint: %+v", got)
	}
}

func TestHostOS(t *testing.T) {
	c := catalog(t)
	cases := []struct {
		in, status, product, cycle, reasonHas string
	}{
		{"AlmaLinux9", StatusSupported, "almalinux", "9", ""},
		{"CentOS7", StatusEOL, "centos", "7", "2024-06-30"},
		{"CentOS8", StatusEOL, "centos", "8", ""},
		{"RedHat8", StatusSupported, "rhel", "8", ""},
		{"Rocky9", StatusSupported, "rocky-linux", "9", ""},
		{"SL7", StatusEOL, "scientific-linux", "7", ""},
		{"Debian11", StatusEOL, "debian", "11", ""},
		{"Ubuntu22", StatusApproaching, "ubuntu", "22.04", "taken as the LTS release 22.04"},
		{"Ubuntu 24.04.1 LTS", StatusSupported, "ubuntu", "24.04", ""},
		{"Rocky Linux 8.10 (Green Obsidian)", StatusSupported, "rocky-linux", "8", ""},
		{"CentOS Stream 9", StatusApproaching, "centos-stream", "9", ""},
		{"AmazonLinux2023", StatusSupported, "amazon-linux", "2023", ""},
		{"Windows", StatusUnknown, "", "", "No version"},
		{"Plan9 4", StatusUnknown, "", "", "No endoflife.date lifecycle"},
		{"Ubuntu21", StatusUnknown, "ubuntu", "", "no LTS release"},
		{"", StatusUnknown, "", "", ""},
	}
	for _, tc := range cases {
		got := c.HostOS(tc.in, now)
		if got.Status != tc.status || got.Product != tc.product || got.Cycle != tc.cycle || !strings.Contains(got.Reason, tc.reasonHas) {
			t.Errorf("HostOS(%q) = %+v, want %s %s %s ~%q", tc.in, got, tc.status, tc.product, tc.cycle, tc.reasonHas)
		}
	}
}

func TestOverridesParse(t *testing.T) {
	c := catalog(t)
	for name, o := range builtin.Components {
		if o.Product != "" && c.Product(o.Product) == nil {
			t.Errorf("products.json: %s maps to %s, which the catalogue lacks", name, o.Product)
		}
		if o.Product != "" && o.NoProduct {
			t.Errorf("products.json: %s has both product and noProduct", name)
		}
	}
}
