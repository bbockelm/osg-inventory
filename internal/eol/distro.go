package eol

import (
	"regexp"
	"strings"

	"github.com/djw8605/osg-inventory/internal/model"
)

// distroProducts maps os-release IDs to endoflife.date products.
var distroProducts = map[string]string{
	"rhel":          "rhel",
	"almalinux":     "almalinux",
	"rocky":         "rocky-linux",
	"centos":        "centos",
	"ol":            "oracle-linux",
	"fedora":        "fedora",
	"debian":        "debian",
	"ubuntu":        "ubuntu",
	"alpine":        "alpine-linux",
	"amzn":          "amazon-linux",
	"opensuse-leap": "opensuse",
	"sles":          "sles",
	"scientific":    "scientific-linux",
}

// distroProduct returns the product of an OS release: os-release's ID mapped as above (CentOS
// Stream reports ID centos), else a product named by the ID itself.
func distroProduct(c *Catalog, r *model.OSRelease) *model.EOLProduct {
	id := strings.ToLower(r.ID)
	if id == "centos" && strings.Contains(strings.ToLower(r.Name+" "+r.PrettyName), "stream") {
		return c.Product("centos-stream")
	}
	if name, ok := distroProducts[id]; ok {
		return c.Product(name)
	}
	if p := c.Product(id); p != nil && p.Category == "os" {
		return p
	}
	return nil
}

// rpmVendors are the rpm Vendor tags (lowercase substrings) of each distribution's own
// packages, as syft reads them from the rpm database.
var rpmVendors = map[string][]string{
	"rhel":             {"red hat"},
	"almalinux":        {"almalinux"},
	"rocky-linux":      {"rocky"},
	"centos":           {"centos"},
	"centos-stream":    {"centos"},
	"oracle-linux":     {"oracle"},
	"fedora":           {"fedora project"},
	"amazon-linux":     {"amazon"},
	"opensuse":         {"suse"},
	"sles":             {"suse"},
	"scientific-linux": {"scientific linux", "fermi"},
}

// enterpriseLinux are the RHEL-family products, where vendor "Fedora Project" means EPEL.
var enterpriseLinux = map[string]bool{
	"rhel": true, "almalinux": true, "rocky-linux": true, "centos": true, "centos-stream": true,
	"oracle-linux": true, "scientific-linux": true,
}

var distroFamily = map[string]string{
	"rhel": "rpm", "almalinux": "rpm", "rocky-linux": "rpm", "centos": "rpm", "centos-stream": "rpm",
	"oracle-linux": "rpm", "fedora": "rpm", "amazon-linux": "rpm", "opensuse": "rpm", "sles": "rpm",
	"scientific-linux": "rpm", "debian": "deb", "ubuntu": "deb", "alpine-linux": "apk",
}

// thirdPartyDeb matches deb versions third-party repositories use: the PostgreSQL apt
// repository (pgdg), Launchpad PPAs, and the "~<codename>" or "~debian.12" suffixes of vendor
// repositories (nginx.org, Docker). Debian's own updates use "+debNuM" or "~debNuM".
var thirdPartyDeb = regexp.MustCompile(`(?i)pgdg|ppa\d|~(debian|ubuntu)\.|~(jessie|stretch|buster|bullseye|bookworm|trixie|forky|xenial|bionic|focal|jammy|noble|oracular|plucky|questing|resolute)\b`)

// distroMaintainer matches maintainers of the distributions' own deb packages.
var distroMaintainer = regexp.MustCompile(`(?i)(debian\.org|ubuntu\.com|canonical\.com|launchpad\.net|alioth)`)

// origin says whether the distribution (product) built a package; when it did not, label says
// where it came from. known is false when the SBOM lacks what the decision needs.
func origin(pkg model.OSPackage, product string, haveFacts bool) (covered, known bool, label string) {
	family := distroFamily[product]
	if family != "" && pkg.Type != family {
		return false, true, pkg.Type + " package in a " + family + "-based image"
	}
	switch pkg.Type {
	case "rpm":
		if !haveFacts {
			return false, false, "rpm vendor not recorded"
		}
		v := strings.ToLower(strings.TrimSpace(pkg.Vendor))
		if v == "" {
			return false, true, "rpm without a vendor"
		}
		for _, tok := range rpmVendors[product] {
			if strings.Contains(v, tok) {
				return true, true, ""
			}
		}
		if enterpriseLinux[product] && v == "fedora project" {
			return false, true, "EPEL (vendor Fedora Project)"
		}
		return false, true, "vendor " + pkg.Vendor
	case "deb":
		if thirdPartyDeb.MatchString(pkg.Version) {
			return false, true, "version " + pkg.Version + " is from a third-party repository"
		}
		if !strings.Contains(stripEpoch(pkg.Version), "-") && pkg.Maintainer != "" && !distroMaintainer.MatchString(pkg.Maintainer) {
			return false, true, "maintainer " + pkg.Maintainer
		}
		return true, true, ""
	case "apk":
		return true, true, ""
	}
	return false, true, pkg.Type + " package"
}

func stripEpoch(v string) string { return epochPrefix.ReplaceAllString(strings.TrimSpace(v), "") }

// upstreamVersion is the upstream part of a package version: without epoch, without the
// distribution's release ("1:1.1.1k-12.el8_9" gives "1.1.1k", "3.0.13-0ubuntu3.4" gives
// "3.0.13", "1.26.3-r0" gives "1.26.3") and without "+dfsg"-style or "~" suffixes.
func upstreamVersion(v string) string {
	v = stripEpoch(v)
	if i := strings.LastIndex(v, "-"); i > 0 {
		v = v[:i]
	}
	if i := strings.IndexAny(v, "+~"); i > 0 {
		v = v[:i]
	}
	return strings.ToLower(v)
}

// consistentVersions reports whether a component version and a package version name the same
// release: equal upstream parts, or one a prefix of the other not followed by a digit ("1.25"
// and "1.25.3", "1.1.1" and "1.1.1k", not "1.2" and "1.20").
func consistentVersions(component, pkg string) bool {
	a := upstreamVersion(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(component), "v"), "V"))
	b := upstreamVersion(pkg)
	if a == "" || b == "" {
		return false
	}
	return a == b || prefixAtBoundary(a, b) || prefixAtBoundary(b, a)
}

func prefixAtBoundary(short, long string) bool {
	if !strings.HasPrefix(long, short) || len(long) == len(short) {
		return false
	}
	next := long[len(short)]
	return next < '0' || next > '9'
}

// releasePackages name the package whose version is the distribution release, for images
// whose SBOM predates OS facts.
var releasePackages = map[string]model.OSRelease{
	"redhat-release":        {ID: "rhel", Name: "Red Hat Enterprise Linux"},
	"almalinux-release":     {ID: "almalinux", Name: "AlmaLinux"},
	"rocky-release":         {ID: "rocky", Name: "Rocky Linux"},
	"centos-release":        {ID: "centos", Name: "CentOS Linux"},
	"centos-stream-release": {ID: "centos", Name: "CentOS Stream"},
	"oraclelinux-release":   {ID: "ol", Name: "Oracle Linux Server"},
	"fedora-release-common": {ID: "fedora", Name: "Fedora Linux"},
	"alpine-release":        {ID: "alpine", Name: "Alpine Linux"},
}

// sbomPackage is an entry of sboms.packages_json.
type sbomPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Type    string `json:"type"`
}

// inferDistro guesses the OS release from release packages (redhat-release, alpine-release,
// Debian's base-files) when syft's os-release reading was not recorded. Ubuntu's base-files
// version does not give the release, so Ubuntu images stay unknown.
func inferDistro(pkgs []sbomPackage) (*model.OSRelease, string) {
	for _, p := range pkgs {
		r, ok := releasePackages[p.Name]
		if !ok || (p.Type != "rpm" && p.Type != "apk") {
			continue
		}
		v := upstreamVersion(p.Version)
		if v == "" {
			continue
		}
		r.VersionID = v
		return &r, p.Name
	}
	for _, p := range pkgs {
		if p.Type == "deb" && p.Name == "base-files" && !strings.Contains(p.Version, "ubuntu") {
			if v := upstreamVersion(p.Version); numericPrefix.MatchString(v) {
				return &model.OSRelease{ID: "debian", Name: "Debian GNU/Linux", VersionID: numericPrefix.FindString(v)}, p.Name
			}
		}
	}
	return nil, ""
}

func distroLabel(r *model.OSRelease) string {
	if r.VersionID == "" {
		return r.ID
	}
	return r.ID + " " + r.VersionID
}
