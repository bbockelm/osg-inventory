// Package eol evaluates end-of-life status from the endoflife.date catalogue (API v1): of each
// image's operating system, of each software component the scans found, and of an external
// host's operating system string.
//
// The worker refreshes a SQLite cache of the catalogue (Refresh) and recomputes the stored
// evaluations when their inputs change (Recompute); the web server and the MCP tools read the
// stored evaluations (BuildReport) and never call endoflife.date.
//
// Rules (see Evaluate):
//
//   - A component installed from a distribution package (rpm, deb, apk in the image's SBOM)
//     built by the image's distribution follows the distribution release's lifecycle, with its
//     backports, not upstream's: openssl 1.1.1 from RHEL 8 is supported as long as RHEL 8 is
//     (status distro-supported, basis distro). An rpm belonging to an AppStream module stream
//     has a shorter lifecycle of its own that the catalogue does not carry (basis distro-module,
//     status unknown unless the distribution release itself is past its end of life).
//   - A distribution package the distribution did not build (EPEL, the OSG repository and
//     other third-party repositories in a RHEL-family image, recognised by the rpm Vendor; deb
//     repositories recognised by their version conventions) is not covered by the distribution:
//     it is judged by upstream's lifecycle (basis third-party).
//   - Anything else (tarballs, language packages, static binaries, upstream images) follows the
//     upstream product's release cycle (basis upstream).
//   - Each image's operating system release gets its own row (kind os).
//   - A component maps to a product only by exact name, alias, purl identifier or the
//     checked-in table in products.json, and needs a trusted version; otherwise its status is
//     unknown. Nothing is reported as end-of-life from a name match alone.
package eol

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// Statuses.
const (
	StatusSupported       = "supported"
	StatusApproaching     = "approaching"
	StatusEOL             = "eol"
	StatusDistroSupported = "distro-supported"
	StatusUnknown         = "unknown"
)

// Bases: which lifecycle a status comes from.
const (
	BasisDistro       = "distro"
	BasisDistroModule = "distro-module"
	BasisThirdParty   = "third-party"
	BasisUpstream     = "upstream"
	BasisNone         = "none"
)

// Kinds of evaluation.
const (
	KindOS        = "os"
	KindComponent = "component"
)

// ApproachingWindow is how long before its end of life a release counts as approaching.
const ApproachingWindow = 180 * 24 * time.Hour

const dateLayout = "2006-01-02"

//go:embed products.json
var productsJSON []byte

type componentOverride struct {
	Product   string   `json:"product"`
	NoProduct bool     `json:"noProduct"`
	Packages  []string `json:"packages"`
	packageRE []*regexp.Regexp
}

type overrides struct {
	Components    map[string]*componentOverride `json:"components"`
	ExtraProducts []model.EOLProduct            `json:"extraProducts"`
}

// loadOverrides parses products.json; it is checked in and tested, so a parse error is a
// programming error.
func loadOverrides() *overrides {
	var o overrides
	if err := json.Unmarshal(productsJSON, &o); err != nil {
		panic(fmt.Sprintf("eol products.json: %v", err))
	}
	for name, c := range o.Components {
		for _, p := range c.Packages {
			c.packageRE = append(c.packageRE, regexp.MustCompile(p))
		}
		if name != strings.ToLower(name) {
			panic("eol products.json: component names must be lowercase: " + name)
		}
	}
	return &o
}

var builtin = loadOverrides()

// Catalog is the endoflife.date catalogue indexed for lookups, plus the extra products of
// products.json the catalogue lacks.
type Catalog struct {
	products map[string]*model.EOLProduct
	aliases  map[string]string
	// pkgNames maps a distribution package name (from rpm/deb/apk purl identifiers) to products.
	pkgNames map[string][]string
	// Size is the number of products endoflife.date returned (extras not counted).
	Size int
}

// NewCatalog indexes products.
func NewCatalog(products []model.EOLProduct) *Catalog {
	c := &Catalog{products: map[string]*model.EOLProduct{}, aliases: map[string]string{}, pkgNames: map[string][]string{}, Size: len(products)}
	add := func(p model.EOLProduct) {
		if _, dup := c.products[p.Name]; dup {
			return
		}
		c.products[p.Name] = &p
		for _, a := range p.Aliases {
			a = strings.ToLower(a)
			if _, taken := c.aliases[a]; !taken {
				c.aliases[a] = p.Name
			}
		}
		for _, id := range p.Identifiers {
			if id.Type != "purl" {
				continue
			}
			typ, name, ok := purlTypeName(id.ID)
			if ok && (typ == "rpm" || typ == "deb" || typ == "apk") {
				c.pkgNames[name] = appendUnique(c.pkgNames[name], p.Name)
			}
		}
	}
	for _, p := range products {
		add(p)
	}
	for _, p := range builtin.ExtraProducts {
		add(p)
	}
	return c
}

func appendUnique(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(xs, x)
}

// purlTypeName splits "pkg:rpm/redhat/nodejs" into "rpm" and "nodejs".
func purlTypeName(purl string) (typ, name string, ok bool) {
	rest, found := strings.CutPrefix(purl, "pkg:")
	if !found {
		return "", "", false
	}
	if i := strings.IndexAny(rest, "@?#"); i >= 0 {
		rest = rest[:i]
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 2 {
		return "", "", false
	}
	return strings.ToLower(parts[0]), strings.ToLower(parts[len(parts)-1]), true
}

// Product returns a product by name or alias, or nil.
func (c *Catalog) Product(name string) *model.EOLProduct {
	n := strings.ToLower(strings.TrimSpace(name))
	if p, ok := c.products[n]; ok {
		return p
	}
	if canonical, ok := c.aliases[n]; ok {
		return c.products[canonical]
	}
	return nil
}

// productFor maps a component name to a product: products.json first, then the product's
// exact name or alias. ok is false when the component has no product.
func (c *Catalog) productFor(component string) *model.EOLProduct {
	n := strings.ToLower(strings.TrimSpace(component))
	if o, ok := builtin.Components[n]; ok {
		if o.NoProduct {
			return nil
		}
		if o.Product != "" {
			return c.Product(o.Product)
		}
	}
	return c.Product(n)
}

// packageSuffixes are subpackage suffixes that still name the component itself (xrootd-server,
// davix-libs).
var packageSuffixes = []string{"-server", "-libs", "-core", "-common", "-daemon", "-bin"}

// packageMatcher reports whether a distribution package name is the component: the name
// itself, lib<name>, <name> with a subpackage suffix, a products.json pattern, or an
// rpm/deb/apk purl identifier of the component's product.
func (c *Catalog) packageMatcher(component string) func(pkg string) bool {
	n := strings.ToLower(strings.TrimSpace(component))
	o := builtin.Components[n]
	product := c.productFor(n)
	return func(pkg string) bool {
		p := strings.ToLower(pkg)
		if p == n || p == "lib"+n {
			return true
		}
		for _, suffix := range packageSuffixes {
			if p == n+suffix {
				return true
			}
		}
		if o != nil {
			for _, re := range o.packageRE {
				if re.MatchString(p) {
					return true
				}
			}
		}
		if product != nil {
			for _, name := range c.pkgNames[p] {
				if name == product.Name {
					return true
				}
			}
		}
		return false
	}
}

var (
	leadingNonDigits = regexp.MustCompile(`^[A-Za-z_-]*`)
	numericPrefix    = regexp.MustCompile(`^\d+(\.\d+)*`)
	epochPrefix      = regexp.MustCompile(`^\d+:`)
)

// versionParts are the leading numeric components of a version: "v1.27.5" and "1.27.5-r0"
// give [1 27 5], "jdk-17.0.21.1+2" gives [17 0 21 1], "1.1.1k" gives [1 1 1].
func versionParts(v string) []string {
	v = strings.TrimSpace(v)
	v = epochPrefix.ReplaceAllString(v, "")
	v = leadingNonDigits.ReplaceAllString(v, "")
	m := numericPrefix.FindString(v)
	if m == "" {
		return nil
	}
	return strings.Split(m, ".")
}

func numericParts(name string) ([]string, bool) {
	parts := strings.Split(name, ".")
	for _, p := range parts {
		if _, err := strconv.Atoi(p); err != nil {
			return nil, false
		}
	}
	return parts, true
}

func samePart(a, b string) bool {
	x, err1 := strconv.Atoi(a)
	y, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil {
		return a == b
	}
	return x == y
}

// Cycle returns the release of product whose cycle the version belongs to: the cycle whose
// name is the longest dot-separated prefix of the version (9.0 for 9.0.124, 8 for 8.10), or
// nil.
func Cycle(p *model.EOLProduct, version string) *model.EOLRelease {
	if p == nil {
		return nil
	}
	vp := versionParts(version)
	var best *model.EOLRelease
	bestLen := 0
	for i := range p.Releases {
		r := &p.Releases[i]
		if strings.EqualFold(r.Name, strings.TrimSpace(version)) {
			return r
		}
		cp, ok := numericParts(r.Name)
		if !ok || len(cp) > len(vp) || len(cp) <= bestLen {
			continue
		}
		match := true
		for j := range cp {
			if !samePart(cp[j], vp[j]) {
				match = false
				break
			}
		}
		if match {
			best, bestLen = r, len(cp)
		}
	}
	return best
}

// releaseStatus is supported, approaching or eol for a release at now, with its end-of-life
// date ("" when the catalogue gives none).
func releaseStatus(r *model.EOLRelease, now time.Time) (string, string) {
	if r.EOLFrom != "" {
		if t, err := time.Parse(dateLayout, r.EOLFrom); err == nil {
			switch {
			case !now.Before(t):
				return StatusEOL, r.EOLFrom
			case t.Sub(now) <= ApproachingWindow:
				return StatusApproaching, r.EOLFrom
			default:
				return StatusSupported, r.EOLFrom
			}
		}
	}
	if r.IsEOL {
		return StatusEOL, r.EOLFrom
	}
	return StatusSupported, r.EOLFrom
}

func statusPhrase(status, eolDate string) string {
	switch status {
	case StatusEOL:
		if eolDate == "" {
			return "is past its end of life"
		}
		return "reached its end of life on " + eolDate
	case StatusApproaching:
		return "reaches its end of life on " + eolDate
	default:
		if eolDate == "" {
			return "has no announced end of life"
		}
		return "is supported until " + eolDate
	}
}
