package eol

import (
	"slices"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/search"
)

// Image is what the evaluation knows about one image digest.
type Image struct {
	Digest string
	// Facts are the OS release and distribution packages with their origin; nil when the image's
	// SBOM was recorded before scans kept them.
	Facts *model.OSFacts
	// Packages is the SBOM's package list (sboms.packages_json); used when Facts is nil.
	Packages []sbomPackage
	// HaveSbom is false when the digest has no stored SBOM.
	HaveSbom bool
}

// osInfo is an image's OS evaluation, which its distribution packages inherit.
type osInfo struct {
	release *model.OSRelease
	product *model.EOLProduct
	cycle   *model.EOLRelease
	status  string
	eolDate string
	// label is "almalinux 9.8"; empty when the OS is unknown.
	label string
}

func ptr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// osPackages are the distribution packages of an image, with origin facts when recorded.
func (img *Image) osPackages() []model.OSPackage {
	if img.Facts != nil {
		return img.Facts.Packages
	}
	var out []model.OSPackage
	for _, p := range img.Packages {
		if p.Type == "rpm" || p.Type == "deb" || p.Type == "apk" {
			out = append(out, model.OSPackage{Name: p.Name, Version: p.Version, Type: p.Type})
		}
	}
	return out
}

// evaluateOS evaluates an image's operating system release.
func (c *Catalog) evaluateOS(img *Image, now time.Time) (model.EOLEvaluation, osInfo) {
	ev := model.EOLEvaluation{Kind: KindOS, Digest: img.Digest, Status: StatusUnknown, Basis: BasisDistro}
	var info osInfo
	var release *model.OSRelease
	inferredFrom := ""
	switch {
	case !img.HaveSbom:
		ev.Name = "operating system"
		ev.Reason = "The image has no stored SBOM."
		return ev, info
	case img.Facts != nil:
		release = img.Facts.Distro
	default:
		release, inferredFrom = inferDistro(img.Packages)
	}
	if release == nil {
		ev.Name = "operating system"
		if img.Facts != nil {
			ev.Reason = "syft found no OS release in the image (scratch or distroless image, or static binaries)."
		} else {
			ev.Reason = "The SBOM was recorded before OS releases were kept and has no release package to infer it from; the next scan of the image records it."
		}
		return ev, info
	}
	info.release = release
	info.label = distroLabel(release)
	ev.Name = release.ID
	if release.Name != "" {
		ev.Name = release.Name
	}
	ev.Version = ptr(release.VersionID)
	ev.Distro = ptr(info.label)
	from := ""
	if inferredFrom != "" {
		from = " (inferred from the " + inferredFrom + " package)"
	}
	p := distroProduct(c, release)
	if p == nil {
		ev.Reason = "endoflife.date has no lifecycle for " + release.ID + from + "."
		return ev, info
	}
	ev.Product = ptr(p.Name)
	info.product = p
	if release.VersionID == "" {
		ev.Reason = p.Label + " without a VERSION_ID" + from + "."
		return ev, info
	}
	r := Cycle(p, release.VersionID)
	if r == nil {
		ev.Reason = "No " + p.Label + " release cycle matches " + release.VersionID + from + "."
		return ev, info
	}
	info.cycle = r
	info.status, info.eolDate = releaseStatus(r, now)
	ev.Cycle, ev.EOLDate, ev.Status = ptr(r.Name), ptr(info.eolDate), info.status
	ev.Reason = p.Label + " " + r.Name + " " + statusPhrase(info.status, info.eolDate) + from + "."
	return ev, info
}

// evaluateComponent evaluates one component of an image whose OS evaluation is osi.
func (c *Catalog) evaluateComponent(comp model.Component, img *Image, osi osInfo, now time.Time) model.EOLEvaluation {
	ev := model.EOLEvaluation{Kind: KindComponent, Name: comp.Name, Version: comp.Version, Status: StatusUnknown, Basis: BasisNone, Distro: ptr(osi.label)}
	if img != nil {
		ev.Digest = img.Digest
	}
	note := ""
	if img != nil && img.HaveSbom {
		match := c.packageMatcher(comp.Name)
		var named, same []model.OSPackage
		for _, p := range img.osPackages() {
			if match(p.Name) {
				named = append(named, p)
				if comp.Version == nil || consistentVersions(*comp.Version, p.Version) {
					same = append(same, p)
				}
			}
		}
		if len(same) > 0 {
			return c.distroPackaged(ev, comp, img, osi, same, now)
		}
		if len(named) > 0 {
			note = "The image also has the distribution package " + named[0].Name + " " + named[0].Version +
				", a different version, so this one was installed some other way. "
		}
	}
	return c.upstream(ev, comp, BasisUpstream, note+"Not installed from a distribution package: ", now)
}

// distroPackaged evaluates a component backed by distribution packages (candidates, the one
// built by the distribution preferred).
func (c *Catalog) distroPackaged(ev model.EOLEvaluation, comp model.Component, img *Image, osi osInfo, candidates []model.OSPackage, now time.Time) model.EOLEvaluation {
	product := ""
	if osi.product != nil {
		product = osi.product.Name
	}
	// Prefer a package the distribution built, and among those one of a module stream (the
	// shorter lifecycle).
	rank := func(covered bool, p model.OSPackage) int {
		switch {
		case covered && p.Module != "":
			return 0
		case covered:
			return 1
		default:
			return 2
		}
	}
	pkg := candidates[0]
	covered, known, label := origin(pkg, product, img.Facts != nil)
	for _, p := range candidates[1:] {
		cv, kn, lb := origin(p, product, img.Facts != nil)
		if rank(cv, p) < rank(covered, pkg) {
			pkg, covered, known, label = p, cv, kn, lb
		}
	}
	ev.Package = &pkg
	pkgDesc := pkg.Type + " " + pkg.Name + " " + pkg.Version
	switch {
	case osi.product == nil || osi.cycle == nil:
		ev.Basis = BasisDistro
		ev.Reason = "Installed from the distribution package " + pkgDesc + ", but the image's OS release is unknown or has no lifecycle in endoflife.date."
		return ev
	case !known:
		ev.Basis = BasisDistro
		ev.Reason = "Installed from the " + pkgDesc + " package; the SBOM was recorded before package vendors were kept, so whether " +
			osi.product.Label + " built it is unknown (the next scan of the image records it)."
		return ev
	case !covered:
		return c.upstream(ev, comp, BasisThirdParty, "Installed from "+pkgDesc+", "+label+", which "+osi.product.Label+" does not support: ", now)
	}
	ev.Product, ev.Cycle, ev.EOLDate = ptr(osi.product.Name), ptr(osi.cycle.Name), ptr(osi.eolDate)
	distro := osi.product.Label + " " + osi.cycle.Name
	if pkg.Module != "" {
		ev.Basis = BasisDistroModule
		stream := moduleStream(pkg.Module)
		if osi.status == StatusEOL {
			ev.Status = StatusEOL
			ev.Reason = "Installed from " + pkgDesc + " (module stream " + stream + "); " + distro + " " + statusPhrase(osi.status, osi.eolDate) + "."
			return ev
		}
		ev.Reason = "Installed from " + pkgDesc + " in the AppStream module stream " + stream + ". Module streams have their own, " +
			"usually shorter, lifecycle than " + distro + " (see the Red Hat Application Streams life cycle); endoflife.date does not list it." +
			c.upstreamHint(comp.Name, moduleStreamVersion(pkg.Module), now)
		return ev
	}
	ev.Basis = BasisDistro
	switch osi.status {
	case StatusEOL, StatusApproaching:
		ev.Status = osi.status
	default:
		ev.Status = StatusDistroSupported
	}
	ev.Reason = "Installed from " + pkgDesc + ", built by " + osi.product.Label + ", which maintains it with backports: " +
		distro + " " + statusPhrase(osi.status, osi.eolDate) + "."
	return ev
}

// moduleStream is "name:stream" of a modularity label "name:stream:version:context".
func moduleStream(label string) string {
	parts := strings.Split(label, ":")
	if len(parts) >= 2 {
		return parts[0] + ":" + parts[1]
	}
	return label
}

func moduleStreamVersion(label string) string {
	parts := strings.Split(label, ":")
	if len(parts) >= 2 {
		return parts[1]
	}
	return ""
}

// upstreamHint says, for information, where upstream's cycle of the module stream stands.
func (c *Catalog) upstreamHint(component, stream string, now time.Time) string {
	p := c.productFor(component)
	if p == nil || stream == "" {
		return ""
	}
	r := Cycle(p, stream)
	if r == nil {
		return ""
	}
	st, date := releaseStatus(r, now)
	return " Upstream " + p.Label + " " + r.Name + " " + statusPhrase(st, date) + "."
}

// upstream evaluates a component against its upstream product's release cycle.
func (c *Catalog) upstream(ev model.EOLEvaluation, comp model.Component, basis, prefix string, now time.Time) model.EOLEvaluation {
	ev.Basis = basis
	p := c.productFor(comp.Name)
	if p == nil {
		if basis == BasisUpstream {
			ev.Basis = BasisNone
		}
		ev.Reason = prefix + "endoflife.date has no lifecycle for " + comp.Name + "."
		return ev
	}
	ev.Product = ptr(p.Name)
	if comp.Version == nil {
		ev.Reason = prefix + "the scan found no version of " + p.Label + "."
		return ev
	}
	if !search.Trusted(comp) {
		ev.Reason = prefix + "version " + *comp.Version + " is unverified or low-confidence."
		return ev
	}
	r := Cycle(p, *comp.Version)
	if r == nil {
		ev.Reason = prefix + "no " + p.Label + " release cycle matches version " + *comp.Version + "."
		return ev
	}
	st, date := releaseStatus(r, now)
	ev.Cycle, ev.EOLDate, ev.Status = ptr(r.Name), ptr(date), st
	ev.Reason = prefix + p.Label + " " + r.Name + " " + statusPhrase(st, date) + "."
	return ev
}

// Evaluate evaluates one scanned endpoint: the OS of each container's image and each component
// of its current scan. images holds the endpoint's image digests (missing ones are evaluated as
// unknown).
func (c *Catalog) Evaluate(ep *model.EndpointView, images map[string]*Image, now time.Time) []model.EOLEvaluation {
	if !ep.Scanned || ep.CurrentScanID == nil {
		return nil
	}
	containers := make([]string, 0, len(ep.Digests))
	for name := range ep.Digests {
		containers = append(containers, name)
	}
	slices.Sort(containers)
	osByContainer := map[string]osInfo{}
	var out []model.EOLEvaluation
	add := func(container string, e model.EOLEvaluation) {
		e.EndpointID, e.ScanID, e.Container = ep.ID, *ep.CurrentScanID, container
		out = append(out, e)
	}
	for _, name := range containers {
		img := images[ep.Digests[name]]
		if img == nil {
			img = &Image{Digest: ep.Digests[name]}
		}
		e, info := c.evaluateOS(img, now)
		osByContainer[name] = info
		add(name, e)
	}
	for _, comp := range ep.Components {
		var img *Image
		if d, ok := ep.Digests[comp.Container]; ok {
			img = images[d]
			if img == nil {
				img = &Image{Digest: d}
			}
		}
		add(comp.Container, c.evaluateComponent(comp, img, osByContainer[comp.Container], now))
	}
	return out
}
