package model

// OSRelease is the operating system release syft read from an image's /etc/os-release.
type OSRelease struct {
	// ID is os-release's ID: rhel, almalinux, rocky, centos, debian, ubuntu, alpine, ...
	ID         string   `json:"id"`
	VersionID  string   `json:"versionId,omitzero"`
	Name       string   `json:"name,omitzero"`
	PrettyName string   `json:"prettyName,omitzero"`
	IDLike     []string `json:"idLike,omitzero"`
}

// OSPackage is a distribution package (rpm, deb or apk) of an image and what syft recorded
// about where it came from.
type OSPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Type    string `json:"type"`
	// Vendor is the rpm Vendor tag ("Red Hat, Inc.", "AlmaLinux", "Fedora Project" for EPEL).
	Vendor string `json:"vendor,omitzero"`
	// Maintainer is the deb or apk maintainer.
	Maintainer string `json:"maintainer,omitzero"`
	// Module is the rpm modularity label (name:stream:version:context) of an AppStream module
	// package.
	Module string `json:"module,omitzero"`
}

// OSFacts is the operating system part of an image's catalogue: the release and the
// distribution packages with their origin. Distro is nil when the image has no os-release.
type OSFacts struct {
	Distro   *OSRelease  `json:"distro"`
	Packages []OSPackage `json:"packages"`
}

// EOLIdentifier is an identifier endoflife.date lists for a product (type purl, cpe or
// repology).
type EOLIdentifier struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// EOLRelease is one release cycle of an endoflife.date product. Dates are YYYY-MM-DD, empty
// when the catalogue gives none.
type EOLRelease struct {
	Name         string `json:"name"`
	Label        string `json:"label,omitzero"`
	Codename     string `json:"codename,omitzero"`
	ReleaseDate  string `json:"releaseDate,omitzero"`
	IsLTS        bool   `json:"isLts"`
	EOASFrom     string `json:"eoasFrom,omitzero"`
	EOLFrom      string `json:"eolFrom,omitzero"`
	EOESFrom     string `json:"eoesFrom,omitzero"`
	IsEOL        bool   `json:"isEol"`
	IsMaintained bool   `json:"isMaintained"`
	Latest       string `json:"latest,omitzero"`
	LatestDate   string `json:"latestDate,omitzero"`
}

// EOLProduct is an endoflife.date product with its release cycles, newest first.
type EOLProduct struct {
	Name        string          `json:"name"`
	Label       string          `json:"label"`
	Category    string          `json:"category"`
	Aliases     []string        `json:"aliases"`
	Identifiers []EOLIdentifier `json:"identifiers"`
	Link        string          `json:"link,omitzero"`
	Releases    []EOLRelease    `json:"releases"`
}

// EOLEndpoint identifies the endpoint an EOLEvaluation belongs to.
type EOLEndpoint struct {
	Key       string `json:"key"`
	Address   string `json:"address"`
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
}

// EOLEvaluation is the end-of-life status of an image's operating system (Kind "os") or of
// one software component a scan found (Kind "component").
type EOLEvaluation struct {
	EndpointID int64       `json:"-"`
	ScanID     int64       `json:"-"`
	Endpoint   EOLEndpoint `json:"endpoint"`
	Container  string      `json:"container"`
	Digest     string      `json:"digest,omitzero"`
	Kind       string      `json:"kind"`
	Name       string      `json:"name"`
	Version    *string     `json:"version"`
	// Product and Cycle name the endoflife.date product and release the status comes from.
	Product *string `json:"product"`
	Cycle   *string `json:"cycle"`
	EOLDate *string `json:"eolDate"`
	// Status is supported, approaching, eol, distro-supported or unknown.
	Status string `json:"status"`
	// Basis is distro, distro-module, third-party, upstream or none.
	Basis  string `json:"basis"`
	Reason string `json:"reason"`
	// Distro is the image's operating system release ("almalinux 9.8"), when known.
	Distro *string `json:"distro"`
	// Package is the distribution package behind a component, when there is one.
	Package    *OSPackage `json:"package,omitempty"`
	ComputedAt string     `json:"computedAt"`
}
