// Package dtrack loads the inventory into Dependency-Track: one project per endpoint under
// cluster and namespace collection projects, each with a BOM made of the image's SBOM, the
// products the endpoint runs (with versions and identifiers vulnerability feeds match), and the
// endpoint itself as a service.
package dtrack

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"

	"github.com/djw8605/osg-inventory/internal/export"
	"github.com/djw8605/osg-inventory/internal/jscompat"
	"github.com/djw8605/osg-inventory/internal/ordjson"
)

// ProductGroup is the group of every component the inventory adds, so the UI can filter to
// them.
const ProductGroup = "osg-inventory"

// product is an entry of products.json: CPE vendor:product, package ID template, image
// patterns, aliases and package patterns.
type product struct {
	key      string
	cpe      string
	purl     string
	images   []*regexp.Regexp
	packages []*regexp.Regexp
	aliases  []string
}

//go:embed products.json
var productsJSON []byte

// products in the order products.json lists them (the first match wins).
var products = loadProducts()

func loadProducts() []*product {
	v, err := ordjson.Parse(productsJSON)
	if err != nil {
		panic(fmt.Sprintf("products.json: %v", err))
	}
	root := v.(*ordjson.Object)
	var out []*product
	strs := func(o *ordjson.Object, k string) []string {
		arr, _ := ordjson.Arr(o.Get(k))
		var s []string
		for _, x := range arr {
			s = append(s, ordjson.String(x))
		}
		return s
	}
	for _, k := range root.Keys() {
		if strings.HasPrefix(k, "_") {
			continue
		}
		o, _ := ordjson.Obj(root.Get(k))
		p := &product{key: k, aliases: strs(o, "aliases")}
		p.cpe, _ = ordjson.Str(o.Get("cpe"))
		p.purl, _ = ordjson.Str(o.Get("purl"))
		for _, r := range strs(o, "images") {
			p.images = append(p.images, regexp.MustCompile(r))
		}
		for _, r := range strs(o, "packages") {
			p.packages = append(p.packages, regexp.MustCompile(r))
		}
		out = append(out, p)
	}
	return out
}

func productByKey(k string) *product {
	for _, p := range products {
		if p.key == k {
			return p
		}
	}
	return nil
}

func anyMatch(res []*regexp.Regexp, s string) bool {
	for _, r := range res {
		if r.MatchString(s) {
			return true
		}
	}
	return false
}

// ProductKey is the product a component name refers to (by key or alias), or the name itself.
func ProductKey(name string) string {
	lc := strings.ToLower(name)
	for _, p := range products {
		if p.key == lc {
			return p.key
		}
		for _, a := range p.aliases {
			if a == lc {
				return p.key
			}
		}
	}
	return name
}

// RepoOf is an image reference without its tag and digest.
func RepoOf(image string) string {
	noDigest, _, _ := strings.Cut(image, "@")
	if i := strings.LastIndex(noDigest, ":"); i > strings.LastIndex(noDigest, "/") {
		return noDigest[:i]
	}
	return noDigest
}

// VersionOf is the project version of an endpoint: its image tag ("latest" without one, "no
// image" without an image).
func VersionOf(image *string) string {
	if image == nil || *image == "" {
		return "no image"
	}
	noDigest, _, _ := strings.Cut(*image, "@")
	if i := strings.LastIndex(noDigest, ":"); i > strings.LastIndex(noDigest, "/") {
		return noDigest[i+1:]
	}
	return "latest"
}

// ShortDigest is the first 12 hex digits of a digest.
func ShortDigest(digest string) string {
	d := strings.TrimPrefix(digest, "sha256:")
	return d[:min(12, len(d))]
}

// Clip shortens s to at most n characters (UTF-16 code units), cutting at a word boundary and
// ending with an ellipsis.
func Clip(s string, n int) string {
	if ordjson.UTF16Len(s) <= n {
		return s
	}
	cut := []rune(ordjson.UTF16Prefix(s, n-1))
	// Drop the last whitespace run and everything after it (/\s+\S*$/).
	end := len(cut)
	for end > 0 && !jscompat.IsSpace(cut[end-1]) {
		end--
	}
	if end > 0 {
		for end > 0 && jscompat.IsSpace(cut[end-1]) {
			end--
		}
		cut = cut[:end]
	}
	return string(cut) + "…"
}

var tagVersion = regexp.MustCompile(`^v?(\d+(?:\.\d+)+(?:-rc\.?\d+)?)`)

type tagProduct struct{ name, version string }

// productFromImage is the product and version an image tag gives, when the repository is a
// known product and the tag is a version.
func productFromImage(image *string) *tagProduct {
	if image == nil || *image == "" {
		return nil
	}
	repo := RepoOf(*image)
	var name string
	for _, p := range products {
		if anyMatch(p.images, repo) {
			name = p.key
			break
		}
	}
	m := tagVersion.FindStringSubmatch(VersionOf(image))
	if name == "" || m == nil {
		return nil
	}
	return &tagProduct{name: name, version: m[1]}
}

func prop(name, value string) any {
	return ordjson.NewObject().Set("name", name).Set("value", value)
}

var cpeSpecial = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// productComponent is a product as a component: the version that matters, with the CPE and
// package ID vulnerability feeds use.
func productComponent(name string, version *string, props []any) *ordjson.Object {
	key := ProductKey(name)
	p := productByKey(key)
	var v *string
	if version != nil {
		s := strings.TrimPrefix(*version, "v")
		v = &s
	}
	ref := "unknown"
	if v != nil {
		ref = *v
	}
	c := ordjson.NewObject().Set("type", "application").Set("group", ProductGroup).
		Set("bom-ref", ProductGroup+":"+key+":"+ref).Set("name", key)
	if v != nil && *v != "" {
		c.Set("version", *v)
	}
	if v != nil && p != nil && p.cpe != "" {
		base, _, _ := strings.Cut(*v, "+")
		if cpeVersion := cpeSpecial.ReplaceAllStringFunc(base, func(s string) string { return `\` + s }); cpeVersion != "" {
			c.Set("cpe", "cpe:2.3:a:"+p.cpe+":"+cpeVersion+":*:*:*:*:*:*:*")
		}
	}
	if v != nil && *v != "" && p != nil && p.purl != "" {
		major, _, _ := strings.Cut(*v, ".")
		c.Set("purl", strings.ReplaceAll(strings.ReplaceAll(p.purl, "{version}", *v), "{major}", major))
	}
	return c.Set("properties", props)
}

func str(o *ordjson.Object, k string) string {
	s, _ := ordjson.Str(o.Get(k))
	return s
}

// jsTemplate is how a value prints in a JavaScript template literal (undefined for absent).
func jsTemplate(o *ordjson.Object, k string) string {
	v, ok := o.Lookup(k)
	if !ok {
		return "undefined"
	}
	return ordjson.String(v)
}

func bare(v string) string { return strings.TrimPrefix(v, "v") }

func scanProps(s export.Software) []any {
	conf := string(s.Confidence)
	if s.Unverified {
		conf += " (unverified)"
	}
	return []any{
		prop("osg:source", "OSG inventory AI scan"),
		prop("osg:important", "true"),
		prop("osg:role", string(s.Role)),
		prop("osg:confidence", conf),
		prop("osg:evidence", ordjson.UTF16Prefix(s.Evidence, 500)),
	}
}

func sbomProps(c *ordjson.Object) []any {
	return []any{
		prop("osg:source", "SBOM package"),
		prop("osg:important", "true"),
		prop("osg:confidence", "high (package installed in the image)"),
		prop("osg:evidence", jscompat.Trim(str(c, "name")+" "+str(c, "version")+" "+str(c, "purl"))),
	}
}

func tagProps(image string) []any {
	return []any{
		prop("osg:source", "image tag"),
		prop("osg:important", "true"),
		prop("osg:confidence", "medium (from the image tag, not checked inside the image)"),
		prop("osg:evidence", image),
	}
}

var (
	osPurl       = regexp.MustCompile(`^pkg:(rpm|deb|apk)/`)
	epochPrefix  = regexp.MustCompile(`^\d+:`)
	distroSuffix = regexp.MustCompile(`-[^-]+$`)
	unknownVer   = regexp.MustCompile(`(?i)^(unknown|\(devel\))$`)
	purlCut      = regexp.MustCompile(`[@?]`)
)

// upstream is the upstream version of an OS package: no epoch, no distro release
// ("1:5.9.0-1.osg25.el9" -> "5.9.0").
func upstream(c *ordjson.Object) string {
	v := str(c, "version")
	if osPurl.MatchString(str(c, "purl")) {
		return distroSuffix.ReplaceAllString(epochPrefix.ReplaceAllString(v, ""), "")
	}
	return v
}

func appendProps(c *ordjson.Object, props ...any) {
	cur, _ := ordjson.Arr(c.Get("properties"))
	c.Set("properties", append(append([]any{}, cur...), props...))
}

func objects(v any) []*ordjson.Object {
	arr, _ := ordjson.Arr(v)
	out := make([]*ordjson.Object, 0, len(arr))
	for _, x := range arr {
		if o, ok := ordjson.Obj(x); ok {
			out = append(out, o)
		}
	}
	return out
}

// ServiceFor is the endpoint itself as a CycloneDX service: the URLs it answers on, marked as
// crossing the trust boundary.
func ServiceFor(e *export.Row, name string) *ordjson.Object {
	scheme := ""
	if m := schemeRe.FindStringSubmatch(e.Address); m != nil {
		scheme = m[1]
	}
	// "(any host)", "(unknown host)", "(dynamic IP)" are placeholders, not hostnames.
	var hosts []string
	for _, h := range e.Hosts {
		if !strings.HasPrefix(h, "(") {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 && !strings.HasPrefix(e.Address, "(") {
		h, _, _ := strings.Cut(anyScheme.ReplaceAllString(e.Address, ""), "/")
		hosts = []string{h}
	}
	endpoints := []any{}
	switch {
	case scheme != "":
		for _, h := range hosts {
			endpoints = append(endpoints, scheme+"://"+h)
		}
	case len(e.Ports) > 0:
		for _, h := range hosts {
			for _, p := range e.Ports {
				host := h
				if strings.Contains(h, ":") {
					host = "[" + h + "]"
				}
				endpoints = append(endpoints, fmt.Sprintf("%s://%s:%d", strings.ToLower(p.Protocol), host, p.Port))
			}
		}
	default:
		for _, h := range hosts {
			endpoints = append(endpoints, "tcp://"+h)
		}
	}
	ports := portList(e)
	summary := string(e.Type) + " endpoint, not scanned yet"
	if e.Summary != nil {
		summary = *e.Summary
	}
	props := []any{prop("osg:type", string(e.Type)), prop("osg:cluster", e.Cluster), prop("osg:namespace", e.Namespace)}
	if ports != "" {
		props = append(props, prop("osg:ports", ports))
	}
	if len(hosts) == 0 {
		addr := e.Address
		for _, h := range append([]string{e.Address}, e.Hosts...) {
			if strings.HasPrefix(h, "(") {
				addr = h
				break
			}
		}
		props = append(props, prop("osg:address", addr))
	}
	props = append(props, prop("osg:source", e.Source))
	return ordjson.NewObject().
		Set("bom-ref", "osg-service:"+e.Key).
		Set("group", ProductGroup).
		Set("name", name).
		Set("description", Clip(summary, 1000)).
		Set("endpoints", endpoints).
		Set("x-trust-boundary", true).
		Set("properties", props)
}

var (
	schemeRe  = regexp.MustCompile(`^(https?)://`)
	anyScheme = regexp.MustCompile(`^[a-z]+://`)
)

func portList(e *export.Row) string {
	parts := make([]string, len(e.Ports))
	for i, p := range e.Ports {
		parts[i] = fmt.Sprintf("%d/%s", p.Port, p.Protocol)
	}
	return strings.Join(parts, " ")
}

// PrepareBom builds an endpoint's BOM from syft's CycloneDX SBOM (when there is one) and the
// products the endpoint runs:
//   - syft's file entries go (thousands per image, they bury the packages);
//   - a package without a version keeps no CPE or package ID (it would match every advisory);
//   - a syft package the scan called important is marked with osg:* properties;
//   - each product becomes its own component in group "osg-inventory", with its version from,
//     in order, the AI scan, an OS package syft found with the product's name (upstream
//     version), or the image tag;
//   - with a service, the endpoint is a service that depends on its products.
func PrepareBom(bomText *string, important []export.Software, image *string, service *ordjson.Object) (string, error) {
	bom, err := parseBom(bomText)
	if err != nil {
		return "", err
	}
	comps, deps := stripFiles(bom)
	for _, c := range comps {
		if v := str(c, "version"); v != "" && !unknownVer.MatchString(v) {
			continue
		}
		// A package with no version matches every advisory ever published for it: keep it
		// listed, without the identifiers that match.
		c.Delete("cpe")
		c.Delete("purl")
		appendProps(c, prop("osg:note", "version unknown, so not matched against advisories"))
	}
	order, prods := productComponents(comps, important, image)
	for _, k := range order {
		markTwin(prods[k], comps)
	}
	all, _ := ordjson.Arr(bom.Get("components"))
	refs := []any{}
	for _, k := range order {
		all = append(all, prods[k])
		refs = append(refs, str(prods[k], "bom-ref"))
	}
	bom.Set("components", all)
	if service != nil {
		svcs, _ := ordjson.Arr(bom.Get("services"))
		bom.Set("services", append(append([]any{}, svcs...), service))
		// The service is what runs the products: it shows in the dependency graph.
		bom.Set("dependencies", append(deps, ordjson.NewObject().Set("ref", str(service, "bom-ref")).Set("dependsOn", refs)))
	}
	return ordjson.MustString(bom), nil
}

func parseBom(bomText *string) (*ordjson.Object, error) {
	if bomText == nil {
		return ordjson.NewObject().Set("bomFormat", "CycloneDX").Set("specVersion", "1.5").Set("version", 1.0).Set("components", []any{}), nil
	}
	v, err := ordjson.Parse([]byte(*bomText))
	if err != nil {
		return nil, fmt.Errorf("SBOM: %w", err)
	}
	bom, ok := ordjson.Obj(v)
	if !ok {
		return nil, fmt.Errorf("SBOM is not a JSON object")
	}
	return bom, nil
}

// stripFiles removes syft's file components and the dependencies on them; it returns the
// remaining components and dependencies.
func stripFiles(bom *ordjson.Object) ([]*ordjson.Object, []any) {
	files := map[string]bool{}
	var comps []*ordjson.Object
	kept := []any{}
	for _, c := range objects(bom.Get("components")) {
		if str(c, "type") == "file" {
			files[str(c, "bom-ref")] = true
			continue
		}
		comps = append(comps, c)
		kept = append(kept, c)
	}
	bom.Set("components", kept)
	deps := []any{}
	for _, d := range objects(bom.Get("dependencies")) {
		if files[str(d, "ref")] {
			continue
		}
		nd := d.Clone()
		if on, ok := ordjson.Arr(d.Get("dependsOn")); ok {
			filtered := []any{}
			for _, r := range on {
				if s, _ := ordjson.Str(r); !files[s] {
					filtered = append(filtered, r)
				}
			}
			nd.Set("dependsOn", filtered)
		}
		deps = append(deps, nd)
	}
	bom.Set("dependencies", deps)
	return comps, deps
}

// productComponents marks the syft packages the scan called important and returns one product
// component per product (by key, in order), versioned from the scan, an OS package or the tag.
func productComponents(comps []*ordjson.Object, important []export.Software, image *string) ([]string, map[string]*ordjson.Object) {
	named := func(c *ordjson.Object, s export.Software) bool {
		n := strings.ToLower(str(c, "name"))
		return n == s.Name || strings.HasSuffix(n, "/"+s.Name) || n == s.Name+"-server"
	}
	fromTag := productFromImage(image)
	var order []string
	prods := map[string]*ordjson.Object{}
	add := func(key string, c *ordjson.Object) {
		order = append(order, key)
		prods[key] = c
	}
	for _, s := range important {
		for _, c := range comps {
			if named(c, s) {
				appendProps(c, scanProps(s)...)
			}
		}
		key := ProductKey(s.Name)
		if prods[key] != nil {
			continue
		}
		if s.Version == nil && fromTag != nil && fromTag.name == key {
			add(key, productComponent(s.Name, &fromTag.version, append(scanProps(s), tagProps(*image)...)))
		} else {
			add(key, productComponent(s.Name, s.Version, scanProps(s)))
		}
	}
	for _, c := range comps {
		id := purlCut.Split(str(c, "purl"), 2)[0]
		for _, p := range products {
			if !anyMatch(p.packages, id) {
				continue
			}
			if prods[p.key] == nil && str(c, "version") != "" {
				up := upstream(c)
				add(p.key, productComponent(p.key, &up, sbomProps(c)))
			}
			break
		}
	}
	if fromTag != nil && prods[fromTag.name] == nil {
		add(fromTag.name, productComponent(fromTag.name, &fromTag.version, tagProps(*image)))
	}
	return order, prods
}

// markTwin drops a product's identifiers when syft already lists it at the same version, so
// each finding shows up once (on syft's package); the product row stays for searching.
func markTwin(p *ordjson.Object, comps []*ordjson.Object) {
	for _, c := range comps {
		if str(c, "group") != ProductGroup && ProductKey(str(c, "name")) == str(p, "name") && bare(str(c, "version")) == bare(str(p, "version")) {
			p.Delete("cpe")
			p.Delete("purl")
			appendProps(p, prop("osg:same-as", jsTemplate(c, "name")+" "+jsTemplate(c, "version")+" (syft)"))
			return
		}
	}
}

// ProjectNames names each endpoint's project (by key). The name is the endpoint's identity
// across image changes, so it does not depend on order: an address shared by several endpoints
// gets the owning object appended on every one of them. In a multi-repository inventory the
// owning object is prefixed with its repository ("repo:cluster/namespace/Kind/name").
func ProjectNames(eps []export.Row) map[string]string {
	perAddress := map[string]int{}
	for _, e := range eps {
		perAddress[e.Address]++
	}
	used := map[string]bool{}
	out := map[string]string{}
	for _, e := range eps {
		key, scope := e.Key, ""
		if e.Repo != "" {
			key, scope = strings.TrimPrefix(e.Key, e.Repo+"/"), e.Repo+":"
		}
		parts := strings.Split(key, "/") // cluster/namespace/Kind/name[/host]
		var name string
		switch {
		case strings.HasPrefix(e.Address, "("): // a load balancer without a fixed IP
			name = scope + e.Cluster + "/" + e.Namespace + "/" + at(parts, 3)
		case perAddress[e.Address] == 1:
			name = e.Address
		default:
			name = e.Address + " (" + scope + strings.Join(parts[:min(4, len(parts))], "/") + ")"
		}
		if used[name] {
			name = e.Address + " (" + e.Key + ")"
		}
		used[name] = true
		out[e.Key] = name
	}
	return out
}

func at(parts []string, i int) string {
	if i < len(parts) {
		return parts[i]
	}
	return "undefined"
}

// ExternalReference is a project link.
type ExternalReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// Property is a project property in group "osg".
type Property struct{ Name, Value string }

// Properties keep their order when encoded as a JSON object.
type Properties []Property

// MarshalJSON encodes the properties as one object.
func (p Properties) MarshalJSON() ([]byte, error) {
	o := ordjson.NewObject()
	for _, x := range p {
		o.Set(x.Name, x.Value)
	}
	return ordjson.Marshal(o)
}

// DesiredProject is everything the push writes for one endpoint; its hash decides whether
// anything changed.
type DesiredProject struct {
	Name               string              `json:"name"`
	Version            string              `json:"version"`
	Description        string              `json:"description"`
	Tags               []string            `json:"tags"`
	ExternalReferences []ExternalReference `json:"externalReferences,omitempty"`
	// Properties with empty values are not written.
	Properties Properties `json:"properties"`
	Bom        string     `json:"bom"`
}

// NewDesiredProject is the project and BOM of one endpoint: digest is its image's digest, sbom
// its compact CycloneDX SBOM, when known.
func NewDesiredProject(e *export.Row, name string, digest, sbom *string) (DesiredProject, error) {
	var important []export.Software
	for _, s := range e.Software {
		if s.Role != "sidecar" {
			important = append(important, s)
		}
	}
	fromTag := productFromImage(e.Image)
	tags := []string{"sbom:none"}
	if sbom != nil {
		tags[0] = "sbom:syft"
	}
	scanned := "not-scanned"
	if e.ScannedAt != nil {
		scanned = "scanned"
	}
	tags = append(tags, "cluster:"+e.Cluster, "namespace:"+e.Namespace, "type:"+string(e.Type), scanned)
	if e.Repo != "" {
		tags = append(tags, "repo:"+e.Repo)
	}
	for _, s := range important {
		tags = append(tags, "sw:"+ProductKey(s.Name))
	}
	if fromTag != nil {
		tags = append(tags, "sw:"+fromTag.name)
	}
	var uniq []string
	seen := map[string]bool{}
	for _, t := range tags {
		if !seen[t] {
			seen[t] = true
			uniq = append(uniq, t)
		}
	}
	var sw []string
	for _, s := range important {
		v := "?"
		if s.Version != nil {
			v = *s.Version
		}
		extra := ""
		if s.Unverified {
			extra = ", unverified"
		}
		sw = append(sw, fmt.Sprintf("%s %s (%s%s)", s.Name, v, s.Confidence, extra))
	}
	scan := ""
	if e.ScannedAt != nil {
		mdl := "null"
		if e.Model != nil {
			mdl = *e.Model
		}
		scan = *e.ScannedAt + " with " + mdl
	}
	deref := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	desc := "Not scanned by the OSG inventory yet."
	if e.Summary != nil {
		desc = *e.Summary
	}
	bom, err := PrepareBom(sbom, important, e.Image, ServiceFor(e, name))
	if err != nil {
		return DesiredProject{}, err
	}
	d := DesiredProject{
		Name:    name,
		Version: VersionOf(e.Image),
		// Dependency-Track caps descriptions at 255 characters; the full summary is a property.
		Description: Clip(desc, 255),
		Tags:        uniq,
		Properties: Properties{
			{"summary", deref(e.Summary)},
			{"endpoint", e.Key},
			{"address", e.Address},
			{"hosts", strings.Join(e.Hosts, " ")},
			{"ports", portList(e)},
			{"image", deref(e.Image)},
			{"digest", deref(digest)},
			{"important-software", strings.Join(sw, "; ")},
			{"scan", scan},
		},
		Bom: bom,
	}
	if strings.HasPrefix(e.Source, "http") {
		d.ExternalReferences = []ExternalReference{{Type: "vcs", URL: e.Source}}
	}
	return d, nil
}
