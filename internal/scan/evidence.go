package scan

import (
	"path"
	"regexp"
	"strings"

	"github.com/djw8605/osg-inventory/internal/jscompat"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/ordjson"
)

// MaxEvidenceChars caps the evidence text given to the model (in UTF-16 code units, as the
// model API's clients count characters).
const MaxEvidenceChars = 60_000

const (
	osMatchCap      = 50
	appPackageCap   = 200
	minAppPackages  = 20
	configMapShrink = 1024
)

var osTypes = map[string]bool{"deb": true, "rpm": true, "apk": true, "alpm": true, "portage": true}

// ImageFacts is what a scan knows about one image.
type ImageFacts struct {
	Ref      string
	Digest   string
	Config   ImageConfig
	Packages []Package
}

// SbomOverview summarises an image's catalogue for the model: counts per package type, the
// non-OS packages (capped), and the OS packages that look like the container's program.
type SbomOverview struct {
	Counts      *ordjson.Object `json:"counts"`
	AppPackages []Package       `json:"appPackages"`
	OsMatches   []Package       `json:"osMatches"`
	Truncated   bool            `json:"truncated"`
}

// ImageEvidence is one container's image in the evidence.
type ImageEvidence struct {
	Ref    string       `json:"ref"`
	Digest string       `json:"digest"`
	Config ImageConfig  `json:"config"`
	Sbom   SbomOverview `json:"sbom"`
}

// Evidence is everything the model is told about an endpoint up front.
type Evidence struct {
	Endpoint  *ordjson.Object
	Workloads []*ordjson.Object
	// Images maps container name to *ImageEvidence.
	Images *ordjson.Object
}

func (e *Evidence) value() *ordjson.Object {
	wl := make([]any, len(e.Workloads))
	for i, w := range e.Workloads {
		wl[i] = w
	}
	return ordjson.NewObject().Set("endpoint", e.Endpoint).Set("workloads", wl).Set("images", e.Images)
}

// Containers lists the container names in the evidence's workloads.
func (e *Evidence) Containers() []string {
	var out []string
	for _, w := range e.Workloads {
		cs, _ := ordjson.Arr(w.Get("containers"))
		for _, c := range cs {
			co, _ := ordjson.Obj(c)
			if n, ok := ordjson.Str(co.Get("name")); ok && n != "" {
				out = append(out, n)
			}
		}
	}
	return out
}

func clone(e *Evidence) *Evidence {
	c := &Evidence{Endpoint: e.Endpoint.Clone(), Images: ordjson.NewObject()}
	for _, w := range e.Workloads {
		c.Workloads = append(c.Workloads, w.Clone())
	}
	for _, k := range e.Images.Keys() {
		img := *e.Images.Get(k).(*ImageEvidence)
		c.Images.Set(k, &img)
	}
	return c
}

var extSuffix = regexp.MustCompile(`(?i)\.[a-z0-9]+$`)

func hintOf(token string) string {
	t := jscompat.Trim(token)
	if t == "" {
		return ""
	}
	base := path.Base(t)
	if base == "/" {
		return ""
	}
	return extSuffix.ReplaceAllString(base, "")
}

// BinaryHints names the programs a container runs: the basenames (without extension) of the
// first command (or image entrypoint) and argument (or image cmd) tokens.
func BinaryHints(c model.ContainerInfo, cfg *ImageConfig) []string {
	entry := c.Command
	if entry == nil && cfg != nil {
		entry = cfg.Entrypoint
	}
	args := c.Args
	if args == nil {
		args = []string{}
		if c.Command == nil && cfg != nil {
			args = cfg.Cmd
		}
	}
	var hints []string
	for _, toks := range [][]string{entry, args} {
		if len(toks) == 0 {
			continue
		}
		if h := hintOf(toks[0]); h != "" && !contains(hints, h) {
			hints = append(hints, h)
		}
	}
	return hints
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func matchesHint(name string, hints []string) bool {
	n := strings.ToLower(name)
	for _, h := range hints {
		x := strings.ToLower(h)
		if ordjson.UTF16Len(x) >= 3 && (n == x || strings.HasPrefix(n, x+"-") || strings.HasPrefix(n, x+"_") || strings.HasPrefix(n, x+".")) {
			return true
		}
	}
	return false
}

// NewSbomOverview summarises a package list; cap limits the non-OS packages listed.
func NewSbomOverview(pkgs []Package, hints []string, limit int) SbomOverview {
	counts := ordjson.NewObject()
	app := []Package{}
	osm := []Package{}
	for _, p := range pkgs {
		n, _ := counts.Get(p.Type).(float64)
		counts.Set(p.Type, n+1)
		if osTypes[p.Type] {
			if matchesHint(p.Name, hints) {
				osm = append(osm, p)
			}
		} else {
			app = append(app, p)
		}
	}
	return SbomOverview{
		Counts:      counts,
		AppPackages: app[:min(len(app), limit)],
		OsMatches:   osm[:min(len(osm), osMatchCap)],
		Truncated:   len(app) > limit,
	}
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func from(v any) any {
	x, err := ordjson.From(v)
	if err != nil {
		panic(err) // model types always encode
	}
	return x
}

// BuildEvidence assembles the evidence for an endpoint; facts maps container name to its image.
func BuildEvidence(ep *model.EndpointRow, facts map[string]*ImageFacts) *Evidence {
	endpoint := ordjson.NewObject().
		Set("type", string(ep.Type)).
		Set("address", ep.Address).
		Set("hosts", from(nonNil(ep.Detail.Hosts))).
		Set("paths", from(nonNil(ep.Detail.Paths))).
		Set("ports", from(nonNil(ep.Detail.Ports))).
		Set("tls", ep.Detail.TLS).
		Set("source", ep.SourceKind+"/"+ep.SourceName).
		Set("cluster", ep.Cluster).
		Set("namespace", ep.Namespace).
		Set("services", from(nonNil(ep.Backend.Services)))
	if ep.AddressSource != "" {
		endpoint.Set("addressSource", ep.AddressSource)
	}
	if len(ep.Notes) > 0 {
		endpoint.Set("notes", from(ep.Notes))
	}

	e := &Evidence{Endpoint: endpoint, Workloads: []*ordjson.Object{}, Images: ordjson.NewObject()}
	for _, w := range ep.Backend.Workloads {
		containers := make([]any, len(w.Containers))
		for i, c := range w.Containers {
			o := ordjson.NewObject().
				Set("name", c.Name).
				Set("primary", c.Primary).
				Set("image", c.Image).
				Set("ports", from(nonNil(c.Ports))).
				Set("env", from(nonNil(c.Env))).
				Set("mounts", from(nonNil(c.Mounts)))
			if c.Command != nil {
				o.Set("command", from(c.Command))
			}
			if c.Args != nil {
				o.Set("args", from(c.Args))
			}
			containers[i] = o
		}
		out := ordjson.NewObject().Set("kind", w.Kind).Set("name", w.Name).Set("containers", containers)
		if w.CustomResource != nil {
			out.Set("customResource", from(w.CustomResource))
		}
		e.Workloads = append(e.Workloads, out)
	}
	for _, w := range ep.Backend.Workloads {
		for _, c := range w.Containers {
			f := facts[c.Name]
			if f == nil {
				continue
			}
			cfg := f.Config
			cfg.Normalize()
			e.Images.Set(c.Name, &ImageEvidence{
				Ref: f.Ref, Digest: f.Digest, Config: cfg,
				Sbom: NewSbomOverview(f.Packages, BinaryHints(c, &cfg), appPackageCap),
			})
		}
	}
	return e
}

func shrinkConfigMaps(e *Evidence, perFile int) {
	for _, w := range e.Workloads {
		cs, _ := ordjson.Arr(w.Get("containers"))
		for _, c := range cs {
			co, _ := ordjson.Obj(c)
			mounts, _ := ordjson.Arr(co.Get("mounts"))
			for _, m := range mounts {
				mo, _ := ordjson.Obj(m)
				data, ok := ordjson.Obj(mo.Get("configMapData"))
				if !ok {
					continue
				}
				for _, k := range data.Keys() {
					if v, ok := ordjson.Str(data.Get(k)); ok && ordjson.UTF16Len(v) > perFile {
						data.Set(k, ordjson.UTF16Prefix(v, perFile)+truncMark)
					}
				}
			}
		}
	}
}

// Text renders the evidence as JSON for the model, shrinking it to MaxEvidenceChars: first
// the non-OS package lists are halved (down to 20 per image), then config files are cut to
// 1 KiB each, and as a last resort the text itself is cut.
func (e *Evidence) Text() string {
	text := ordjson.MustString(e.value())
	if ordjson.UTF16Len(text) <= MaxEvidenceChars {
		return text
	}
	c := clone(e)
	for {
		done := true
		for _, k := range c.Images.Keys() {
			if len(c.Images.Get(k).(*ImageEvidence).Sbom.AppPackages) > minAppPackages {
				done = false
			}
		}
		if done {
			break
		}
		for _, k := range c.Images.Keys() {
			img := c.Images.Get(k).(*ImageEvidence)
			if n := len(img.Sbom.AppPackages); n > minAppPackages {
				img.Sbom.AppPackages = img.Sbom.AppPackages[:max(minAppPackages, n/2)]
				img.Sbom.Truncated = true
			}
		}
		text = ordjson.MustString(c.value())
		if ordjson.UTF16Len(text) <= MaxEvidenceChars {
			return text
		}
	}
	shrinkConfigMaps(c, configMapShrink)
	text = ordjson.MustString(c.value())
	if ordjson.UTF16Len(text) <= MaxEvidenceChars {
		return text
	}
	return ordjson.UTF16Prefix(text, MaxEvidenceChars-ordjson.UTF16Len(truncMark)) + truncMark
}
