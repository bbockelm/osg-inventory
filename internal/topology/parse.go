package topology

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/djw8605/osg-inventory/internal/model"
)

// conventionalPorts are the ports a service type answers on when its Topology entry gives no
// override. Types not listed (Execution Endpoint, perfSONAR, Pelican, WebDAV, ...) get no port:
// they have none, or no single usual one.
var conventionalPorts = map[string]int{
	"CE":                   9619,
	"Submit Node":          9618,
	"Condor Collector":     9618,
	"Squid":                3128,
	"GridFtp":              2811,
	"XRootD origin server": 1094,
	"XRootD cache server":  8000,
	"CVMFS Stratum-1":      8000,
	"Software Repo Mirror": 8000,
}

// scalar is a YAML scalar of any type, as its text; null is "".
type scalar string

func (s *scalar) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: expected a scalar", n.Line)
	}
	if n.Tag == "!!null" {
		*s = ""
		return nil
	}
	*s = scalar(strings.TrimSpace(n.Value))
	return nil
}

func (s scalar) int64Ptr() *int64 {
	v, err := strconv.ParseInt(string(s), 10, 64)
	if err != nil {
		return nil
	}
	return &v
}

func (s scalar) float64Ptr() *float64 {
	v, err := strconv.ParseFloat(string(s), 64)
	if err != nil {
		return nil
	}
	return &v
}

type contactYAML struct {
	Name scalar `yaml:"Name"`
	ID   scalar `yaml:"ID"`
}

type facilityYAML struct {
	ID            scalar `yaml:"ID"`
	InstitutionID scalar `yaml:"InstitutionID"`
}

type siteYAML struct {
	ID          scalar `yaml:"ID"`
	LongName    scalar `yaml:"LongName"`
	Description scalar `yaml:"Description"`
	City        scalar `yaml:"City"`
	State       scalar `yaml:"State"`
	Country     scalar `yaml:"Country"`
	Latitude    scalar `yaml:"Latitude"`
	Longitude   scalar `yaml:"Longitude"`
}

type serviceYAML struct {
	Description scalar    `yaml:"Description"`
	Details     yaml.Node `yaml:"Details"`
	URIOverride scalar    `yaml:"uri_override"`
}

type resourceYAML struct {
	Active          *bool                             `yaml:"Active"`
	Disable         *bool                             `yaml:"Disable"`
	Description     scalar                            `yaml:"Description"`
	FQDN            scalar                            `yaml:"FQDN"`
	FQDNAliases     []scalar                          `yaml:"FQDNAliases"`
	ID              scalar                            `yaml:"ID"`
	DN              scalar                            `yaml:"DN"`
	Services        map[string]*serviceYAML           `yaml:"Services"`
	Tags            []scalar                          `yaml:"Tags"`
	VOOwnership     map[string]any                    `yaml:"VOOwnership"`
	AllowedVOs      []scalar                          `yaml:"AllowedVOs"`
	ContactLists    map[string]map[string]contactYAML `yaml:"ContactLists"`
	WLCGInformation any                               `yaml:"WLCGInformation"`
}

type resourceGroupYAML struct {
	GroupDescription scalar                   `yaml:"GroupDescription"`
	GroupID          scalar                   `yaml:"GroupID"`
	Production       *bool                    `yaml:"Production"`
	SupportCenter    scalar                   `yaml:"SupportCenter"`
	Disable          *bool                    `yaml:"Disable"`
	Resources        map[string]*resourceYAML `yaml:"Resources"`
}

type downtimeYAML struct {
	ID           scalar   `yaml:"ID"`
	Class        scalar   `yaml:"Class"`
	Severity     scalar   `yaml:"Severity"`
	Description  scalar   `yaml:"Description"`
	StartTime    scalar   `yaml:"StartTime"`
	EndTime      scalar   `yaml:"EndTime"`
	CreatedTime  scalar   `yaml:"CreatedTime"`
	ResourceName scalar   `yaml:"ResourceName"`
	Services     []scalar `yaml:"Services"`
}

type voYAML struct {
	ID              scalar `yaml:"ID"`
	LongName        scalar `yaml:"LongName"`
	AppDescription  scalar `yaml:"AppDescription"`
	Community       scalar `yaml:"Community"`
	PrimaryURL      scalar `yaml:"PrimaryURL"`
	SupportURL      scalar `yaml:"SupportURL"`
	Disable         *bool  `yaml:"Disable"`
	FieldsOfScience struct {
		PrimaryFields   []scalar `yaml:"PrimaryFields"`
		SecondaryFields []scalar `yaml:"SecondaryFields"`
	} `yaml:"FieldsOfScience"`
	Contacts map[string][]contactYAML `yaml:"Contacts"`
}

type projectYAML struct {
	ID             scalar `yaml:"ID"`
	PIName         scalar `yaml:"PIName"`
	Organization   scalar `yaml:"Organization"`
	Department     scalar `yaml:"Department"`
	FieldOfScience scalar `yaml:"FieldOfScience"`
	Description    scalar `yaml:"Description"`
}

func strs(in []scalar) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" {
			out = append(out, string(s))
		}
	}
	return out
}

// sortedKeys returns a map's keys in order.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// loader collects a snapshot and the problems found on the way.
type loader struct {
	fsys     fs.FS
	snap     model.TopologySnapshot
	warnings []string
	// resources maps a resource name to the file that defined it, to drop duplicates.
	resources map[string]string
}

func (l *loader) warn(format string, args ...any) {
	l.warnings = append(l.warnings, fmt.Sprintf(format, args...))
}

func (l *loader) decode(name string, dst any) bool {
	b, err := fs.ReadFile(l.fsys, name)
	if err != nil {
		l.warn("%s: %v", name, err)
		return false
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		l.warn("%s: %v", name, err)
		return false
	}
	if len(doc.Content) == 0 {
		l.warn("%s: empty file", name)
		return false
	}
	lastKeyWins(&doc)
	if err := doc.Content[0].Decode(dst); err != nil {
		l.warn("%s: %v", name, err)
		return false
	}
	return true
}

// lastKeyWins drops all but the last of repeated mapping keys, recursively. Topology is read
// with PyYAML, which keeps the last value of a repeated key, and several files repeat keys; the
// YAML library here refuses them.
func lastKeyWins(n *yaml.Node) {
	if n.Kind == yaml.MappingNode {
		last := map[string]int{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			last[n.Content[i].Value] = i
		}
		if len(last)*2 < len(n.Content) {
			kept := make([]*yaml.Node, 0, len(last)*2)
			for i := 0; i+1 < len(n.Content); i += 2 {
				if last[n.Content[i].Value] == i {
					kept = append(kept, n.Content[i], n.Content[i+1])
				}
			}
			n.Content = kept
		}
	}
	for _, c := range n.Content {
		lastKeyWins(c)
	}
}

// Load parses a checkout of the topology repository: topology/ (facilities, sites, resource
// groups, resources, services, downtimes), virtual-organizations/ and projects/. A file that
// does not parse is skipped and reported in the warnings; a missing topology/ directory is an
// error. Contacts keep only names and IDs.
func Load(fsys fs.FS) (*model.TopologySnapshot, []string, error) {
	l := &loader{fsys: fsys, resources: map[string]string{}}
	facilities, err := fs.ReadDir(fsys, "topology")
	if err != nil {
		return nil, nil, fmt.Errorf("read topology directory: %w", err)
	}
	for _, f := range facilities {
		if f.IsDir() {
			l.loadFacility(f.Name())
		}
	}
	l.loadVOs()
	l.loadProjects()
	if len(l.snap.Resources) == 0 {
		return nil, l.warnings, errors.New("the topology repository has no resources")
	}
	return &l.snap, l.warnings, nil
}

func (l *loader) loadFacility(name string) {
	dir := path.Join("topology", name)
	fac := model.TopologyFacility{Name: name, Sites: []string{}}
	var fy facilityYAML
	if _, err := fs.Stat(l.fsys, path.Join(dir, "FACILITY.yaml")); err == nil && l.decode(path.Join(dir, "FACILITY.yaml"), &fy) {
		fac.ID, fac.InstitutionID = fy.ID.int64Ptr(), string(fy.InstitutionID)
	}
	entries, err := fs.ReadDir(l.fsys, dir)
	if err != nil {
		l.warn("%s: %v", dir, err)
		return
	}
	l.snap.Facilities = append(l.snap.Facilities, fac)
	fi := len(l.snap.Facilities) - 1
	for _, e := range entries {
		if e.IsDir() {
			if l.loadSite(name, e.Name()) {
				l.snap.Facilities[fi].Sites = append(l.snap.Facilities[fi].Sites, e.Name())
			}
		}
	}
}

func (l *loader) loadSite(facility, name string) bool {
	dir := path.Join("topology", facility, name)
	site := model.TopologySite{Name: name, Facility: facility, ResourceGroups: []string{}}
	var sy siteYAML
	if _, err := fs.Stat(l.fsys, path.Join(dir, "SITE.yaml")); err == nil && l.decode(path.Join(dir, "SITE.yaml"), &sy) {
		site.ID, site.LongName, site.Description = sy.ID.int64Ptr(), string(sy.LongName), string(sy.Description)
		site.City, site.State, site.Country = string(sy.City), string(sy.State), string(sy.Country)
		site.Latitude, site.Longitude = sy.Latitude.float64Ptr(), sy.Longitude.float64Ptr()
	}
	entries, err := fs.ReadDir(l.fsys, dir)
	if err != nil {
		l.warn("%s: %v", dir, err)
		return false
	}
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".yaml") || n == "SITE.yaml" || strings.HasSuffix(n, "_downtime.yaml") {
			continue
		}
		group := strings.TrimSuffix(n, ".yaml")
		if l.loadResourceGroup(facility, name, group) {
			site.ResourceGroups = append(site.ResourceGroups, group)
		}
	}
	l.snap.Sites = append(l.snap.Sites, site)
	return true
}

func (l *loader) loadResourceGroup(facility, site, name string) bool {
	file := path.Join("topology", facility, site, name+".yaml")
	var gy resourceGroupYAML
	if !l.decode(file, &gy) {
		return false
	}
	g := model.TopologyResourceGroup{
		Name: name, Site: site, Facility: facility, ID: gy.GroupID.int64Ptr(), Description: string(gy.GroupDescription),
		Production: gy.Production != nil && *gy.Production, Disabled: gy.Disable != nil && *gy.Disable,
		SupportCenter: string(gy.SupportCenter), Resources: []string{}, File: file,
	}
	for _, rn := range sortedKeys(gy.Resources) {
		ry := gy.Resources[rn]
		if ry == nil {
			l.warn("%s: resource %s is empty", file, rn)
			continue
		}
		if prev, dup := l.resources[rn]; dup {
			l.warn("%s: resource %s is already defined in %s", file, rn, prev)
			continue
		}
		r, ok := l.resource(file, &g, rn, ry)
		if !ok {
			continue
		}
		l.resources[rn] = file
		l.snap.Resources = append(l.snap.Resources, r)
		g.Resources = append(g.Resources, rn)
	}
	l.snap.ResourceGroups = append(l.snap.ResourceGroups, g)
	l.loadDowntimes(&g)
	return true
}

func (l *loader) resource(file string, g *model.TopologyResourceGroup, name string, ry *resourceYAML) (model.TopologyResource, bool) {
	fqdn := normalizeHost(string(ry.FQDN))
	if fqdn == "" {
		l.warn("%s: resource %s has no FQDN", file, name)
		return model.TopologyResource{}, false
	}
	r := model.TopologyResource{
		Name: name, ResourceGroup: g.Name, Site: g.Site, Facility: g.Facility, ID: ry.ID.int64Ptr(), FQDN: fqdn,
		FQDNAliases: []string{}, Description: string(ry.Description), Active: ry.Active == nil || *ry.Active,
		Disabled: g.Disabled || (ry.Disable != nil && *ry.Disable), Production: g.Production, DN: string(ry.DN),
		Tags: strs(ry.Tags), VOOwnership: map[string]any{}, AllowedVOs: strs(ry.AllowedVOs), Contacts: []model.TopologyContact{},
		Services: []model.TopologyService{},
	}
	for _, a := range ry.FQDNAliases {
		if h := normalizeHost(string(a)); h != "" {
			r.FQDNAliases = append(r.FQDNAliases, h)
		}
	}
	for k, v := range ry.VOOwnership {
		r.VOOwnership[k] = v
	}
	for _, typ := range sortedKeys(ry.ContactLists) {
		ranks := ry.ContactLists[typ]
		for _, rank := range rankOrder(ranks) {
			c := ranks[rank]
			if c.Name == "" && c.ID == "" {
				continue
			}
			r.Contacts = append(r.Contacts, model.TopologyContact{Type: typ, Rank: rank, Name: string(c.Name), ID: string(c.ID)})
		}
	}
	if ry.WLCGInformation != nil {
		if b, err := model.MarshalJSON(ry.WLCGInformation); err == nil {
			r.WLCG = b
		}
	}
	vos := r.AllowedVOs
	owners := sortedKeys(r.VOOwnership)
	vos = append(owners, vos...)
	for _, typ := range sortedKeys(ry.Services) {
		r.Services = append(r.Services, buildService(&r, typ, ry.Services[typ], dedupe(vos)))
	}
	return r, true
}

func dedupe(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// rankOrder sorts contact ranks Primary, Secondary, Tertiary, then any others by name.
func rankOrder(m map[string]contactYAML) []string {
	weight := map[string]int{"Primary": 0, "Secondary": 1, "Tertiary": 2}
	keys := sortedKeys(m)
	slices.SortStableFunc(keys, func(a, b string) int {
		wa, oka := weight[a]
		wb, okb := weight[b]
		if !oka {
			wa = 3
		}
		if !okb {
			wb = 3
		}
		return wa - wb
	})
	return keys
}

// details converts a service's Details: a mapping, or (as a few files have it) one "key:value"
// string.
func details(n *yaml.Node) map[string]any {
	switch n.Kind {
	case yaml.MappingNode:
		var m map[string]any
		if err := n.Decode(&m); err == nil && len(m) > 0 {
			return m
		}
	case yaml.ScalarNode:
		if k, v, ok := strings.Cut(n.Value, ":"); ok && strings.TrimSpace(k) != "" {
			return map[string]any{strings.TrimSpace(k): strings.TrimSpace(v)}
		}
	}
	return nil
}

func detailString(d map[string]any, key string) string {
	if s, ok := d[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func buildService(r *model.TopologyResource, typ string, sy *serviceYAML, vos []string) model.TopologyService {
	s := model.TopologyService{
		Resource: r.Name, ResourceGroup: r.ResourceGroup, Site: r.Site, Facility: r.Facility, ServiceType: typ,
		Active: r.Active, Disabled: r.Disabled, Production: r.Production, ResourceFQDN: r.FQDN, VOs: vos,
	}
	var d map[string]any
	if sy != nil {
		s.Description = string(sy.Description)
		d = details(&sy.Details)
		if sy.URIOverride != "" {
			if d == nil {
				d = map[string]any{}
			}
			if _, ok := d["uri_override"]; !ok {
				d["uri_override"] = string(sy.URIOverride)
			}
		}
	}
	if d != nil {
		if b, err := model.MarshalJSON(d); err == nil {
			s.Details = b
		}
		if h, ok := d["hidden"].(bool); ok {
			s.Hidden = h
		}
	}
	override := detailString(d, "uri_override")
	if override == "" {
		override = detailString(d, "endpoint_override")
	}
	if override != "" {
		host, port := SplitAddress(override)
		if host == "" {
			host = r.FQDN
		}
		s.FQDN, s.URI = host, override
		if port > 0 {
			s.Port, s.PortSource = &port, model.PortFromTopology
		}
		return s
	}
	s.FQDN, s.URI = r.FQDN, r.FQDN
	if p, ok := conventionalPorts[typ]; ok {
		s.Port, s.PortSource = &p, model.PortConventional
		s.URI = net.JoinHostPort(r.FQDN, strconv.Itoa(p))
	}
	return s
}

// normalizeHost lowercases a host name and drops surrounding space and a trailing dot.
func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

// SplitAddress takes the host (normalized) and port (0 when absent) out of an address as
// Topology and the inventory write them: host, host:port, [v6]:port, scheme://host:port/path or
// user@host/path.
func SplitAddress(s string) (string, int) {
	s = strings.TrimSpace(s)
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		port, _ := strconv.Atoi(p)
		if port < 0 || port > 65535 {
			port = 0
		}
		return normalizeHost(h), port
	}
	return normalizeHost(strings.Trim(s, "[]")), 0
}

// downtimeLayouts are the time formats Topology's downtime files use (see the topology
// webapp's Downtime.parsetime); times without a zone are UTC.
var downtimeLayouts = []string{
	"Jan 2, 2006 15:04 -0700",
	"Jan 2, 2006 15:04 MST",
	"Jan 2, 2006 15:04",
}

// parseDowntimeTime parses a downtime time to a stored timestamp. An "AM"/"PM" marker after a
// 24-hour time is ignored, as Topology ignores it.
func parseDowntimeTime(s string) (string, error) {
	s = strings.Join(strings.Fields(s), " ")
	for _, marker := range []string{" AM", " PM"} {
		if i := strings.Index(s, marker); i >= 0 {
			s = s[:i] + s[i+len(marker):]
		}
	}
	for _, layout := range downtimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return model.FormatTime(t), nil
		}
	}
	return "", fmt.Errorf("unrecognized time %q", s)
}

func (l *loader) loadDowntimes(g *model.TopologyResourceGroup) {
	file := path.Join("topology", g.Facility, g.Site, g.Name+"_downtime.yaml")
	if _, err := fs.Stat(l.fsys, file); err != nil {
		return
	}
	var list []downtimeYAML
	if !l.decode(file, &list) {
		return
	}
	for i, dy := range list {
		dt := model.TopologyDowntime{
			ID: string(dy.ID), Resource: string(dy.ResourceName), ResourceGroup: g.Name, Site: g.Site, Facility: g.Facility,
			Class: string(dy.Class), Severity: string(dy.Severity), Description: string(dy.Description), Services: strs(dy.Services),
		}
		if dt.ID == "" || dt.Resource == "" {
			l.warn("%s: downtime %d has no ID or ResourceName", file, i+1)
			continue
		}
		var err error
		if dt.Start, err = parseDowntimeTime(string(dy.StartTime)); err != nil {
			l.warn("%s: downtime %s StartTime: %v", file, dt.ID, err)
			continue
		}
		if dt.End, err = parseDowntimeTime(string(dy.EndTime)); err != nil {
			l.warn("%s: downtime %s EndTime: %v", file, dt.ID, err)
			continue
		}
		if dy.CreatedTime != "" {
			if c, err := parseDowntimeTime(string(dy.CreatedTime)); err == nil {
				dt.Created = &c
			}
		}
		l.snap.Downtimes = append(l.snap.Downtimes, dt)
	}
}

// yamlFiles lists the .yaml files directly in dir, by name; a missing dir gives none.
func (l *loader) yamlFiles(dir string) []string {
	entries, err := fs.ReadDir(l.fsys, dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			l.warn("%s: %v", dir, err)
		}
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".yaml") {
			out = append(out, e.Name())
		}
	}
	return out
}

func (l *loader) loadVOs() {
	for _, n := range l.yamlFiles("virtual-organizations") {
		if n == "REPORTING_GROUPS.yaml" {
			continue
		}
		var vy voYAML
		if !l.decode(path.Join("virtual-organizations", n), &vy) {
			continue
		}
		vo := model.TopologyVO{
			Name: strings.TrimSuffix(n, ".yaml"), ID: vy.ID.int64Ptr(), LongName: string(vy.LongName),
			Description: string(vy.AppDescription), Community: string(vy.Community), PrimaryURL: string(vy.PrimaryURL),
			SupportURL: string(vy.SupportURL), Disabled: vy.Disable != nil && *vy.Disable,
			FieldsOfScience: append(strs(vy.FieldsOfScience.PrimaryFields), strs(vy.FieldsOfScience.SecondaryFields)...),
			Contacts:        []model.TopologyContact{},
		}
		for _, typ := range sortedKeys(vy.Contacts) {
			for _, c := range vy.Contacts[typ] {
				if c.Name == "" && c.ID == "" {
					continue
				}
				vo.Contacts = append(vo.Contacts, model.TopologyContact{Type: typ, Name: string(c.Name), ID: string(c.ID)})
			}
		}
		l.snap.VOs = append(l.snap.VOs, vo)
	}
}

func (l *loader) loadProjects() {
	for _, n := range l.yamlFiles("projects") {
		var py projectYAML
		if !l.decode(path.Join("projects", n), &py) {
			continue
		}
		l.snap.Projects = append(l.snap.Projects, model.TopologyProject{
			Name: strings.TrimSuffix(n, ".yaml"), ID: string(py.ID), PIName: string(py.PIName),
			Organization: string(py.Organization), Department: string(py.Department),
			FieldOfScience: string(py.FieldOfScience), Description: string(py.Description),
		})
	}
}
