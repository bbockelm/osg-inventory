package dtrack

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"testing"
)

// fakeProject is a project in the fake Dependency-Track.
type fakeProject struct {
	UUID, Name      string
	Version         *string
	Classifier      string
	CollectionLogic string
	Active, Latest  bool
	Description     string
	Parent          string
	Tags            []string
	Properties      map[string]string
	PropOrder       []string
}

// fakeDT is an in-memory stand-in for the parts of Dependency-Track's REST API the push uses:
// projects by name and version, properties, BOM uploads, notification rules and the X-Api-Key
// check.
type fakeDT struct {
	mu       sync.Mutex
	apiKey   string
	projects []*fakeProject
	boms     []fakeBom
	rules    []*fakeRule // nil: reading rules is forbidden
	calls    []string
	failBom  bool
	next     int
	srv      *httptest.Server
}

type fakeBom struct {
	project string
	bom     map[string]any
}

type fakeRule struct {
	UUID, Name string
	Projects   []string
}

func newFakeDT(t *testing.T, rules []string, forbidRules bool) *fakeDT {
	f := &fakeDT{apiKey: "odt_test", next: 1}
	if !forbidRules {
		f.rules = []*fakeRule{}
		for i, r := range rules {
			f.rules = append(f.rules, &fakeRule{UUID: fmt.Sprintf("rule-%d", i), Name: r})
		}
	}
	f.srv = httptest.NewServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeDT) view(p *fakeProject) map[string]any {
	tags := []map[string]string{}
	for _, t := range p.Tags {
		tags = append(tags, map[string]string{"name": t})
	}
	v := map[string]any{"uuid": p.UUID, "name": p.Name, "active": p.Active, "isLatest": p.Latest, "description": p.Description, "tags": tags}
	if p.Version != nil {
		v["version"] = *p.Version
	}
	// Like DT 5.2.2: a collection project comes back without a classifier.
	if p.CollectionLogic == "" {
		v["classifier"] = p.Classifier
	} else {
		v["collectionLogic"] = p.CollectionLogic
	}
	return v
}

func (f *fakeDT) byUUID(uuid string) *fakeProject {
	for _, p := range f.projects {
		if p.UUID == uuid {
			return p
		}
	}
	return nil
}

func sameVersion(a *string, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func strp(v any) *string {
	if s, ok := v.(string); ok {
		return &s
	}
	return nil
}

var (
	projectPath  = regexp.MustCompile(`^/api/v1/project/([^/]+)$`)
	propertyPath = regexp.MustCompile(`^/api/v1/project/([^/]+)/property$`)
	rulePath     = regexp.MustCompile(`^/api/v1/notification/rule/([^/]+)/project/([^/]+)$`)
)

func (f *fakeDT) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := r.URL.Path
	f.calls = append(f.calls, r.Method+" "+p[len("/api"):])
	status, out := 401, any(nil)
	if r.Header.Get("X-Api-Key") == f.apiKey {
		var body map[string]any
		if raw, _ := io.ReadAll(r.Body); len(raw) > 0 {
			_ = json.Unmarshal(raw, &body)
		}
		req := fakeReq{method: r.Method, path: p, q: r.URL.Query(), body: body}
		var ok bool
		if status, out, ok = f.projectRoutes(req); !ok {
			if status, out, ok = f.others(req); !ok {
				status, out = 404, map[string]string{"error": "fake DT has no " + r.Method + " " + p}
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if out != nil {
		_ = json.NewEncoder(w).Encode(out)
	}
}

type fakeReq struct {
	method, path string
	q            map[string][]string
	body         map[string]any
}

func (r fakeReq) get(k string) string {
	if v := r.q[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// projectRoutes serves the project routes.
func (f *fakeDT) projectRoutes(r fakeReq) (int, any, bool) {
	var m []string
	body := r.body
	switch {
	case r.method == "GET" && r.path == "/api/v1/project/lookup":
		for _, x := range f.projects {
			if x.Name == r.get("name") && sameVersion(x.Version, strp(nonEmpty(r.q, "version"))) {
				return 200, f.view(x), true
			}
		}
		return 404, nil, true
	case r.method == "GET" && r.path == "/api/v1/project":
		list := []*fakeProject{}
		for _, x := range f.projects {
			if (r.get("name") == "" || x.Name == r.get("name")) && (r.get("excludeInactive") != "true" || x.Active) {
				list = append(list, x)
			}
		}
		size, page := atoi(r.get("pageSize"), 100), atoi(r.get("pageNumber"), 1)
		out := []any{}
		for i := (page - 1) * size; i < min(page*size, len(list)); i++ {
			out = append(out, f.view(list[i]))
		}
		return 200, out, true
	case r.method == "PUT" && r.path == "/api/v1/project":
		for _, x := range f.projects {
			if x.Name == body["name"] && sameVersion(x.Version, strp(body["version"])) {
				return 409, nil, true
			}
		}
		proj := &fakeProject{UUID: fmt.Sprintf("p-%d", f.next), Properties: map[string]string{}, Active: true}
		f.next++
		f.assign(proj, body)
		proj.CollectionLogic, _ = body["collectionLogic"].(string)
		f.projects = append(f.projects, proj)
		return 201, f.view(proj), true
	case r.method == "POST" && r.path == "/api/v1/project":
		proj := f.byUUID(fmt.Sprint(body["uuid"]))
		if proj == nil {
			return 404, nil, true
		}
		f.assign(proj, body)
		return 200, f.view(proj), true
	case r.method == "PATCH" && match(projectPath, r.path, &m):
		return f.patch(m[1], body)
	}
	return 0, nil, false
}

func (f *fakeDT) patch(uuid string, body map[string]any) (int, any, bool) {
	proj := f.byUUID(uuid)
	if proj == nil {
		return 404, nil, true
	}
	if v, ok := body["version"]; ok {
		// Like DT: name and version together are unique.
		for _, x := range f.projects {
			if x != proj && x.Name == proj.Name && sameVersion(x.Version, strp(v)) {
				return 409, nil, true
			}
		}
		proj.Version = strp(v)
	}
	if v, ok := body["active"].(bool); ok {
		proj.Active = v
	}
	if v, ok := body["isLatest"].(bool); ok {
		proj.Latest = v
	}
	return 200, f.view(proj), true
}

func (f *fakeDT) property(r fakeReq, uuid string) (int, any, bool) {
	proj := f.byUUID(uuid)
	if proj == nil {
		return 404, nil, true
	}
	if r.method == "GET" {
		out := []any{}
		for _, k := range proj.PropOrder {
			out = append(out, map[string]string{"groupName": "osg", "propertyName": k, "propertyValue": proj.Properties[k]})
		}
		return 200, out, true
	}
	name, _ := r.body["propertyName"].(string)
	_, has := proj.Properties[name]
	switch {
	case r.body["groupName"] != "osg":
		return 400, nil, true
	case r.method == "PUT" && has:
		return 409, nil, true
	case r.method == "POST" && !has:
		return 404, nil, true
	}
	if !has {
		proj.PropOrder = append(proj.PropOrder, name)
	}
	proj.Properties[name] = fmt.Sprint(r.body["propertyValue"])
	if r.method == "PUT" {
		return 201, r.body, true
	}
	return 200, r.body, true
}

// others serves properties, BOM uploads and notification rules.
func (f *fakeDT) others(r fakeReq) (int, any, bool) {
	var m []string
	switch {
	case match(propertyPath, r.path, &m):
		return f.property(r, m[1])
	case r.method == "PUT" && r.path == "/api/v1/bom":
		uuid := fmt.Sprint(r.body["project"])
		if f.byUUID(uuid) == nil {
			return 404, nil, true
		}
		if f.failBom {
			return 500, map[string]string{"error": "BOM processing unavailable"}, true
		}
		raw, _ := base64.StdEncoding.DecodeString(fmt.Sprint(r.body["bom"]))
		var bom map[string]any
		_ = json.Unmarshal(raw, &bom)
		f.boms = append(f.boms, fakeBom{project: uuid, bom: bom})
		return 200, map[string]string{"token": fmt.Sprintf("t-%d", len(f.boms))}, true
	case r.method == "GET" && r.path == "/api/v1/notification/rule":
		if f.rules == nil {
			return 403, nil, true
		}
		out := []any{}
		for _, rule := range f.rules {
			ps := []any{}
			for _, u := range rule.Projects {
				ps = append(ps, map[string]string{"uuid": u})
			}
			out = append(out, map[string]any{"uuid": rule.UUID, "name": rule.Name, "projects": ps})
		}
		return 200, out, true
	case r.method == "POST" && match(rulePath, r.path, &m):
		for _, rule := range f.rules {
			if rule.UUID == m[1] {
				rule.Projects = append(rule.Projects, m[2])
				return 200, nil, true
			}
		}
		return 403, nil, true
	}
	return 0, nil, false
}

func nonEmpty(q map[string][]string, k string) any {
	if v, ok := q[k]; ok && len(v) > 0 {
		return v[0]
	}
	return nil
}

func atoi(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}

func match(re *regexp.Regexp, s string, m *[]string) bool {
	*m = re.FindStringSubmatch(s)
	return *m != nil
}

func (f *fakeDT) assign(proj *fakeProject, body map[string]any) {
	proj.Name, _ = body["name"].(string)
	proj.Version = strp(body["version"])
	proj.Classifier, _ = body["classifier"].(string)
	proj.Description, _ = body["description"].(string)
	if v, ok := body["active"].(bool); ok {
		proj.Active = v
	}
	if v, ok := body["isLatest"].(bool); ok {
		proj.Latest = v
	}
	proj.Parent = ""
	if parent, ok := body["parent"].(map[string]any); ok {
		proj.Parent, _ = parent["uuid"].(string)
	}
	proj.Tags = nil
	if tags, ok := body["tags"].([]any); ok {
		for _, t := range tags {
			proj.Tags = append(proj.Tags, fmt.Sprint(t.(map[string]any)["name"]))
		}
	}
}

// containers lists endpoint projects as "name@version", with an inactive mark, sorted.
func (f *fakeDT) containers() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []string{}
	for _, x := range f.projects {
		if x.Classifier != "CONTAINER" {
			continue
		}
		s := x.Name + "@" + *x.Version
		if !x.Active {
			s += " (inactive)"
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func (f *fakeDT) project(name string, version ...string) *fakeProject {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.projects {
		if x.Name == name && (len(version) == 0 || (x.Version != nil && *x.Version == version[0])) {
			return x
		}
	}
	return nil
}

func (f *fakeDT) remove(uuid string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.projects = slices.DeleteFunc(f.projects, func(p *fakeProject) bool { return p.UUID == uuid })
}

func (f *fakeDT) bomsFor(name string) []fakeBom {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeBom
	for _, b := range f.boms {
		if p := f.byUUID(b.project); p != nil && p.Name == name {
			out = append(out, b)
		}
	}
	return out
}
