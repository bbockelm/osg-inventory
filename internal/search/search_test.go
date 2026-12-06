package search

import (
	"reflect"
	"testing"

	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/versions"
)

func TestParseQuery(t *testing.T) {
	cases := []struct {
		q    string
		want model.ParsedQuery
	}{
		{"tomcat<9.0.90 osdf nginx:1.25", model.ParsedQuery{
			Text: []string{"osdf"},
			Components: []model.ComponentTerm{
				{Name: "tomcat", Op: versions.OpLt, Version: "9.0.90"},
				{Name: "nginx", Op: versions.OpPrefix, Version: "1.25"},
			},
		}},
		{"foo-bar", model.ParsedQuery{Text: []string{"foo-bar"}, Components: []model.ComponentTerm{}}},
		{"  ", model.ParsedQuery{Text: []string{}, Components: []model.ComponentTerm{}}},
		{"Pelican>=7.10", model.ParsedQuery{Text: []string{}, Components: []model.ComponentTerm{{Name: "pelican", Op: versions.OpGe, Version: "7.10"}}}},
		{"x!=1", model.ParsedQuery{Text: []string{}, Components: []model.ComponentTerm{{Name: "x", Op: versions.OpNe, Version: "1"}}}},
		// URLs, host:port and dotted names are text, not software.
		{"https://web.example.org", model.ParsedQuery{Text: []string{"https://web.example.org"}, Components: []model.ComponentTerm{}}},
		{"xrootd.example.org:1094", model.ParsedQuery{Text: []string{"xrootd.example.org:1094"}, Components: []model.ComponentTerm{}}},
		{"hub.opensciencegrid.org/x/y:1", model.ParsedQuery{Text: []string{"hub.opensciencegrid.org/x/y:1"}, Components: []model.ComponentTerm{}}},
		{"osdf-origin:v7.26.2", model.ParsedQuery{Text: []string{}, Components: []model.ComponentTerm{{Name: "osdf-origin", Op: versions.OpPrefix, Version: "v7.26.2"}}}},
		// origin: and eol: are filter terms, not software.
		{"Origin:External htcondor-ce<25 eol:YES", model.ParsedQuery{
			Text:       []string{},
			Components: []model.ComponentTerm{{Name: "htcondor-ce", Op: versions.OpLt, Version: "25"}},
			Filters:    []model.FilterTerm{{Name: "origin", Value: "external"}, {Name: "eol", Value: "yes"}},
		}},
	}
	for _, c := range cases {
		if c.want.Filters == nil {
			c.want.Filters = []model.FilterTerm{}
		}
		if got := ParseQuery(c.q); !reflect.DeepEqual(got, c.want) {
			t.Errorf("ParseQuery(%q) = %+v, want %+v", c.q, got, c.want)
		}
	}
}

func TestRepoTermOnlyWithRepos(t *testing.T) {
	single := ParseQuery("repo:Tiger-OSG-Config")
	if len(single.Filters) != 0 || len(single.Components) != 1 || single.Components[0].Name != "repo" {
		t.Errorf("single form: %+v", single)
	}
	multi := ParseQueryFor("repo:Tiger-OSG-Config", true)
	if !reflect.DeepEqual(multi.Filters, []model.FilterTerm{{Name: "repo", Value: "tiger-osg-config"}}) || len(multi.Components) != 0 {
		t.Errorf("multi form: %+v", multi)
	}
}

func row(address string, comps [][2]*string, mods ...func(*Row)) Row {
	r := Row{Address: address, Cluster: "tiger", Namespace: "osg", PrimaryImage: "img:1", Hosts: []string{address}}
	for _, c := range comps {
		r.Components = append(r.Components, model.Component{Name: *c[0], Version: c[1]})
	}
	for _, m := range mods {
		m(&r)
	}
	return r
}

func c(name string, version *string) [2]*string { return [2]*string{&name, version} }

func v(s string) *string { return &s }

func addresses(rows []Row) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, r.Address)
	}
	return out
}

func filter(rows []Row, q string) Result[Row] {
	return Filter(rows, ParseQueryFor(q, true), func(r *Row) Row { return *r })
}

func notScanned(r *Row) { r.Scanned = new(bool) }

func image(img string) func(*Row) { return func(r *Row) { r.PrimaryImage = img } }

func baseRows() []Row {
	return []Row{
		row("alpha", [][2]*string{c("tomcat", v("9.0.85"))}),
		row("bravo", [][2]*string{c("tomcat", nil)}),
		row("charlie", [][2]*string{c("tomcat", v("9.0.95"))}),
		row("delta", [][2]*string{c("nginx", v("1.25.3"))}, func(r *Row) { r.Cluster = "river"; r.Summary = "Static OSDF website" }),
	}
}

func TestFilter(t *testing.T) {
	rows := baseRows()
	cases := []struct {
		name           string
		rows           []Row
		q              string
		matches        []string
		versionUnknown []string
		notChecked     []string
		unidentified   []string
	}{
		{name: "version match and version-unknown bucket", rows: rows, q: "tomcat<9.0.90",
			matches: []string{"alpha"}, versionUnknown: []string{"bravo"}},
		{name: "bare word matches component names", rows: rows, q: "nginx", matches: []string{"delta"}},
		{name: "bare word matches other text, case-insensitively", rows: rows, q: "RIVER", matches: []string{"delta"}},
		{name: "bare word matches the summary", rows: rows, q: "osdf", matches: []string{"delta"}},
		{name: "terms are ANDed", rows: rows, q: "tomcat:9.0 charlie", matches: []string{"charlie"}},
		{name: "version-unknown requires the other terms to pass", rows: rows, q: "tomcat<9.0.90 zzz"},
		{name: "empty query returns everything", rows: rows, q: "", matches: []string{"alpha", "bravo", "charlie", "delta"}},
		{
			name: "software no scan has identified still gets a verdict",
			rows: append(baseRows(),
				row("echo", nil, image("hub.example.org/pelican_platform/osdf-origin:v7.26.2"), notScanned),
				row("foxtrot", [][2]*string{c("pelican", v("7.26.2"))}, image("hub.example.org/pelican_platform/osdf-origin:v7.26.2")),
			),
			q: "osdf-origin:v7.26.2", notChecked: []string{"echo"}, versionUnknown: []string{"foxtrot"}, unidentified: []string{"osdf-origin"},
		},
		{
			name: "scanned, image mentions the software, scan didn't list it: can't tell",
			rows: []Row{
				row("mon", [][2]*string{c("shoveler", v("1.0"))}, image("hub.example.org/xrootd-mon-shoveler:1.0")),
				row("other", [][2]*string{c("nginx", v("1.27"))}),
			},
			q: "xrootd<5.8", versionUnknown: []string{"mon"}, unidentified: []string{"xrootd"},
		},
		{
			name: "low-confidence or unverified versions are can't tell, even when they satisfy the range",
			rows: []Row{
				row("lowconf", nil, func(r *Row) {
					r.Components = []model.Component{{Name: "tomcat", Version: v("9.0.10"), Confidence: model.ConfidenceLow}}
				}),
				row("unver", nil, func(r *Row) {
					r.Components = []model.Component{{Name: "tomcat", Version: v("9.0.10"), Unverified: true}}
				}),
				row("sure", [][2]*string{c("tomcat", v("9.0.10"))}),
			},
			q: "tomcat<9.0.90", matches: []string{"sure"}, versionUnknown: []string{"lowconf", "unver"},
		},
		{
			name: "unscanned endpoints that mention the software are not checked",
			rows: append(baseRows(),
				row("pending-tc", nil, image("library/tomcat:9.0-jdk17"), notScanned),
				row("pending-other", nil, image("library/redis:7"), notScanned),
			),
			q: "tomcat<9.0.90", matches: []string{"alpha"}, notChecked: []string{"pending-tc"}, versionUnknown: []string{"bravo"},
		},
	}
	norm := func(s []string) []string {
		if s == nil {
			return []string{}
		}
		return s
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := filter(tc.rows, tc.q)
			if got := addresses(r.Matches); !reflect.DeepEqual(got, norm(tc.matches)) {
				t.Errorf("matches = %v, want %v", got, tc.matches)
			}
			if got := addresses(r.VersionUnknown); !reflect.DeepEqual(got, norm(tc.versionUnknown)) {
				t.Errorf("versionUnknown = %v, want %v", got, tc.versionUnknown)
			}
			if got := addresses(r.NotChecked); !reflect.DeepEqual(got, norm(tc.notChecked)) {
				t.Errorf("notChecked = %v, want %v", got, tc.notChecked)
			}
			if tc.unidentified != nil && !reflect.DeepEqual(r.Unidentified, tc.unidentified) {
				t.Errorf("unidentified = %v, want %v", r.Unidentified, tc.unidentified)
			}
		})
	}
}

func TestTrustedAndMentions(t *testing.T) {
	if !Trusted(model.Component{Version: v("1"), Confidence: model.ConfidenceHigh}) {
		t.Error("high-confidence version should be trusted")
	}
	for _, comp := range []model.Component{
		{Version: nil, Confidence: model.ConfidenceHigh},
		{Version: v("1"), Confidence: model.ConfidenceLow},
		{Version: v("1"), Confidence: model.ConfidenceMedium, Unverified: true},
	} {
		if Trusted(comp) {
			t.Errorf("Trusted(%+v) = true", comp)
		}
	}
	r := Row{PrimaryImage: "Hub.Example.org/Tomcat:9", Key: "k", Address: "a"}
	if !Mentions(r, "tomcat") || Mentions(r, "nginx") {
		t.Error("Mentions should look at the image case-insensitively")
	}
}

func TestFilterTerms(t *testing.T) {
	ext := func(r *Row) { r.Origin = model.OriginExternal }
	eol := func(statuses ...string) func(*Row) { return func(r *Row) { r.EOLStatuses = statuses } }
	repo := func(name string) func(*Row) { return func(r *Row) { r.Repo = name } }
	rows := []Row{
		row("gitops.example.org", [][2]*string{c("nginx", v("1.25.3"))}, eol("eol", "supported"), repo("tiger-osg-config")),
		row("chtc.example.org", [][2]*string{c("nginx", v("1.27.0"))}, repo("tiger-chtc-config")),
		row("ce.example.org:9619", [][2]*string{c("htcondor-ce", v("24.0.1"))}, ext, eol("approaching", "unknown")),
		row("ce2.example.org:9619", [][2]*string{c("htcondor-ce", v("25.7.0"))}, ext),
	}
	cases := []struct {
		q    string
		want []string
	}{
		{"origin:external", []string{"ce.example.org:9619", "ce2.example.org:9619"}},
		{"origin:gitops", []string{"gitops.example.org", "chtc.example.org"}},
		{"repo:tiger-chtc-config", []string{"chtc.example.org"}},
		{"Repo:Tiger-OSG-Config nginx>=1", []string{"gitops.example.org"}},
		{"repo:elsewhere", []string{}},
		{"ORIGIN:External htcondor-ce<25", []string{"ce.example.org:9619"}},
		{"eol:yes", []string{"gitops.example.org"}},
		{"eol:approaching", []string{"ce.example.org:9619"}},
		{"eol:unknown origin:external", []string{"ce.example.org:9619"}},
		{"eol:supported", []string{"gitops.example.org"}},
		{"origin:elsewhere", []string{}},
	}
	for _, tc := range cases {
		if got := addresses(filter(rows, tc.q).Matches); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q matches %q, want %q", tc.q, got, tc.want)
		}
	}
	if !HasFilter(ParseQuery("x eol:yes"), FilterEOL) || HasFilter(ParseQuery("origin:gitops"), FilterEOL) || !HasFilter(ParseQueryFor("repo:a", true), FilterRepo) {
		t.Error("HasFilter")
	}
}
