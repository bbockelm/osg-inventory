package db

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/djw8605/osg-inventory/internal/jscompat"
	"github.com/djw8605/osg-inventory/internal/model"
)

// absent stands for a JSON field or array element that does not exist on one side of a diff.
type absent struct{}

// toGeneric returns v as encoding/json decodes its JSON: maps, slices, strings, json.Number,
// bools and nil.
func toGeneric(v any) (any, error) {
	b, err := model.MarshalJSON(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func rawJSON(v any) json.RawMessage {
	if _, ok := v.(absent); ok {
		return nil
	}
	b, err := model.MarshalJSON(v)
	if err != nil {
		// v was decoded from JSON, so it always encodes.
		return json.RawMessage("null")
	}
	return b
}

func change(path string, before, after any) model.FieldChange {
	return model.FieldChange{Field: path, Before: rawJSON(before), After: rawJSON(after)}
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// differ walks two JSON values and collects the leaves that differ. Keys in opaque are compared
// but never descended into or shown: a difference there is one redacted change, and a value
// shown whole (an added workload, an array without identities) has them removed and the change
// marked redacted.
type differ struct {
	opaque map[string]bool
	// ignore are paths whose changes are not recorded.
	ignore map[string]bool
	out    []model.FieldChange
}

func (d *differ) emit(path string, a, b any) {
	a, ra := scrub(a, d.opaque)
	b, rb := scrub(b, d.opaque)
	c := change(path, a, b)
	c.Redacted = ra || rb
	d.out = append(d.out, c)
}

// scrub returns v without the opaque keys at any depth (copying only what it changes), and
// whether it removed any.
func scrub(v any, opaque map[string]bool) (any, bool) {
	if len(opaque) == 0 {
		return v, false
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		removed := false
		for k, e := range x {
			if opaque[k] {
				removed = true
				continue
			}
			var r bool
			out[k], r = scrub(e, opaque)
			removed = removed || r
		}
		return out, removed
	case []any:
		out := make([]any, len(x))
		removed := false
		for i, e := range x {
			var r bool
			out[i], r = scrub(e, opaque)
			removed = removed || r
		}
		return out, removed
	}
	return v, false
}

func (d *differ) value(path string, a, b any) {
	if d.ignore[path] || reflect.DeepEqual(a, b) {
		return
	}
	am, aok := a.(map[string]any)
	bm, bok := b.(map[string]any)
	if aok && bok {
		d.object(path, am, bm)
		return
	}
	as, aok := a.([]any)
	bs, bok := b.([]any)
	if aok && bok && d.array(path, as, bs) {
		return
	}
	d.emit(path, a, b)
}

func (d *differ) object(path string, a, b map[string]any) {
	keys := make([]string, 0, len(a)+len(b))
	for k := range a {
		keys = append(keys, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, jscompat.Compare)
	for _, k := range keys {
		av, aok := a[k]
		bv, bok := b[k]
		if !aok {
			av = absent{}
		}
		if !bok {
			bv = absent{}
		}
		if d.opaque[k] {
			if !reflect.DeepEqual(av, bv) {
				d.out = append(d.out, model.FieldChange{Field: joinPath(path, k), Redacted: true})
			}
			continue
		}
		d.value(joinPath(path, k), av, bv)
	}
}

// array diffs two arrays element by element when every element on both sides has a distinct
// identity; it returns false (and records nothing) when they do not.
func (d *differ) array(path string, a, b []any) bool {
	aIDs, ok := identities(a)
	if !ok {
		return false
	}
	bIDs, ok := identities(b)
	if !ok {
		return false
	}
	bByID := make(map[string]any, len(b))
	for i, id := range bIDs {
		bByID[id] = b[i]
	}
	aByID := make(map[string]bool, len(a))
	for i, id := range aIDs {
		aByID[id] = true
		bv, ok := bByID[id]
		if !ok {
			bv = absent{}
		}
		d.value(path+"["+id+"]", a[i], bv)
	}
	for i, id := range bIDs {
		if !aByID[id] {
			d.value(path+"["+id+"]", absent{}, b[i])
		}
	}
	return true
}

// identities names each element of an array of objects: "kind/name", "name:port", "name", the
// mount path, or "port/protocol". It fails for scalars, unnamed objects and duplicate names.
func identities(xs []any) ([]string, bool) {
	ids := make([]string, len(xs))
	seen := make(map[string]bool, len(xs))
	for i, x := range xs {
		m, ok := x.(map[string]any)
		if !ok {
			return nil, false
		}
		id, ok := identity(m)
		if !ok || seen[id] {
			return nil, false
		}
		seen[id] = true
		ids[i] = id
	}
	return ids, true
}

func identity(m map[string]any) (string, bool) {
	scalar := func(k string) (string, bool) {
		switch v := m[k].(type) {
		case string:
			return v, true
		case json.Number:
			return v.String(), true
		}
		return "", false
	}
	if name, ok := scalar("name"); ok {
		if kind, ok := scalar("kind"); ok {
			return kind + "/" + name, true
		}
		if port, ok := scalar("port"); ok {
			return name + ":" + port, true
		}
		return name, true
	}
	if p, ok := scalar("mountPath"); ok {
		return p, true
	}
	for _, k := range []string{"port", "containerPort"} {
		if p, ok := scalar(k); ok {
			proto, _ := scalar("protocol")
			return p + "/" + proto, true
		}
	}
	return "", false
}

// detailIgnored are the parts of an external endpoint's detail that change without the endpoint
// changing: the Topology commit read, when the service was last seen, and the advertised
// software (whose changes the endpoint's observe scans record as component events).
var detailIgnored = map[string]bool{
	"detail.topology.commit": true, "detail.observed.lastSeen": true, "detail.observed.software": true,
}

// backendOpaque are the backend fields whose contents never leave the server (see
// model.SlimEndpoint): a change there is recorded without values.
var backendOpaque = map[string]bool{"env": true, "configMapData": true, "spec": true}

// eventFields are the endpoint fields a sync writes, compared for change events, in the order
// changes list them.
func eventFields(r model.EndpointRecord) []struct {
	name  string
	value any
} {
	return []struct {
		name  string
		value any
	}{
		{"address", r.Address},
		{"addressSource", r.AddressSource},
		{"type", r.Type},
		{"sourcePath", r.SourcePath},
		{"primaryImage", r.PrimaryImage},
		{"notes", r.Notes},
		{"rootChain", r.RootChain},
		{"contextHash", r.ContextHash},
		{"detail", r.Detail},
		{"backend", r.Backend},
	}
}

// diffRecords lists what differs between two stored forms of an endpoint (see storedRecord):
// scalar fields and lists of strings as a whole, detail and backend structurally.
func diffRecords(before, after model.EndpointRecord) ([]model.FieldChange, error) {
	bf, af := eventFields(before), eventFields(after)
	var out []model.FieldChange
	for i := range bf {
		a, err := toGeneric(bf[i].value)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", bf[i].name, err)
		}
		b, err := toGeneric(af[i].value)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", af[i].name, err)
		}
		d := differ{}
		switch bf[i].name {
		case "detail":
			d.ignore = detailIgnored
			d.value(bf[i].name, a, b)
		case "backend":
			d.opaque = backendOpaque
			d.value(bf[i].name, a, b)
		default:
			if !reflect.DeepEqual(a, b) {
				d.out = append(d.out, change(bf[i].name, a, b))
			}
		}
		out = append(out, d.out...)
	}
	return out, nil
}

// addedChanges are the changes of an "added" event: the new endpoint's address, type and image.
func addedChanges(r model.EndpointRecord) []model.FieldChange {
	out := []model.FieldChange{change("address", absent{}, r.Address), change("type", absent{}, string(r.Type))}
	if r.PrimaryImage != "" {
		out = append(out, change("primaryImage", absent{}, r.PrimaryImage))
	}
	return out
}

// changeSummary is the one-line summary of a changed or revived endpoint: a lone scalar change
// is spelled out ("primaryImage: a -> b"), otherwise the changed top-level fields are listed.
func changeSummary(prefix string, changes []model.FieldChange) string {
	if len(changes) == 0 {
		return prefix
	}
	if len(changes) == 1 && !strings.ContainsAny(changes[0].Field, ".[") {
		var before, after string
		if json.Unmarshal(changes[0].Before, &before) == nil && json.Unmarshal(changes[0].After, &after) == nil {
			return prefix + ": " + changes[0].Field + " " + orNone(before) + " -> " + orNone(after)
		}
	}
	var fields []string
	for _, c := range changes {
		top := c.Field
		if i := strings.IndexAny(top, ".["); i >= 0 {
			top = top[:i]
		}
		if !slices.Contains(fields, top) {
			fields = append(fields, top)
		}
	}
	return prefix + ": " + strings.Join(fields, ", ")
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

// componentKey identifies a component across scans.
type componentKey struct{ container, name string }

// componentSet is what a scan found of one component: its display name and versions (nil for
// "no version"), deduplicated and sorted.
type componentSet struct {
	display  string
	versions []*string
}

func versionText(v *string) string {
	if v == nil {
		return "(no version)"
	}
	return *v
}

func groupComponents(cs []model.Component) (map[componentKey]*componentSet, []componentKey) {
	m := map[componentKey]*componentSet{}
	var keys []componentKey
	for _, c := range cs {
		k := componentKey{c.Container, c.Name}
		s, ok := m[k]
		if !ok {
			s = &componentSet{display: c.DisplayName}
			m[k] = s
			keys = append(keys, k)
		}
		if !slices.ContainsFunc(s.versions, func(v *string) bool { return reflect.DeepEqual(v, c.Version) }) {
			s.versions = append(s.versions, c.Version)
		}
	}
	for _, s := range m {
		slices.SortFunc(s.versions, func(a, b *string) int { return jscompat.Compare(versionText(a), versionText(b)) })
	}
	return m, keys
}

// versionsValue is the JSON value of a component's versions: the version (or null) when there is
// one, else the list.
func versionsValue(vs []*string) any {
	if len(vs) == 1 {
		if vs[0] == nil {
			return nil
		}
		return *vs[0]
	}
	out := make([]any, len(vs))
	for i, v := range vs {
		if v != nil {
			out[i] = *v
		}
	}
	return out
}

func versionsText(vs []*string) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = versionText(v)
	}
	return strings.Join(parts, ", ")
}

// componentEvent is a component change between two scans, before it becomes an Event.
type componentEvent struct {
	kind      string
	container string
	name      string
	summary   string
	changes   []model.FieldChange
}

// componentEvents compares the components of an endpoint's previous and new scan, by container
// and name, in container then name order.
func componentEvents(before, after []model.Component) []componentEvent {
	bm, bkeys := groupComponents(before)
	am, akeys := groupComponents(after)
	keys := slices.Clone(bkeys)
	for _, k := range akeys {
		if _, ok := bm[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b componentKey) int {
		if c := jscompat.Compare(a.container, b.container); c != 0 {
			return c
		}
		return jscompat.Compare(a.name, b.name)
	})
	var out []componentEvent
	for _, k := range keys {
		b, a := bm[k], am[k]
		ev := componentEvent{container: k.container, name: k.name}
		switch {
		case b == nil:
			ev.kind = model.EventComponentAdded
			ev.summary = fmt.Sprintf("added %s %s (%s)", a.display, versionsText(a.versions), k.container)
			ev.changes = []model.FieldChange{change("version", absent{}, versionsValue(a.versions))}
		case a == nil:
			ev.kind = model.EventComponentRemoved
			ev.summary = fmt.Sprintf("removed %s %s (%s)", b.display, versionsText(b.versions), k.container)
			ev.changes = []model.FieldChange{change("version", versionsValue(b.versions), absent{})}
		case !reflect.DeepEqual(b.versions, a.versions):
			ev.kind = model.EventVersionChanged
			ev.summary = fmt.Sprintf("%s %s -> %s (%s)", a.display, versionsText(b.versions), versionsText(a.versions), k.container)
			ev.changes = []model.FieldChange{change("version", versionsValue(b.versions), versionsValue(a.versions))}
		default:
			continue
		}
		out = append(out, ev)
	}
	return out
}

// scannedComponent is a component as a first_scan event lists it.
type scannedComponent struct {
	Container string  `json:"container"`
	Name      string  `json:"name"`
	Version   *string `json:"version"`
}

// firstScanChange is the one change of a first_scan event: the components found.
func firstScanChange(cs []model.Component) model.FieldChange {
	list := make([]scannedComponent, len(cs))
	for i, c := range cs {
		list[i] = scannedComponent{Container: c.Container, Name: c.Name, Version: c.Version}
	}
	return change("components", absent{}, list)
}
