package manifest

import (
	"bufio"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
)

func mustParse(t *testing.T, text string) any {
	t.Helper()
	v, err := Parse([]byte(text))
	if err != nil {
		t.Fatalf("parse %q: %v", text, err)
	}
	return v
}

// TestJSVectors checks parsing, JSON and StableHash against values the JavaScript yaml library
// and JSON.stringify produced (testdata/js-vectors.jsonl: stableHash([doc, null])).
func TestJSVectors(t *testing.T) {
	f, err := os.Open("testdata/js-vectors.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		var c struct{ YAML, JSON, Hash string }
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		v := mustParse(t, c.YAML)
		if got := string(JSON(v)); got != c.JSON {
			t.Errorf("JSON of %q:\n got %s\nwant %s", c.YAML, got, c.JSON)
		}
		if got := StableHash([]any{v, nil}); got != c.Hash {
			t.Errorf("StableHash of %q = %s, want %s", c.YAML, got, c.Hash)
		}
		n++
	}
	if n < 5 {
		t.Fatalf("only %d vectors ran", n)
	}
}

func TestStableHashIgnoresChecksumAnnotations(t *testing.T) {
	a := mustParse(t, `{metadata: {annotations: {checksum/secret: aaa, keep: "1"}}, spec: {template: {metadata: {annotations: {checksum/config: x}}}}}`)
	b := mustParse(t, `{metadata: {annotations: {checksum/secret: bbb, keep: "1"}}, spec: {template: {metadata: {annotations: {checksum/config: y}}}}}`)
	c := mustParse(t, `{metadata: {annotations: {keep: "2"}}, spec: {template: {metadata: {annotations: {checksum/config: x}}}}}`)
	if StableHash([]any{a}) != StableHash([]any{b}) {
		t.Error("checksum/* annotations changed the hash")
	}
	if StableHash([]any{a}) == StableHash([]any{c}) {
		t.Error("a real annotation change did not change the hash")
	}
}

func TestStableHashKeyOrder(t *testing.T) {
	a := mustParse(t, "{a: 1, b: {c: 2, d: [1, 2]}}")
	b := mustParse(t, "{b: {d: [1, 2], c: 2}, a: 1}")
	if StableHash([]any{a}) != StableHash([]any{b}) {
		t.Error("key order changed the hash")
	}
	if StableHash([]any{mustParse(t, "{a: 1}")}) == StableHash([]any{mustParse(t, "{a: 2}")}) {
		t.Error("value change did not change the hash")
	}
	if h := StableHash([]any{a}); len(h) != 64 {
		t.Errorf("hash %q is not 64 hex digits", h)
	}
}

func TestResolvePlain(t *testing.T) {
	cases := map[string]any{
		"":       nil,
		"~":      nil,
		"NULL":   nil,
		"true":   true,
		"FALSE":  false,
		"yes":    "yes",
		"0777":   777.0,
		"0o17":   15.0,
		"0x1F":   31.0,
		"1e3":    1000.0,
		"1.50":   1.5,
		"1_000":  "1_000",
		"1:20":   "1:20",
		"v1.2":   "v1.2",
		"-.inf":  math.Inf(-1),
		"+12":    12.0,
		"0x":     "0x",
		"12abc":  "12abc",
		"0b1010": "0b1010",
	}
	for in, want := range cases {
		got := ResolvePlain(in)
		if got != want {
			t.Errorf("ResolvePlain(%q) = %#v, want %#v", in, got, want)
		}
	}
	if v, ok := ResolvePlain(".nan").(float64); !ok || !math.IsNaN(v) {
		t.Errorf(".nan resolved to %#v", ResolvePlain(".nan"))
	}
}

func TestParseErrors(t *testing.T) {
	if _, err := Parse([]byte("a: 1\na: 2\n")); err == nil || !strings.Contains(err.Error(), "unique") {
		t.Errorf("duplicate keys: err = %v", err)
	}
	if _, err := Parse([]byte("a: 1\n---\nb: 2\n")); err == nil {
		t.Error("two documents parsed as one")
	}
	if _, err := Objects([]byte("not: [yaml\n")); err == nil || !strings.HasPrefix(err.Error(), "YAML parse error") {
		t.Errorf("malformed: err = %v", err)
	}
	if v, err := Parse(nil); err != nil || v != nil {
		t.Errorf("empty: %v, %v", v, err)
	}
}

func TestObjectsKeepsKindedMappings(t *testing.T) {
	objs, err := Objects([]byte("---\nkind: A\nmetadata: {name: a}\n---\n- 1\n---\nfoo: bar\n---\nkind: 3\n---\n---\nkind: B\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 2 || objs[0].Get("kind") != "A" || objs[1].Get("kind") != "B" {
		t.Errorf("objects = %v", objs)
	}
}

func TestAliasesShareValues(t *testing.T) {
	m := AsMap(mustParse(t, "a: &x {k: 1}\nb: *x\n"))
	if AsMap(m.Get("a")) != AsMap(m.Get("b")) {
		t.Error("alias does not share the anchored map")
	}
}

func TestJSHelpers(t *testing.T) {
	if JSString(nil) != "null" || JSString(80.0) != "80" || JSString([]any{1.0, nil, "x"}) != "1,,x" || JSString(NewMap()) != "[object Object]" {
		t.Error("JSString")
	}
	for in, want := range map[string]float64{"": 0, "\t8080\n": 8080, "0x10": 16, "1e2": 100, "Infinity": math.Inf(1)} {
		if got := ToNumber(in); got != want {
			t.Errorf("ToNumber(%q) = %v, want %v", in, got, want)
		}
	}
	for _, in := range []string{"abc", "1_0", "0x", "1e"} {
		if !math.IsNaN(ToNumber(in)) {
			t.Errorf("ToNumber(%q) = %v, want NaN", in, ToNumber(in))
		}
	}
	if Truthy(0.0) || Truthy("") || Truthy(nil) || !Truthy([]any{}) || !Truthy(NewMap()) {
		t.Error("Truthy")
	}
	m := MapOf("b", 1.0, "10", 2.0, "a", 3.0, "2", 4.0)
	if got := strings.Join(m.Keys(), ","); got != "2,10,b,a" {
		t.Errorf("Keys = %s", got)
	}
	c := m.Clone()
	c.Set("b", 9.0)
	if m.Get("b") != 1.0 || c.Get("b") != 9.0 {
		t.Error("Clone shares values")
	}
	if !StrictEqual(1.0, 1.0) || StrictEqual(1.0, "1") || StrictEqual(m, c) || !StrictEqual(m, m) {
		t.Error("StrictEqual")
	}
}
