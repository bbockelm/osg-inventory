// Package manifest holds Kubernetes manifests as generic documents and reads them with fixed
// semantics: YAML 1.2 core-schema scalars, object keys in JavaScript property order, and JSON
// written exactly as JavaScript's JSON.stringify writes it.
//
// These semantics are part of the stored data: endpoint context hashes and the JSON in the
// database are computed from documents read this way, so changing how a scalar resolves or how a
// key sorts would change every hash and trigger rescans.
//
// A document value is one of nil (null), bool, float64, string, []any or *Map.
package manifest

import (
	"math"
	"strconv"
	"strings"

	"github.com/djw8605/osg-inventory/internal/jscompat"
)

// Map is a mapping with string keys that remembers insertion order.
type Map struct {
	keys []string
	vals map[string]any
}

// NewMap returns an empty Map.
func NewMap() *Map { return &Map{vals: map[string]any{}} }

// MapOf builds a Map from alternating keys and values (for tests and literals).
func MapOf(kv ...any) *Map {
	m := NewMap()
	for i := 0; i+1 < len(kv); i += 2 {
		m.Set(kv[i].(string), kv[i+1])
	}
	return m
}

// Set sets k to v. A new key goes last; an existing key keeps its position.
func (m *Map) Set(k string, v any) {
	if _, ok := m.vals[k]; !ok {
		m.keys = append(m.keys, k)
	}
	m.vals[k] = v
}

// Get returns the value of k, or nil when m is nil or has no k.
func (m *Map) Get(k string) any {
	if m == nil {
		return nil
	}
	return m.vals[k]
}

// Has reports whether k is present (possibly with a null value).
func (m *Map) Has(k string) bool {
	if m == nil {
		return false
	}
	_, ok := m.vals[k]
	return ok
}

// Len is the number of keys.
func (m *Map) Len() int {
	if m == nil {
		return 0
	}
	return len(m.keys)
}

// Keys returns the keys in JavaScript property order: keys that are array indices ("0", "17")
// first in ascending numeric order, then the others in insertion order.
func (m *Map) Keys() []string {
	if m == nil {
		return nil
	}
	return jsKeyOrder(m.keys)
}

// Clone returns a shallow copy.
func (m *Map) Clone() *Map {
	if m == nil {
		return nil
	}
	c := &Map{keys: append([]string(nil), m.keys...), vals: make(map[string]any, len(m.vals))}
	for k, v := range m.vals {
		c.vals[k] = v
	}
	return c
}

// arrayIndex reports whether k is a canonical array index (0 .. 2^32-2) and returns it.
func arrayIndex(k string) (uint64, bool) {
	if k == "" || len(k) > 10 || (len(k) > 1 && k[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(k); i++ {
		if k[i] < '0' || k[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(k, 10, 64)
	if err != nil || n >= math.MaxUint32 {
		return 0, false
	}
	return n, true
}

// jsKeyOrder orders keys the way JavaScript enumerates an object's own string properties.
func jsKeyOrder(keys []string) []string {
	type idx struct {
		n uint64
		k string
	}
	var ints []idx
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if n, ok := arrayIndex(k); ok {
			ints = append(ints, idx{n, k})
		}
	}
	if len(ints) == 0 {
		return append(out, keys...)
	}
	// Insertion sort: index keys are rare and few.
	for i := 1; i < len(ints); i++ {
		for j := i; j > 0 && ints[j].n < ints[j-1].n; j-- {
			ints[j], ints[j-1] = ints[j-1], ints[j]
		}
	}
	for _, i := range ints {
		out = append(out, i.k)
	}
	for _, k := range keys {
		if _, ok := arrayIndex(k); !ok {
			out = append(out, k)
		}
	}
	return out
}

// AsMap returns v as a *Map, or nil.
func AsMap(v any) *Map {
	m, _ := v.(*Map)
	return m
}

// AsSlice returns v as a list, or nil.
func AsSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

// AsString returns v when it is a string.
func AsString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

// Str returns v when it is a string and "" otherwise.
func Str(v any) string {
	s, _ := v.(string)
	return s
}

// Path follows keys through nested maps, returning nil as soon as one is missing (optional
// chaining: a?.b?.c).
func Path(v any, keys ...string) any {
	for _, k := range keys {
		m, ok := v.(*Map)
		if !ok {
			return nil
		}
		v = m.Get(k)
	}
	return v
}

// Truthy is JavaScript truthiness.
func Truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0 && !math.IsNaN(x)
	case string:
		return x != ""
	}
	return true
}

// StrictEqual is JavaScript's === for document values: scalars by value, maps by identity, lists
// never (no caller compares lists).
func StrictEqual(a, b any) bool {
	switch x := a.(type) {
	case nil:
		return b == nil
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case float64:
		y, ok := b.(float64)
		return ok && x == y
	case string:
		y, ok := b.(string)
		return ok && x == y
	case *Map:
		y, ok := b.(*Map)
		return ok && x == y
	}
	return false
}

// JSString is JavaScript's String(v).
func JSString(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float64:
		return jscompat.NumberString(x)
	case string:
		return x
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			if e != nil {
				parts[i] = JSString(e)
			}
		}
		return strings.Join(parts, ",")
	}
	return "[object Object]"
}

// ToNumber is JavaScript's Number(v) (nil is null, which converts to 0).
func ToNumber(v any) float64 {
	switch x := v.(type) {
	case nil:
		return 0
	case bool:
		if x {
			return 1
		}
		return 0
	case float64:
		return x
	case string:
		return stringToNumber(x)
	case []any:
		switch len(x) {
		case 0:
			return 0
		case 1:
			return ToNumber(JSString(x[0]))
		}
	}
	return math.NaN()
}

func stringToNumber(s string) float64 {
	s = jscompat.Trim(s)
	if s == "" {
		return 0
	}
	switch s {
	case "Infinity", "+Infinity":
		return math.Inf(1)
	case "-Infinity":
		return math.Inf(-1)
	}
	if len(s) > 2 && s[0] == '0' {
		base := 0
		switch s[1] {
		case 'x', 'X':
			base = 16
		case 'o', 'O':
			base = 8
		case 'b', 'B':
			base = 2
		}
		if base != 0 {
			return parseRadix(s[2:], base)
		}
	}
	if !decimalLiteral(s) {
		return math.NaN()
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		// Out of range: ParseFloat returns ±Inf, which is what JavaScript gives too.
		return f
	}
	return f
}

func parseRadix(digits string, base int) float64 {
	if digits == "" {
		return math.NaN()
	}
	var f float64
	for _, c := range digits {
		var d int
		switch {
		case c >= '0' && c <= '9':
			d = int(c - '0')
		case c >= 'a' && c <= 'z':
			d = int(c-'a') + 10
		case c >= 'A' && c <= 'Z':
			d = int(c-'A') + 10
		default:
			return math.NaN()
		}
		if d >= base {
			return math.NaN()
		}
		f = f*float64(base) + float64(d)
	}
	return f
}

// decimalLiteral matches JavaScript's StrDecimalLiteral: [+-] (digits [. digits] | . digits) [e [+-] digits].
func decimalLiteral(s string) bool {
	i := 0
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		i++
	}
	intDigits := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
		intDigits++
	}
	fracDigits := 0
	if i < len(s) && s[i] == '.' {
		i++
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
			fracDigits++
		}
	}
	if intDigits == 0 && fracDigits == 0 {
		return false
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		expDigits := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
			expDigits++
		}
		if expDigits == 0 {
			return false
		}
	}
	return i == len(s)
}
