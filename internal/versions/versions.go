// Package versions parses and compares the loosely formatted version strings scans report
// ("v7.10.2", "1.25.3-alpine", "7.10.2-rc.1", "9.0") and evaluates search operators on them.
package versions

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/djw8605/osg-inventory/internal/jscompat"
)

// Op is a search operator on a version.
type Op string

// Operators. OpPrefix (":") matches versions that start with the given segments.
const (
	OpEq     Op = "="
	OpNe     Op = "!="
	OpLt     Op = "<"
	OpLe     Op = "<="
	OpGt     Op = ">"
	OpGe     Op = ">="
	OpPrefix Op = ":"
)

var (
	prerelease = regexp.MustCompile(`^(?i:alpha|beta|rc|pre|dev|snapshot)`)
	alphaOnly  = regexp.MustCompile(`^[a-zA-Z]+$`)
	digitsOnly = regexp.MustCompile(`^[0-9]+$`)
)

// segment is a numeric or a (lowercased) textual version segment.
type segment struct {
	num   float64
	str   string
	isNum bool
}

func (s segment) String() string {
	if s.isNum {
		return jscompat.NumberString(s.num)
	}
	return s.str
}

func isSep(r rune) bool { return r == '.' || r == '-' || r == '+' || r == '_' }

func parseVersion(v string) []segment {
	v = jscompat.Trim(v)
	if len(v) > 0 && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:]
	}
	parts := strings.FieldsFunc(v, isSep)
	// Drop trailing purely alphabetic segments that are not prerelease markers ("-alpine", "-bookworm").
	for len(parts) > 0 {
		last := parts[len(parts)-1]
		if alphaOnly.MatchString(last) && !prerelease.MatchString(last) {
			parts = parts[:len(parts)-1]
		} else {
			break
		}
	}
	out := make([]segment, len(parts))
	for i, p := range parts {
		if digitsOnly.MatchString(p) {
			n, _ := strconv.ParseFloat(p, 64) // digits only: cannot fail except overflow to +Inf, as in JS
			out[i] = segment{num: n, isNum: true}
		} else {
			out[i] = segment{str: strings.ToLower(p)}
		}
	}
	return out
}

func compareSegment(a, b segment) int {
	if a.isNum && b.isNum {
		switch {
		case a.num < b.num:
			return -1
		case a.num > b.num:
			return 1
		}
		return 0
	}
	return jscompat.Compare(a.String(), b.String())
}

func isPrerelease(s segment) bool {
	return !s.isNum && prerelease.MatchString(s.str)
}

// Compare returns a negative number, zero or a positive number as a is older than, the same as
// or newer than b. A prerelease ("-rc.1") sorts before the release it precedes; a shorter
// version sorts before a longer one it is a prefix of.
func Compare(a, b string) int {
	pa := parseVersion(a)
	pb := parseVersion(b)
	n := max(len(pa), len(pb))
	for i := range n {
		if i >= len(pa) {
			if isPrerelease(pb[i]) {
				return 1
			}
			return -1
		}
		if i >= len(pb) {
			if isPrerelease(pa[i]) {
				return -1
			}
			return 1
		}
		if c := compareSegment(pa[i], pb[i]); c != 0 {
			return c
		}
	}
	return 0
}

// HasPrefix reports whether v starts with the segments of prefix ("9.0.85" has prefix "9.0",
// "9.01" does not).
func HasPrefix(v, prefix string) bool {
	pv := parseVersion(v)
	pp := parseVersion(prefix)
	if len(pp) == 0 || len(pp) > len(pv) {
		return false
	}
	for i, seg := range pp {
		if compareSegment(seg, pv[i]) != 0 {
			return false
		}
	}
	return true
}

// Satisfies evaluates "v op target". An unknown operator is never satisfied.
func Satisfies(v string, op Op, target string) bool {
	if op == OpPrefix {
		return HasPrefix(v, target)
	}
	c := Compare(v, target)
	switch op {
	case OpEq:
		return c == 0
	case OpNe:
		return c != 0
	case OpLt:
		return c < 0
	case OpLe:
		return c <= 0
	case OpGt:
		return c > 0
	case OpGe:
		return c >= 0
	}
	return false
}
