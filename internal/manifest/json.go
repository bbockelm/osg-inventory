package manifest

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/djw8605/osg-inventory/internal/jscompat"
)

// JSON encodes a document value the way JSON.stringify does: keys in property order (see
// Map.Keys), numbers in JavaScript notation, NaN and infinities as null.
func JSON(v any) []byte {
	return appendJSON(nil, v)
}

func appendJSON(b []byte, v any) []byte {
	switch x := v.(type) {
	case nil:
		return append(b, "null"...)
	case bool:
		if x {
			return append(b, "true"...)
		}
		return append(b, "false"...)
	case float64:
		return appendNumber(b, x)
	case string:
		return appendString(b, x)
	case []any:
		b = append(b, '[')
		for i, e := range x {
			if i > 0 {
				b = append(b, ',')
			}
			b = appendJSON(b, e)
		}
		return append(b, ']')
	case *Map:
		b = append(b, '{')
		for i, k := range x.Keys() {
			if i > 0 {
				b = append(b, ',')
			}
			b = appendString(b, k)
			b = append(b, ':')
			b = appendJSON(b, x.vals[k])
		}
		return append(b, '}')
	}
	return append(b, "null"...)
}

func appendNumber(b []byte, f float64) []byte {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return append(b, "null"...)
	}
	return append(b, jscompat.NumberString(f)...)
}

const hexDigits = "0123456789abcdef"

// appendString quotes s as JSON.stringify does: only ", \ and control characters are escaped,
// with the short forms \b \f \n \r \t.
func appendString(b []byte, s string) []byte {
	b = append(b, '"')
	for i := 0; i < len(s); {
		c := s[i]
		if c >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[i:])
			b = utf8.AppendRune(b, r)
			i += size
			continue
		}
		switch c {
		case '"':
			b = append(b, '\\', '"')
		case '\\':
			b = append(b, '\\', '\\')
		case '\b':
			b = append(b, '\\', 'b')
		case '\f':
			b = append(b, '\\', 'f')
		case '\n':
			b = append(b, '\\', 'n')
		case '\r':
			b = append(b, '\\', 'r')
		case '\t':
			b = append(b, '\\', 't')
		default:
			if c < 0x20 {
				b = append(b, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
			} else {
				b = append(b, c)
			}
		}
		i++
	}
	return append(b, '"')
}

// volatileAnnotationPrefix marks annotations that change on every render (Helm stamps random
// checksums into them); they say nothing about what runs and are left out of hashes.
const volatileAnnotationPrefix = "checksum/"

// StableHash is the hex SHA-256 of the canonical JSON of objs: map keys sorted (by UTF-16 code
// units) and checksum/* annotations dropped. It is the endpoint context hash.
func StableHash(objs []any) string {
	sum := sha256.Sum256(appendCanonical(nil, objs, ""))
	return hex.EncodeToString(sum[:])
}

func appendCanonical(b []byte, v any, key string) []byte {
	switch x := v.(type) {
	case []any:
		b = append(b, '[')
		for i, e := range x {
			if i > 0 {
				b = append(b, ',')
			}
			b = appendCanonical(b, e, "")
		}
		return append(b, ']')
	case *Map:
		sorted := append([]string(nil), x.keys...)
		slices.SortFunc(sorted, jscompat.Compare)
		kept := sorted[:0]
		for _, k := range sorted {
			if key == "annotations" && strings.HasPrefix(k, volatileAnnotationPrefix) {
				continue
			}
			kept = append(kept, k)
		}
		b = append(b, '{')
		// The canonical object is built in sorted order, and JSON.stringify then enumerates
		// its index-like keys first.
		for i, k := range jsKeyOrder(kept) {
			if i > 0 {
				b = append(b, ',')
			}
			b = appendString(b, k)
			b = append(b, ':')
			b = appendCanonical(b, x.vals[k], k)
		}
		return append(b, '}')
	}
	return appendJSON(b, v)
}
