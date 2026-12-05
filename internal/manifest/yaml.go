package manifest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// ParseAll parses a stream of YAML documents into document values. A malformed document fails
// the whole stream.
func ParseAll(text []byte) ([]any, error) {
	dec := yaml.NewDecoder(bytes.NewReader(text))
	var out []any
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		v, err := newConverter().document(&doc)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
}

// Parse parses a YAML text holding at most one document; it is nil when the text is empty.
func Parse(text []byte) (any, error) {
	docs, err := ParseAll(text)
	if err != nil {
		return nil, err
	}
	switch len(docs) {
	case 0:
		return nil, nil
	case 1:
		return docs[0], nil
	}
	return nil, errors.New("source contains multiple documents")
}

// Objects parses a manifest stream and returns the documents that are Kubernetes objects:
// mappings with a string kind.
func Objects(text []byte) ([]*Map, error) {
	docs, err := ParseAll(text)
	if err != nil {
		return nil, fmt.Errorf("YAML parse error: %w", err)
	}
	var out []*Map
	for _, d := range docs {
		m, ok := d.(*Map)
		if !ok {
			continue
		}
		if _, ok := m.Get("kind").(string); ok {
			out = append(out, m)
		}
	}
	return out, nil
}

type converter struct {
	// anchored holds the value built for each anchored node, so aliases share it.
	anchored map[*yaml.Node]any
}

func newConverter() *converter { return &converter{anchored: map[*yaml.Node]any{}} }

func (c *converter) document(n *yaml.Node) (any, error) {
	if n.Kind != yaml.DocumentNode {
		return c.value(n)
	}
	if len(n.Content) == 0 {
		return nil, nil
	}
	return c.value(n.Content[0])
}

func (c *converter) value(n *yaml.Node) (any, error) {
	switch n.Kind {
	case yaml.AliasNode:
		if v, ok := c.anchored[n.Alias]; ok {
			return v, nil
		}
		return c.value(n.Alias)
	case yaml.ScalarNode:
		v := scalarValue(n)
		if n.Anchor != "" {
			c.anchored[n] = v
		}
		return v, nil
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, e := range n.Content {
			v, err := c.value(e)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		if n.Anchor != "" {
			c.anchored[n] = out
		}
		return out, nil
	case yaml.MappingNode:
		return c.mapping(n)
	case yaml.DocumentNode:
		return c.document(n)
	}
	return nil, fmt.Errorf("line %d: unexpected YAML node", n.Line)
}

func (c *converter) mapping(n *yaml.Node) (*Map, error) {
	m := NewMap()
	if n.Anchor != "" {
		c.anchored[n] = m
	}
	var seenKeys []any
	for i := 0; i+1 < len(n.Content); i += 2 {
		kn, vn := n.Content[i], n.Content[i+1]
		key, err := c.value(kn)
		if err != nil {
			return nil, err
		}
		if isScalar(key) {
			for _, s := range seenKeys {
				if StrictEqual(s, key) {
					return nil, fmt.Errorf("line %d: map keys must be unique", kn.Line)
				}
			}
			seenKeys = append(seenKeys, key)
		}
		v, err := c.value(vn)
		if err != nil {
			return nil, err
		}
		m.Set(stringKey(key, kn), v)
	}
	return m, nil
}

func isScalar(v any) bool {
	switch v.(type) {
	case *Map, []any:
		return false
	}
	return true
}

// stringKey is the property name a mapping key becomes.
func stringKey(key any, n *yaml.Node) string {
	switch key.(type) {
	case nil:
		return ""
	case *Map, []any:
		// Collection keys do not occur in Kubernetes manifests; use their source text.
		var b strings.Builder
		enc := yaml.NewEncoder(&b)
		_ = enc.Encode(n)
		_ = enc.Close()
		return strings.TrimSpace(b.String())
	}
	return JSString(key)
}

const quotedStyles = yaml.DoubleQuotedStyle | yaml.SingleQuotedStyle | yaml.LiteralStyle | yaml.FoldedStyle

func scalarValue(n *yaml.Node) any {
	if n.Style&yaml.TaggedStyle != 0 {
		return taggedScalar(n.Tag, n.Value)
	}
	if n.Style&quotedStyles != 0 {
		return n.Value
	}
	return ResolvePlain(n.Value)
}

// taggedScalar resolves a scalar with an explicit tag. Unknown tags keep the text as a string.
func taggedScalar(tag, s string) any {
	switch tag {
	case "!!str":
		return s
	case "!!null":
		if nullRe.MatchString(s) {
			return nil
		}
	case "!!bool":
		if boolRe.MatchString(s) {
			return s[0] == 't' || s[0] == 'T'
		}
	case "!!int", "!!float":
		if v, ok := resolveNumber(s); ok {
			return v
		}
	}
	return s
}

var (
	nullRe     = regexp.MustCompile(`^(?:~|[Nn]ull|NULL)?$`)
	boolRe     = regexp.MustCompile(`^(?:[Tt]rue|TRUE|[Ff]alse|FALSE)$`) //nolint:misspell // YAML boolean spellings
	intOctRe   = regexp.MustCompile(`^0o[0-7]+$`)
	intRe      = regexp.MustCompile(`^[-+]?[0-9]+$`)
	intHexRe   = regexp.MustCompile(`^0x[0-9a-fA-F]+$`)
	floatNaNRe = regexp.MustCompile(`^(?:[-+]?\.(?:inf|Inf|INF)|\.nan|\.NaN|\.NAN)$`)
	floatExpRe = regexp.MustCompile(`^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)[eE][-+]?[0-9]+$`)
	floatRe    = regexp.MustCompile(`^[-+]?(?:\.[0-9]+|[0-9]+\.[0-9]*)$`)
)

// ResolvePlain resolves an untagged plain scalar with the YAML 1.2 core schema: null, booleans
// (true/True/TRUE, false/...), integers (decimal, 0o octal, 0x hex), floats (.inf, .nan, decimal
// and exponent forms); anything else is a string. Numbers are float64.
func ResolvePlain(s string) any {
	if nullRe.MatchString(s) {
		return nil
	}
	if boolRe.MatchString(s) {
		return s[0] == 't' || s[0] == 'T'
	}
	if v, ok := resolveNumber(s); ok {
		return v
	}
	return s
}

func resolveNumber(s string) (float64, bool) {
	switch {
	case intOctRe.MatchString(s):
		return parseRadix(s[2:], 8), true
	case intRe.MatchString(s):
		return parseDecimal(s), true
	case intHexRe.MatchString(s):
		return parseRadix(s[2:], 16), true
	case floatNaNRe.MatchString(s):
		switch {
		case strings.HasSuffix(strings.ToLower(s), "nan"):
			return math.NaN(), true
		case s[0] == '-':
			return math.Inf(-1), true
		}
		return math.Inf(1), true
	case floatExpRe.MatchString(s), floatRe.MatchString(s):
		return parseDecimal(s), true
	}
	return 0, false
}

// parseDecimal converts a decimal literal (already validated) to the nearest float64; values out
// of range become ±Inf.
func parseDecimal(s string) float64 {
	f, _ := strconv.ParseFloat(s, 64)
	return f
}
