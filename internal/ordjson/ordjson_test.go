package ordjson

import "testing"

func TestRoundTripKeepsOrder(t *testing.T) {
	in := `{"z":1,"a":[true,null,"x"],"m":{"b":2.5,"a":1e21,"c":-0.000001},"2":"two","10":"ten","1":"one"}`
	v, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	// Array-index keys come first, ascending, as in JavaScript.
	want := `{"1":"one","2":"two","10":"ten","z":1,"a":[true,null,"x"],"m":{"b":2.5,"a":1e+21,"c":-0.000001}}`
	if got := MustString(v); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestDuplicateKeys(t *testing.T) {
	v, _ := Parse([]byte(`{"a":1,"b":2,"a":3}`))
	if got := MustString(v); got != `{"a":3,"b":2}` {
		t.Errorf("got %s", got)
	}
}

func TestStringEscapes(t *testing.T) {
	if got := MustString("<a>& \"\\\b\f\n\r\t\x01é😀"); got != "\"<a>& \\\"\\\\\\b\\f\\n\\r\\t\\u0001é😀\"" {
		t.Errorf("got %s", got)
	}
}

func TestObjectEdits(t *testing.T) {
	o := NewObject().Set("a", 1.0).Set("b", 2.0).Set("c", 3.0)
	o.Set("a", 9.0)
	o.Delete("b")
	if got := MustString(o); got != `{"a":9,"c":3}` {
		t.Errorf("got %s", got)
	}
	c := o.Clone()
	c.Set("d", 4.0)
	if o.Has("d") || !c.Has("d") {
		t.Error("clone shares state")
	}
}

func TestString(t *testing.T) {
	cases := map[string]any{"3.11": 3.11, "true": true, "null": nil, "a,,1": []any{"a", nil, 1.0}, "[object Object]": NewObject()}
	for want, v := range cases {
		if got := String(v); got != want {
			t.Errorf("String(%v) = %q, want %q", v, got, want)
		}
	}
}

func TestUTF16(t *testing.T) {
	s := "a😀b"
	if UTF16Len(s) != 4 || UTF16Prefix(s, 2) != "a" || UTF16Prefix(s, 3) != "a😀" || UTF16Prefix(s, 10) != s {
		t.Errorf("len %d, prefixes %q %q", UTF16Len(s), UTF16Prefix(s, 2), UTF16Prefix(s, 3))
	}
}

func TestParseRejectsTrailingData(t *testing.T) {
	if _, err := Parse([]byte(`{"a":1} x`)); err == nil {
		t.Error("trailing data accepted")
	}
}
