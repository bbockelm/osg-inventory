package jscompat

import (
	"reflect"
	"testing"
)

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// The expected signs are what Node's String.prototype.localeCompare (ICU, en-US) returns.
func TestLocaleCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"a", "B", -1}, {"a", "A", -1}, {"A", "a", 1}, {"a-b", "ab", -1}, {"a_b", "ab", -1}, {"a.b", "a-b", 1},
		{"10.0.0.1:1094", "9.0.0.1", -1}, {"https://a.org", "cache.example.org", 1}, {"osg-prod", "osg", 1},
		{"osg-prod", "osg_prod", 1}, {"Tiger", "tiger", 1}, {"élan", "elan", 1}, {"élan", "ezra", -1},
		{"x1", "x10", -1}, {"x2", "x10", 1}, {"", "a", -1}, {"a b", "a-b", -1}, {"a:b", "a/b", -1},
		{"https://x.org:8443", "https://x.org/", -1}, {"xrootd://h:1094", "https://h", 1}, {"UPPER", "lower", 1},
		{"ä", "b", -1}, {"same", "same", 0},
	}
	for _, c := range cases {
		if got := sign(LocaleCompare(c.a, c.b)); got != c.want {
			t.Errorf("LocaleCompare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestCompareUTF16(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"a", "b", -1}, {"B", "a", -1}, {"ab", "a", 1}, {"", "", 0},
		// U+FF5E sorts after the surrogate pair of U+1F600 in UTF-16, before it in UTF-8.
		{"\uff5e", "\U0001F600", 1},
	}
	for _, c := range cases {
		if got := sign(Compare(c.a, c.b)); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestFieldsAndTrim(t *testing.T) {
	if got := Fields(" a\u00a0b\tc\u3000d\ufeffe  "); !reflect.DeepEqual(got, []string{"a", "b", "c", "d", "e"}) {
		t.Errorf("Fields = %q", got)
	}
	if got := Fields("x\u0085y"); !reflect.DeepEqual(got, []string{"x\u0085y"}) {
		t.Errorf("U+0085 is not JavaScript whitespace: %q", got)
	}
	if got := Trim("\ufeff v1 \n"); got != "v1" {
		t.Errorf("Trim = %q", got)
	}
}

func TestNumberString(t *testing.T) {
	cases := map[float64]string{
		0: "0", 123: "123", 0.5: "0.5", 1e21: "1e+21", 1.5e-7: "1.5e-7", 99999999999999999999: "100000000000000000000",
		-2: "-2",
	}
	for in, want := range cases {
		if got := NumberString(in); got != want {
			t.Errorf("NumberString(%v) = %q, want %q", in, got, want)
		}
	}
}
