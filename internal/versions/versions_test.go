package versions

import "testing"

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"9.0.85", "9.0.90", -1},
		{"v7.10.2", "7.10.2", 0},
		{"1.25.3-alpine", "1.25.3", 0},
		{"7.10.2-rc.1", "7.10.2", -1},
		{"7.10.2-rc.1", "7.10.2-rc.2", -1},
		{"9.0", "9.0.85", -1},
		{"10.0.1", "9.9", 1},
		{"2.11.1", "2.11.1", 0},
		{"1.2.10", "1.2.9", 1},
		{"V3", "3.0.1", -1},
	}
	for _, c := range cases {
		if got := sign(Compare(c.a, c.b)); got != c.want {
			t.Errorf("Compare(%q, %q) sign = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := sign(Compare(c.b, c.a)); got != -c.want {
			t.Errorf("Compare(%q, %q) sign = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestHasPrefix(t *testing.T) {
	cases := []struct {
		v, prefix string
		want      bool
	}{
		{"9.0.85", "9.0", true},
		{"9.0.85", "9", true},
		{"v9.0.85", "9.0", true},
		{"9.01", "9.0", false},
		{"9.10.1", "9.1", false},
	}
	for _, c := range cases {
		if got := HasPrefix(c.v, c.prefix); got != c.want {
			t.Errorf("HasPrefix(%q, %q) = %v, want %v", c.v, c.prefix, got, c.want)
		}
	}
}

func TestSatisfies(t *testing.T) {
	cases := []struct {
		v      string
		op     Op
		target string
		want   bool
	}{
		{"9.0.85", OpLt, "9.0.90", true},
		{"9.0.90", OpLt, "9.0.90", false},
		{"9.0.90", OpLe, "9.0.90", true},
		{"9.0.95", OpGt, "9.0.90", true},
		{"9.0.90", OpGe, "9.0.90", true},
		{"v9.0.90", OpEq, "9.0.90", true},
		{"9.0.91", OpNe, "9.0.90", true},
		{"1.25.3", OpPrefix, "1.25", true},
	}
	for _, c := range cases {
		if got := Satisfies(c.v, c.op, c.target); got != c.want {
			t.Errorf("Satisfies(%q %s %q) = %v, want %v", c.v, c.op, c.target, got, c.want)
		}
	}
}
