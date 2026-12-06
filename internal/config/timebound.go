package config

import (
	"strings"
	"time"
)

// ParseTimeBound reads one end of a time range: an RFC 3339 time (2026-12-01T12:00:00Z), a UTC
// date (2026-12-01, its midnight), or a duration back from now (90m, 24h, 7d). An empty string is
// the zero time.
func ParseTimeBound(s string, now time.Time) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t, nil
	}
	if d, err := ParseDuration(s); err == nil {
		return now.Add(-d).UTC(), nil
	}
	return time.Time{}, errorf("invalid time \"%s\" (use an RFC 3339 time, a date such as 2026-12-01, or a duration back from now such as 7d)", s)
}
