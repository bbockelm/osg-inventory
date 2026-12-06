package model

import (
	"fmt"
	"time"
)

// TimeLayout is the timestamp format stored in the database and shown in every API: UTC,
// millisecond precision, "Z" suffix (2026-12-05T20:01:02.170Z). Stored timestamps are compared
// as strings, so everything written must use this exact format.
const TimeLayout = "2006-01-02T15:04:05.000Z"

// FormatTime renders t in TimeLayout (truncated, not rounded, to the millisecond).
func FormatTime(t time.Time) string {
	return t.UTC().Format(TimeLayout)
}

// NowString is FormatTime(time.Now()).
func NowString() string { return FormatTime(time.Now()) }

// ParseTime parses a stored timestamp (any RFC 3339 time is accepted).
func ParseTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid timestamp %q: %w", s, err)
	}
	return t.UTC(), nil
}
