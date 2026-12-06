package worker

import (
	"io"
	"log/slog"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// NewLogger writes one JSON object per event to w: {"ts": "...", "event": "...", fields...}.
// The message of a record is its event name; levels are not written.
func NewLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: slog.LevelDebug,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) > 0 {
				return a
			}
			switch a.Key {
			case slog.TimeKey:
				if t, ok := a.Value.Any().(time.Time); ok {
					return slog.String("ts", model.FormatTime(t))
				}
				return slog.Attr{}
			case slog.LevelKey:
				return slog.Attr{}
			case slog.MessageKey:
				return slog.Attr{Key: "event", Value: a.Value}
			}
			return a
		},
	}))
}
