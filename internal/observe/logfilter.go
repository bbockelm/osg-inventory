package observe

import (
	"context"
	"io"
	"log/slog"
)

// QuietLibraryLogs makes slog's default logger write text to w and drop the CEDAR library's
// records below warning level. CEDAR logs every step of every connection's security handshake
// at info through slog's default logger; one poll would otherwise write dozens of lines.
func QuietLibraryLogs(w io.Writer) {
	slog.SetDefault(slog.New(cedarFilter{next: slog.NewTextHandler(w, nil)}))
}

// cedarFilter drops records below warning that carry destination=cedar.
type cedarFilter struct {
	next slog.Handler
}

func (f cedarFilter) Enabled(ctx context.Context, l slog.Level) bool { return f.next.Enabled(ctx, l) }

func (f cedarFilter) Handle(ctx context.Context, r slog.Record) error {
	if r.Level < slog.LevelWarn {
		cedar := false
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "destination" && a.Value.String() == "cedar" {
				cedar = true
				return false
			}
			return true
		})
		if cedar {
			return nil
		}
	}
	return f.next.Handle(ctx, r)
}

func (f cedarFilter) WithAttrs(as []slog.Attr) slog.Handler {
	return cedarFilter{next: f.next.WithAttrs(as)}
}

func (f cedarFilter) WithGroup(name string) slog.Handler {
	return cedarFilter{next: f.next.WithGroup(name)}
}
