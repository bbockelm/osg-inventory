//go:build !embed_frontend

// Package webui holds the web UI's static export when the binary is built with -tags
// embed_frontend. Without the tag there is none, and the server serves WEB_DIR instead.
package webui

import "io/fs"

// FS returns the embedded export, or nil when the binary has none.
func FS() fs.FS { return nil }

// Embedded reports whether the export is compiled into this binary.
func Embedded() bool { return false }
