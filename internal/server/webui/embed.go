//go:build embed_frontend

// Package webui holds the web UI's static export when the binary is built with -tags
// embed_frontend. Copy the export (web/out) to internal/server/webui/dist before building.
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var content embed.FS

// FS returns the embedded export, or nil when the binary has none.
func FS() fs.FS {
	sub, err := fs.Sub(content, "dist")
	if err != nil {
		panic(err) // "dist" is a valid path: fs.Sub cannot fail
	}
	return sub
}

// Embedded reports whether the export is compiled into this binary.
func Embedded() bool { return true }
