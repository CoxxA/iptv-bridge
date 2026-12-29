//go:build !no_webui

package web

import (
	"embed"
	"io/fs"
)

//go:embed dist/*
var distFS embed.FS

// Embedded reports whether the default Web UI assets were compiled into the binary.
func Embedded() bool { return true }

// FS returns the embedded static assets rooted at dist/.
func FS() (fs.FS, error) {
	return fs.Sub(distFS, "dist")
}
