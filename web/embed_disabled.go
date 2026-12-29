//go:build no_webui

package web

import (
	"errors"
	"io/fs"
)

// Embedded reports false when built with -tags no_webui (headless/router build).
func Embedded() bool { return false }

// FS returns an error in headless builds; external_dir may still be used at runtime.
func FS() (fs.FS, error) {
	return nil, errors.New("built with -tags no_webui: embedded Web UI is disabled")
}
