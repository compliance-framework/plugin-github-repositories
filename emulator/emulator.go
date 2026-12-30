// Package emulator is the emulator of the vendor's API for plugin-github-repositories. The plugin's tests import it, and
// cmd/ is its main package.
package emulator

import (
	"embed"

	"github.com/compliance-framework/ccf-plugin-harness/kit"

	"github.com/compliance-framework/plugin-github-repositories/emulator/handlers"
)

// Contract has the contract files.
//
//go:embed scope.json spec.lock harness.yaml spec scenarios
var Contract embed.FS

// Register adds the handlers to an emulator. A client gets the address of an SBOM's download, and nobody answers there.
func Register(s *kit.Server) { handlers.Register(s, nil) }

// WithStorage is Register for an emulator whose downloads work. An emulator only answers at its own address, so whoever
// starts it brings the server for the files, as integration/storage does.
func WithStorage(storage handlers.Storage) func(*kit.Server) {
	return func(s *kit.Server) { handlers.Register(s, storage) }
}
