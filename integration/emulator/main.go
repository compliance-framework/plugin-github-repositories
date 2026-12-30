// Command emulator serves the emulator of emulator/ together with the storage host for its downloads, for a plugin that
// runs on the same machine.
package main

import (
	"github.com/compliance-framework/ccf-plugin-harness/kit"

	emulator "github.com/compliance-framework/plugin-github-repositories/emulator"
	"github.com/compliance-framework/plugin-github-repositories/integration/storage"
)

func main() { kit.Main(emulator.Contract, emulator.WithStorage(storage.Serve)) }
