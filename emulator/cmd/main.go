// Command emulator serves the emulator of plugin-github-repositories.
package main

import (
	"github.com/compliance-framework/ccf-plugin-harness/kit"

	emulator "github.com/compliance-framework/plugin-github-repositories/emulator"
)

func main() { kit.Main(emulator.Contract, emulator.Register) }
