// Command unifi-firewall-executor applies approved UniFi Network firewall changes.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
)

const binaryName = "unifi-firewall-executor"

// version may be set at build time with -ldflags "-X main.version=...".
var version string

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	handled, code := runtime.RunBasicCLI(
		binaryName,
		"Apply firewall changes that an operator approved.",
		version,
		"UNIFI_EXECUTOR_CONFIG",
		args,
		stdout,
		stderr,
	)
	if handled {
		return code
	}
	fmt.Fprintln(stderr, "UNIFI_EXECUTOR_CONFIG: Go executor runtime is not yet implemented")
	return 2
}
