// Command unifi-agent-mcp serves read-only UniFi Network inspection and optional firewall tools.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
)

const binaryName = "unifi-agent-mcp"

// version may be set at build time with -ldflags "-X main.version=...".
var version string

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	handled, code := runtime.RunBasicCLI(
		binaryName,
		"MCP server for UniFi Network inspection and firewall requests.",
		version,
		"UNIFI_MCP_CONFIG",
		args,
		stdout,
		stderr,
	)
	if handled {
		return code
	}
	fmt.Fprintln(stderr, "UNIFI_MCP_CONFIG: Go MCP runtime is not yet implemented")
	return 2
}
