// Command unifi-firewall-executor applies approved UniFi Network firewall changes.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
)

const binaryName = "unifi-firewall-executor"

// buildVersion may be set at build time with -ldflags "-X main.buildVersion=...".
var buildVersion string

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(binaryName, flag.ContinueOnError)
	var out bytes.Buffer
	flags.SetOutput(&out)
	flags.Usage = func() {
		fmt.Fprintf(&out, "Usage: %s [--version] [--help]\n\n", binaryName)
		fmt.Fprintln(&out, "Apply firewall changes that an operator approved.")
		fmt.Fprintln(&out, "Configuration comes from the environment. See https://github.com/mikomiel/unifi-agent-mcp#readme")
		fmt.Fprintln(&out, "\nOptions:")
		flags.PrintDefaults()
	}
	showVersion := flags.Bool("version", false, "print the version and exit")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if _, werr := io.WriteString(stdout, out.String()); werr != nil {
				return 1
			}
			return 0
		}
		_, _ = io.WriteString(stderr, out.String())
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "UNIFI_EXECUTOR_CONFIG: unexpected argument %q\n", flags.Arg(0))
		return 2
	}
	if *showVersion {
		_, err := fmt.Fprintln(stdout, binaryName, version())
		if err != nil {
			return 1
		}
		return 0
	}
	fmt.Fprintln(stderr, "UNIFI_EXECUTOR_CONFIG: Go executor runtime is not yet implemented")
	return 2
}

func version() string {
	if v := strings.TrimPrefix(strings.TrimSpace(buildVersion), "v"); v != "" {
		return v
	}
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return "dev"
	}
	return strings.TrimPrefix(info.Main.Version, "v")
}
