package runtime

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime/debug"
	"strings"
)

// Version resolves the reported version from an ldflags override, build info, or "dev".
func Version(override string) string {
	if v := strings.TrimPrefix(strings.TrimSpace(override), "v"); v != "" {
		return v
	}
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return "dev"
	}
	return strings.TrimPrefix(info.Main.Version, "v")
}

// RunBasicCLI handles --help, -h, --version, unknown flags, and unexpected positional
// arguments with zero configuration. It returns handled=false when execution should continue.
func RunBasicCLI(name, description, versionOverride, configCode string, args []string, stdout, stderr io.Writer) (bool, int) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	var out bytes.Buffer
	flags.SetOutput(&out)
	flags.Usage = func() {
		fmt.Fprintf(&out, "Usage: %s [--version] [--help]\n\n", name)
		fmt.Fprintln(&out, description)
		fmt.Fprintln(&out, "Configuration comes from the environment. See https://github.com/mikomiel/unifi-agent-mcp#readme")
		fmt.Fprintln(&out, "\nOptions:")
		flags.PrintDefaults()
	}
	showVersion := flags.Bool("version", false, "print the version and exit")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if _, werr := io.WriteString(stdout, out.String()); werr != nil {
				return true, 1
			}
			return true, 0
		}
		_, _ = io.WriteString(stderr, out.String())
		return true, 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "%s: unexpected argument %q\n", configCode, flags.Arg(0))
		return true, 2
	}
	if *showVersion {
		if _, err := fmt.Fprintln(stdout, name, Version(versionOverride)); err != nil {
			return true, 1
		}
		return true, 0
	}
	return false, 0
}

// WriteJSONLine writes v as a single deterministic JSON line to w.
func WriteJSONLine(w io.Writer, v any) error {
	encoded, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return fmt.Errorf("marshal json line: %w", err)
	}
	line := make([]byte, 0, len(encoded)+1)
	line = append(line, encoded...)
	line = append(line, '\n')
	if _, err := w.Write(line); err != nil {
		return fmt.Errorf("write json line: %w", err)
	}
	return nil
}
