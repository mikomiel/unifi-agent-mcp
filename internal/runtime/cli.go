package runtime

import (
	json "encoding/json/v2"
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
