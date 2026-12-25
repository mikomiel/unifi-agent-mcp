// Package runtime provides configuration parsing, systemd notification, and CLI helpers
// shared by the unifi-agent-mcp and unifi-firewall-executor binaries.
package runtime

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Env looks up an environment variable by name, matching os.LookupEnv.
type Env func(string) (string, bool)

// EnvGet returns the value of name or the empty string when unset or nil env.
func EnvGet(env Env, name string) string {
	if env == nil {
		return ""
	}
	v, _ := env(name)
	return v
}

// ConfigError reports a missing or invalid setting using only the stable error code,
// the setting name (or field path), and a fixed short reason without input values.
type ConfigError struct {
	Code    string
	Setting string
	Reason  string
}

// NewConfigError returns a ConfigError carrying no caller-supplied values.
func NewConfigError(code, setting, reason string) *ConfigError {
	return &ConfigError{Code: code, Setting: setting, Reason: reason}
}

func (e *ConfigError) Error() string {
	return fmt.Sprintf("%s: %s: %s", e.Code, e.Setting, e.Reason)
}

// ReadSecret reads a credential from name or name+"_FILE", never both at once.
// It fails closed with ConfigError and never includes secret or file contents in errors.
func ReadSecret(env Env, name, code string, required bool) (string, error) {
	direct := strings.TrimSpace(EnvGet(env, name))
	fileSetting := name + "_FILE"
	filePath := strings.TrimSpace(EnvGet(env, fileSetting))
	if direct != "" && filePath != "" {
		return "", NewConfigError(code, name, "cannot be set together with "+fileSetting)
	}
	if filePath != "" {
		raw, err := os.ReadFile(filePath)
		if err != nil {
			return "", NewConfigError(code, fileSetting, "file is unreadable")
		}
		if !utf8.Valid(raw) {
			return "", NewConfigError(code, fileSetting, "file is not valid UTF-8")
		}
		value := strings.TrimSpace(string(raw))
		if value == "" {
			return "", NewConfigError(code, fileSetting, "file is empty")
		}
		return value, nil
	}
	if required && direct == "" {
		return "", NewConfigError(code, name, "not set")
	}
	return direct, nil
}

// ReadNonEmpty returns the trimmed value of name or a ConfigError if unset or blank.
func ReadNonEmpty(env Env, name, code string) (string, error) {
	value := strings.TrimSpace(EnvGet(env, name))
	if value == "" {
		return "", NewConfigError(code, name, "not set")
	}
	return value, nil
}

// ParseBool parses an optional boolean environment variable, failing closed on unknown text.
func ParseBool(env Env, name, code string, defaultVal bool) (bool, error) {
	raw := strings.TrimSpace(EnvGet(env, name))
	if raw == "" {
		return defaultVal, nil
	}
	switch strings.ToLower(raw) {
	case "1", "true", "yes":
		return true, nil
	case "0", "false", "no":
		return false, nil
	default:
		return false, NewConfigError(code, name, "must be a boolean value")
	}
}

// ParseOptionalInt parses an optional strict ASCII integer in [minVal, maxVal].
// When unset, it returns (0, false, nil). Set-but-blank values fail closed.
func ParseOptionalInt(env Env, name, code string, minVal, maxVal int, unit string) (int, bool, error) {
	if env == nil {
		return 0, false, nil
	}
	raw, ok := env(name)
	if !ok {
		return 0, false, nil
	}
	value, valid := parseStrictASCIIInt(raw)
	if !valid || value < minVal || value > maxVal {
		suffix := ""
		if unit != "" {
			suffix = " " + unit
		}
		return 0, false, NewConfigError(code, name, fmt.Sprintf("must be an integer from %d to %d%s", minVal, maxVal, suffix))
	}
	return value, true, nil
}

// ParseInt parses an optional strict ASCII integer in [minVal, maxVal], returning defaultVal when unset.
func ParseInt(env Env, name, code string, defaultVal, minVal, maxVal int, unit string) (int, error) {
	value, ok, err := ParseOptionalInt(env, name, code, minVal, maxVal, unit)
	if err != nil {
		return 0, err
	}
	if !ok {
		return defaultVal, nil
	}
	return value, nil
}

func parseStrictASCIIInt(raw string) (int, bool) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return 0, false
	}
	for i := range len(text) {
		if text[i] < '0' || text[i] > '9' {
			return 0, false
		}
	}
	value, err := strconv.Atoi(text)
	if err != nil {
		return 0, false
	}
	return value, true
}
