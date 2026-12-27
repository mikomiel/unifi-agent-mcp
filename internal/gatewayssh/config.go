// Package gatewayssh runs fixed, read-only diagnostic commands over hardened OpenSSH.
package gatewayssh

import (
	"net/netip"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	// DefaultUser is the default SSH user when UNIFI_GATEWAY_SSH_USER is unset.
	DefaultUser = "root"
	// DefaultPort is the default SSH port when UNIFI_GATEWAY_SSH_PORT is unset.
	DefaultPort = 22
	// DefaultTimeoutSeconds is the default per-call command timeout in seconds.
	DefaultTimeoutSeconds = 20
	// DefaultSSHBinary is the default OpenSSH client executable name.
	DefaultSSHBinary = "ssh"

	minPort           = 1
	maxPort           = 65535
	minTimeoutSeconds = 1
	maxTimeoutSeconds = 60

	envHost           = "UNIFI_GATEWAY_SSH_HOST"
	envUser           = "UNIFI_GATEWAY_SSH_USER"
	envPort           = "UNIFI_GATEWAY_SSH_PORT"
	envKeyFile        = "UNIFI_GATEWAY_SSH_KEY_FILE"
	envKnownHostsFile = "UNIFI_GATEWAY_SSH_KNOWN_HOSTS_FILE"
	envTimeoutSeconds = "UNIFI_GATEWAY_SSH_TIMEOUT_SECONDS"
)

var secondaryEnvVars = []string{
	envUser,
	envPort,
	envKeyFile,
	envKnownHostsFile,
	envTimeoutSeconds,
}

// Config holds validated settings for hardened read-only gateway SSH diagnostics.
type Config struct {
	Host           string
	User           string
	Port           int
	KeyFile        string
	KnownHostsFile string
	Timeout        time.Duration
	SSHBinary      string
}

// ConfigFromEnv loads optional gateway SSH configuration from env.
// It returns (nil, false, nil) when all UNIFI_GATEWAY_SSH_* variables are unset or empty.
// Setting any secondary variable without UNIFI_GATEWAY_SSH_HOST fails closed.
func ConfigFromEnv(env runtime.Env) (*Config, bool, error) {
	host := strings.TrimSpace(runtime.EnvGet(env, envHost))
	if host == "" {
		for _, name := range secondaryEnvVars {
			if strings.TrimSpace(runtime.EnvGet(env, name)) != "" {
				return nil, false, runtime.NewConfigError(unifi.CodeMCPConfig, envHost, "required when gateway SSH settings are set")
			}
		}
		return nil, false, nil
	}
	if !isValidHost(host) {
		return nil, false, runtime.NewConfigError(unifi.CodeMCPConfig, envHost, "must be a valid IP address or hostname")
	}

	user := strings.TrimSpace(runtime.EnvGet(env, envUser))
	if user == "" {
		user = DefaultUser
	}
	if !isValidUser(user) {
		return nil, false, runtime.NewConfigError(unifi.CodeMCPConfig, envUser, "must be a valid Unix username")
	}

	port, err := runtime.ParseInt(env, envPort, unifi.CodeMCPConfig, DefaultPort, minPort, maxPort, "")
	if err != nil {
		return nil, false, err
	}
	timeoutSec, err := runtime.ParseInt(env, envTimeoutSeconds, unifi.CodeMCPConfig, DefaultTimeoutSeconds, minTimeoutSeconds, maxTimeoutSeconds, "seconds")
	if err != nil {
		return nil, false, err
	}

	keyFile, err := validateRegularFile(env, envKeyFile)
	if err != nil {
		return nil, false, err
	}
	knownHostsFile, err := validateRegularFile(env, envKnownHostsFile)
	if err != nil {
		return nil, false, err
	}

	return &Config{
		Host:           host,
		User:           user,
		Port:           port,
		KeyFile:        keyFile,
		KnownHostsFile: knownHostsFile,
		Timeout:        time.Duration(timeoutSec) * time.Second,
		SSHBinary:      DefaultSSHBinary,
	}, true, nil
}

func isValidHost(host string) bool {
	if host == "" || len(host) > 253 || strings.HasPrefix(host, "-") {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	for i := range len(host) {
		c := host[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isLetter && !isDigit && c != '-' && c != '.' {
			return false
		}
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

func isValidUser(user string) bool {
	if len(user) == 0 || len(user) > 64 {
		return false
	}
	first := user[0]
	if (first < 'a' || first > 'z') && first != '_' {
		return false
	}
	for i := 1; i < len(user); i++ {
		c := user[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isSafeOptionPath(path string) bool {
	for _, r := range path {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) || r == '"' || r == '\'' {
			return false
		}
	}
	return true
}

func validateRegularFile(env runtime.Env, setting string) (string, error) {
	path := strings.TrimSpace(runtime.EnvGet(env, setting))
	if path == "" {
		return "", runtime.NewConfigError(unifi.CodeMCPConfig, setting, "not set")
	}
	if !isSafeOptionPath(path) {
		return "", runtime.NewConfigError(unifi.CodeMCPConfig, setting, "path contains unsupported characters")
	}
	// Stat before Open so special files such as FIFOs are rejected without blocking.
	info, err := os.Stat(path)
	if err != nil {
		return "", runtime.NewConfigError(unifi.CodeMCPConfig, setting, "file is unreadable")
	}
	if !info.Mode().IsRegular() {
		return "", runtime.NewConfigError(unifi.CodeMCPConfig, setting, "must be a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", runtime.NewConfigError(unifi.CodeMCPConfig, setting, "file is unreadable")
	}
	openInfo, statErr := f.Stat()
	// Read-only handle opened solely to verify readability and regular-file mode.
	_ = f.Close()
	if statErr != nil {
		return "", runtime.NewConfigError(unifi.CodeMCPConfig, setting, "file is unreadable")
	}
	if !openInfo.Mode().IsRegular() {
		return "", runtime.NewConfigError(unifi.CodeMCPConfig, setting, "must be a regular file")
	}
	if openInfo.Size() == 0 {
		return "", runtime.NewConfigError(unifi.CodeMCPConfig, setting, "file is empty")
	}
	return path, nil
}
