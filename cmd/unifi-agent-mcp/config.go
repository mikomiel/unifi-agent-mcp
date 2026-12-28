package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/cli"
	"github.com/mikomiel/unifi-agent-mcp/internal/diagnostics"
	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/gatewayssh"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	unsafeDirectConfirmation = "I_UNDERSTAND_THE_RISK"
	minBearerTokenLen        = 32
	defaultMCPHost           = "127.0.0.1"
	defaultMCPPort           = 8080
)

var (
	bearerTokenEnvVars = []string{
		"UNIFI_MCP_READ_TOKEN",
		"UNIFI_MCP_READ_TOKEN_FILE",
		"UNIFI_MCP_REQUEST_TOKEN",
		"UNIFI_MCP_REQUEST_TOKEN_FILE",
	}
	writeKeyEnvVars = []string{
		"UNIFI_NETWORK_WRITE_KEY",
		"UNIFI_NETWORK_WRITE_KEY_FILE",
	}
	gatewaySSHEnvVars = []string{
		"UNIFI_GATEWAY_SSH_HOST",
		"UNIFI_GATEWAY_SSH_USER",
		"UNIFI_GATEWAY_SSH_PORT",
		"UNIFI_GATEWAY_SSH_KEY_FILE",
		"UNIFI_GATEWAY_SSH_KNOWN_HOSTS_FILE",
		"UNIFI_GATEWAY_SSH_TIMEOUT_SECONDS",
	}
)

type serverMode int

const (
	modeReadOnly serverMode = iota
	modeApprovalBearer
	modeApprovalIsolated
	modeDirect
)

type cliFlags struct {
	showVersion          bool
	showHelp             bool
	check                bool
	demo                 bool
	unsafeDirectWrites   bool
	unsafeDirectUnscoped bool
}

type loadedConfig struct {
	mode             serverMode
	demo             bool
	unscoped         bool
	scopeLoaded      bool
	scope            *policy.PolicyScope
	baseURL          string
	certPEM          string
	transport        string
	host             string
	port             int
	allowUnauth      bool
	requireLoopback  bool
	timeout          time.Duration
	readTokenHash    [sha256.Size]byte
	requestTokenHash [sha256.Size]byte
	readAPI          *unifi.Client
	writeAPI         *unifi.Client
	diagAPI          diagnostics.API
	ctrl             *firewall.Controller
	broker           *broker.Client
	gatewaySSH       *gatewayssh.Client
}

func (c *loadedConfig) close() {
	if c.readAPI != nil {
		c.readAPI.CloseIdleConnections()
	}
	if c.writeAPI != nil && c.writeAPI != c.readAPI {
		c.writeAPI.CloseIdleConnections()
	}
	if c.broker != nil {
		c.broker.CloseIdleConnections()
	}
}

func parseCLI(args []string) (cliFlags, string, error) {
	fs := flag.NewFlagSet(binaryName, flag.ContinueOnError)
	var out bytes.Buffer
	fs.SetOutput(&out)
	fs.Usage = func() {
		fmt.Fprintf(&out, "Usage: %s [--version] [--help] [--check] [--demo] [--unsafe-direct-writes] [--unsafe-direct-unscoped]\n", binaryName)
		fmt.Fprintf(&out, "       %s doctor [--json] [--unsafe-direct-writes] [--unsafe-direct-unscoped]\n", binaryName)
		fmt.Fprintf(&out, "       %s pin-cert --url <https-url> --out <path> [--yes] [--timeout <1..60>]\n", binaryName)
		fmt.Fprintf(&out, "       %s init-scope [--out-scope <path>] [--out-broker-policy <path>] [--site-id <uuid> --source-zone <uuid> --destination-zone <uuid>]\n", binaryName)
		fmt.Fprintf(&out, "       %s check-update [--json]\n\n", binaryName)
		fmt.Fprintln(&out, "MCP server for UniFi Network inspection and firewall requests.")
		fmt.Fprintln(&out, "Configuration comes from the environment. See https://github.com/mikomiel/unifi-agent-mcp#readme")
		fmt.Fprintln(&out, "\nOptions:")
		fs.PrintDefaults()
	}
	var parsed cliFlags
	fs.BoolVar(&parsed.showVersion, "version", false, "print the version and exit")
	fs.BoolVar(&parsed.check, "check", false, "validate environment configuration offline and exit")
	fs.BoolVar(&parsed.demo, "demo", false, "serve read-only synthetic UniFi Network 11 demo data with no controller connection")
	fs.BoolVar(&parsed.unsafeDirectWrites, "unsafe-direct-writes", false, "enable direct firewall writes without approval (requires UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK)")
	fs.BoolVar(&parsed.unsafeDirectUnscoped, "unsafe-direct-unscoped", false, "allow direct writes without site/zone scope limits (requires --unsafe-direct-writes)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cliFlags{showHelp: true}, out.String(), nil
		}
		return cliFlags{}, "", runtime.NewConfigError(unifi.CodeMCPConfig, "cli", err.Error())
	}
	if fs.NArg() > 0 {
		return cliFlags{}, "", runtime.NewConfigError(unifi.CodeMCPConfig, "cli", "unexpected argument")
	}
	if parsed.check && parsed.showVersion {
		return cliFlags{}, "", runtime.NewConfigError(unifi.CodeMCPConfig, "--check", "cannot be combined with --version")
	}
	if parsed.demo {
		switch {
		case parsed.showVersion:
			return cliFlags{}, "", runtime.NewConfigError(unifi.CodeMCPConfig, "--demo", "cannot be combined with --version")
		case parsed.check:
			return cliFlags{}, "", runtime.NewConfigError(unifi.CodeMCPConfig, "--demo", "cannot be combined with --check")
		case parsed.unsafeDirectWrites:
			return cliFlags{}, "", runtime.NewConfigError(unifi.CodeMCPConfig, "--demo", "cannot be combined with --unsafe-direct-writes")
		case parsed.unsafeDirectUnscoped:
			return cliFlags{}, "", runtime.NewConfigError(unifi.CodeMCPConfig, "--demo", "cannot be combined with --unsafe-direct-unscoped")
		}
	}
	return parsed, "", nil
}

func loadConfig(flags cliFlags, env runtime.Env) (loadedConfig, error) {
	isolated, err := runtime.ParseBool(env, "UNIFI_MCP_ISOLATED_APPROVAL", unifi.CodeMCPConfig, false)
	if err != nil {
		return loadedConfig{}, err
	}
	allowUnauth, err := runtime.ParseBool(env, "UNIFI_MCP_ALLOW_UNAUTHENTICATED", unifi.CodeMCPConfig, false)
	if err != nil {
		return loadedConfig{}, err
	}
	host := strings.TrimSpace(runtime.EnvGet(env, "UNIFI_MCP_HOST"))
	if host == "" {
		host = defaultMCPHost
	}
	host = normalizeHost(host)
	port, err := runtime.ParseInt(env, "UNIFI_MCP_PORT", unifi.CodeMCPConfig, defaultMCPPort, 1, 65535, "")
	if err != nil {
		return loadedConfig{}, err
	}

	var rawDirect string
	var directSet bool
	if env != nil {
		rawDirect, directSet = env("UNIFI_MCP_UNSAFE_DIRECT_WRITES")
	}
	if flags.unsafeDirectWrites {
		if strings.TrimSpace(rawDirect) != unsafeDirectConfirmation {
			return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_MCP_UNSAFE_DIRECT_WRITES", "must equal "+unsafeDirectConfirmation)
		}
	} else if directSet && strings.TrimSpace(rawDirect) != "" {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, "--unsafe-direct-writes", "required when UNIFI_MCP_UNSAFE_DIRECT_WRITES is set")
	}
	if flags.unsafeDirectUnscoped && !flags.unsafeDirectWrites {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, "--unsafe-direct-unscoped", "requires --unsafe-direct-writes")
	}

	scopePath := strings.TrimSpace(runtime.EnvGet(env, "UNIFI_FIREWALL_SCOPE_FILE"))
	var cfg loadedConfig
	switch {
	case flags.demo:
		cfg, err = loadDemoConfig(env, isolated, allowUnauth, host, port)
	case flags.unsafeDirectWrites:
		cfg, err = loadDirectConfig(flags, env, isolated, allowUnauth, host, port, scopePath)
	case scopePath == "":
		cfg, err = loadReadOnlyConfig(env, isolated, allowUnauth, host, port)
	case isolated:
		cfg, err = loadApprovalIsolatedConfig(env, allowUnauth, host, port, scopePath)
	default:
		cfg, err = loadApprovalBearerConfig(env, allowUnauth, host, port, scopePath)
	}
	if err != nil {
		return loadedConfig{}, err
	}
	if cfg.demo {
		return cfg, nil
	}
	sshCfg, sshEnabled, err := gatewayssh.ConfigFromEnv(env)
	if err != nil {
		cfg.close()
		return loadedConfig{}, err
	}
	if sshEnabled {
		cfg.gatewaySSH = gatewayssh.NewClient(*sshCfg)
	}
	return cfg, nil
}

func loadDemoConfig(env runtime.Env, isolated, allowUnauth bool, host string, port int) (loadedConfig, error) {
	if strings.TrimSpace(runtime.EnvGet(env, "UNIFI_FIREWALL_SCOPE_FILE")) != "" {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_FIREWALL_SCOPE_FILE", "cannot be set in demo mode")
	}
	if name := firstSetEnv(env, writeKeyEnvVars); name != "" {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, name, "cannot be set in demo mode")
	}
	if strings.TrimSpace(runtime.EnvGet(env, "UNIFI_BROKER_URL")) != "" {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_BROKER_URL", "cannot be set in demo mode")
	}
	if isolated {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_MCP_ISOLATED_APPROVAL", "cannot be set in demo mode")
	}
	if name := firstSetEnv(env, bearerTokenEnvVars); name != "" {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, name, "cannot be set in demo mode")
	}
	if name := firstSetEnv(env, gatewaySSHEnvVars); name != "" {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, name, "cannot be set in demo mode")
	}
	transport, err := parseTransport(env, "stdio", true)
	if err != nil {
		return loadedConfig{}, err
	}
	if err := validateUnauthBind(transport, host, allowUnauth); err != nil {
		return loadedConfig{}, err
	}
	return loadedConfig{
		mode:            modeReadOnly,
		demo:            true,
		transport:       transport,
		host:            host,
		port:            port,
		allowUnauth:     allowUnauth,
		requireLoopback: isLoopbackHost(host),
		timeout:         unifi.DefaultTimeoutSeconds * time.Second,
		diagAPI:         cli.NewDemoClient(),
	}, nil
}

func loadDirectConfig(flags cliFlags, env runtime.Env, isolated, allowUnauth bool, host string, port int, scopePath string) (loadedConfig, error) {
	if strings.TrimSpace(runtime.EnvGet(env, "UNIFI_BROKER_URL")) != "" {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_BROKER_URL", "cannot be set in unsafe direct mode")
	}
	if isolated {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_MCP_ISOLATED_APPROVAL", "cannot be set in unsafe direct mode")
	}
	if name := firstSetEnv(env, bearerTokenEnvVars); name != "" {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, name, "cannot be set in unsafe direct mode")
	}
	transport, err := parseTransport(env, "stdio", true)
	if err != nil {
		return loadedConfig{}, err
	}
	if err := validateUnauthBind(transport, host, allowUnauth); err != nil {
		return loadedConfig{}, err
	}
	var scope *policy.PolicyScope
	if !flags.unsafeDirectUnscoped && scopePath == "" {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_FIREWALL_SCOPE_FILE", "not set")
	}
	if scopePath != "" {
		scope, err = loadScopeFile(scopePath)
		if err != nil {
			return loadedConfig{}, err
		}
	}
	certPEM, timeoutSec, err := loadControllerTransportSettings(env)
	if err != nil {
		return loadedConfig{}, err
	}
	baseURL := runtime.EnvGet(env, "UNIFI_NETWORK_URL")
	writeKey, err := runtime.ReadSecret(env, "UNIFI_NETWORK_WRITE_KEY", unifi.CodeMCPConfig, false)
	if err != nil {
		return loadedConfig{}, err
	}
	writeClient, err := buildUnifiClient(baseURL, writeKey, certPEM, timeoutSec, "UNIFI_NETWORK_WRITE_KEY")
	if err != nil {
		return loadedConfig{}, err
	}
	readKey, err := runtime.ReadSecret(env, "UNIFI_NETWORK_API_KEY", unifi.CodeMCPConfig, false)
	if err != nil {
		writeClient.CloseIdleConnections()
		return loadedConfig{}, err
	}
	readClient := writeClient
	if readKey != "" {
		readClient, err = buildUnifiClient(baseURL, readKey, certPEM, timeoutSec, "UNIFI_NETWORK_API_KEY")
		if err != nil {
			writeClient.CloseIdleConnections()
			return loadedConfig{}, err
		}
	}
	return loadedConfig{
		mode:            modeDirect,
		unscoped:        flags.unsafeDirectUnscoped,
		scopeLoaded:     scope != nil,
		scope:           scope,
		baseURL:         strings.TrimSpace(baseURL),
		certPEM:         certPEM,
		transport:       transport,
		host:            host,
		port:            port,
		allowUnauth:     allowUnauth,
		requireLoopback: isLoopbackHost(host),
		timeout:         time.Duration(timeoutSec) * time.Second,
		readAPI:         readClient,
		writeAPI:        writeClient,
		diagAPI:         readClient,
		ctrl:            firewall.NewController(writeClient, scope, policy.ScopeOptions{Unscoped: flags.unsafeDirectUnscoped}),
	}, nil
}

func loadReadOnlyConfig(env runtime.Env, isolated, allowUnauth bool, host string, port int) (loadedConfig, error) {
	if name := firstSetEnv(env, writeKeyEnvVars); name != "" {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, name, "write key is forbidden without unsafe direct mode")
	}
	if isolated {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_MCP_ISOLATED_APPROVAL", "requires UNIFI_FIREWALL_SCOPE_FILE")
	}
	if name := firstSetEnv(env, bearerTokenEnvVars); name != "" {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, name, "read-only mode does not accept MCP bearer tokens")
	}
	transport, err := parseTransport(env, "stdio", true)
	if err != nil {
		return loadedConfig{}, err
	}
	if err := validateUnauthBind(transport, host, allowUnauth); err != nil {
		return loadedConfig{}, err
	}
	readClient, baseURL, certPEM, timeoutSec, err := loadReadClientFromEnv(env)
	if err != nil {
		return loadedConfig{}, err
	}
	return loadedConfig{
		mode:            modeReadOnly,
		baseURL:         baseURL,
		certPEM:         certPEM,
		transport:       transport,
		host:            host,
		port:            port,
		allowUnauth:     allowUnauth,
		requireLoopback: isLoopbackHost(host),
		timeout:         time.Duration(timeoutSec) * time.Second,
		readAPI:         readClient,
		diagAPI:         readClient,
	}, nil
}

func loadApprovalIsolatedConfig(env runtime.Env, allowUnauth bool, host string, port int, scopePath string) (loadedConfig, error) {
	if name := firstSetEnv(env, writeKeyEnvVars); name != "" {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, name, "write key is forbidden without unsafe direct mode")
	}
	if name := firstSetEnv(env, bearerTokenEnvVars); name != "" {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, name, "isolated approval must not configure MCP bearer tokens")
	}
	transport, err := parseTransport(env, "streamable-http", true)
	if err != nil {
		return loadedConfig{}, err
	}
	if err := validateUnauthBind(transport, host, allowUnauth); err != nil {
		return loadedConfig{}, err
	}
	scope, readClient, brkClient, baseURL, certPEM, timeoutSec, err := loadApprovalDependencies(env, scopePath)
	if err != nil {
		return loadedConfig{}, err
	}
	return loadedConfig{
		mode:            modeApprovalIsolated,
		scopeLoaded:     true,
		scope:           scope,
		baseURL:         baseURL,
		certPEM:         certPEM,
		transport:       transport,
		host:            host,
		port:            port,
		allowUnauth:     allowUnauth,
		requireLoopback: isLoopbackHost(host),
		timeout:         time.Duration(timeoutSec) * time.Second,
		readAPI:         readClient,
		diagAPI:         readClient,
		ctrl:            firewall.NewController(readClient, scope, policy.ScopeOptions{}),
		broker:          brkClient,
	}, nil
}

func loadApprovalBearerConfig(env runtime.Env, allowUnauth bool, host string, port int, scopePath string) (loadedConfig, error) {
	if name := firstSetEnv(env, writeKeyEnvVars); name != "" {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, name, "write key is forbidden without unsafe direct mode")
	}
	transport, err := parseTransport(env, "streamable-http", false)
	if err != nil {
		return loadedConfig{}, err
	}
	if !isLoopbackHost(host) {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_MCP_HOST", "bearer-token mode must bind loopback behind a TLS frontend")
	}
	readToken, err := runtime.ReadSecret(env, "UNIFI_MCP_READ_TOKEN", unifi.CodeMCPConfig, true)
	if err != nil {
		return loadedConfig{}, err
	}
	requestToken, err := runtime.ReadSecret(env, "UNIFI_MCP_REQUEST_TOKEN", unifi.CodeMCPConfig, true)
	if err != nil {
		return loadedConfig{}, err
	}
	if len(readToken) < minBearerTokenLen {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_MCP_READ_TOKEN", "must be at least 32 characters")
	}
	if len(requestToken) < minBearerTokenLen {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_MCP_REQUEST_TOKEN", "must be at least 32 characters")
	}
	readHash := sha256.Sum256([]byte(readToken))
	requestHash := sha256.Sum256([]byte(requestToken))
	if subtle.ConstantTimeCompare(readHash[:], requestHash[:]) == 1 {
		return loadedConfig{}, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_MCP_REQUEST_TOKEN", "must differ from UNIFI_MCP_READ_TOKEN")
	}
	scope, readClient, brkClient, baseURL, certPEM, timeoutSec, err := loadApprovalDependencies(env, scopePath)
	if err != nil {
		return loadedConfig{}, err
	}
	return loadedConfig{
		mode:             modeApprovalBearer,
		scopeLoaded:      true,
		scope:            scope,
		baseURL:          baseURL,
		certPEM:          certPEM,
		transport:        transport,
		host:             host,
		port:             port,
		allowUnauth:      allowUnauth,
		requireLoopback:  true,
		timeout:          time.Duration(timeoutSec) * time.Second,
		readTokenHash:    readHash,
		requestTokenHash: requestHash,
		readAPI:          readClient,
		diagAPI:          readClient,
		ctrl:             firewall.NewController(readClient, scope, policy.ScopeOptions{}),
		broker:           brkClient,
	}, nil
}

func loadApprovalDependencies(env runtime.Env, scopePath string) (*policy.PolicyScope, *unifi.Client, *broker.Client, string, string, int, error) {
	scope, err := loadScopeFile(scopePath)
	if err != nil {
		return nil, nil, nil, "", "", 0, err
	}
	readClient, baseURL, certPEM, timeoutSec, err := loadReadClientFromEnv(env)
	if err != nil {
		return nil, nil, nil, "", "", 0, err
	}
	brokerCfg, err := broker.ConfigFromEnv(env)
	if err != nil {
		readClient.CloseIdleConnections()
		return nil, nil, nil, "", "", 0, err
	}
	brokerCfg.ComponentVersion = "unifi-mcp/" + runtime.Version(version)
	brkClient, err := broker.NewClient(brokerCfg)
	if err != nil {
		readClient.CloseIdleConnections()
		return nil, nil, nil, "", "", 0, err
	}
	return scope, readClient, brkClient, baseURL, certPEM, timeoutSec, nil
}

func loadReadClientFromEnv(env runtime.Env) (*unifi.Client, string, string, int, error) {
	certPEM, timeoutSec, err := loadControllerTransportSettings(env)
	if err != nil {
		return nil, "", "", 0, err
	}
	readKey, err := runtime.ReadSecret(env, "UNIFI_NETWORK_API_KEY", unifi.CodeMCPConfig, false)
	if err != nil {
		return nil, "", "", 0, err
	}
	baseURL := runtime.EnvGet(env, "UNIFI_NETWORK_URL")
	readClient, err := buildUnifiClient(baseURL, readKey, certPEM, timeoutSec, "UNIFI_NETWORK_API_KEY")
	if err != nil {
		return nil, "", "", 0, err
	}
	return readClient, strings.TrimSpace(baseURL), certPEM, timeoutSec, nil
}

func loadControllerTransportSettings(env runtime.Env) (string, int, error) {
	certPEM, err := loadPinnedCert(env)
	if err != nil {
		return "", 0, err
	}
	timeoutSec, err := runtime.ParseInt(
		env,
		"UNIFI_NETWORK_TIMEOUT_SECONDS",
		unifi.CodeAPINotConfigured,
		unifi.DefaultTimeoutSeconds,
		1,
		60,
		"seconds",
	)
	if err != nil {
		return "", 0, err
	}
	return certPEM, timeoutSec, nil
}

func buildUnifiClient(baseURL, apiKey, certPEM string, timeoutSec int, apiKeySetting string) (*unifi.Client, error) {
	cfg, err := unifi.NewConfig(baseURL, apiKey, certPEM, timeoutSec, apiKeySetting)
	if err != nil {
		return nil, err
	}
	client, err := unifi.NewClient(cfg)
	if err != nil {
		if apiErr, ok := errors.AsType[*unifi.APIError](err); ok && apiErr.Code == unifi.CodeTLSFailed {
			return nil, runtime.NewConfigError(unifi.CodeTLSFailed, "UNIFI_NETWORK_PINNED_CERT_FILE", apiErr.Detail)
		}
		return nil, err
	}
	return client, nil
}

func loadPinnedCert(env runtime.Env) (string, error) {
	certPath := strings.TrimSpace(runtime.EnvGet(env, "UNIFI_NETWORK_PINNED_CERT_FILE"))
	if certPath == "" {
		return "", nil
	}
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return "", runtime.NewConfigError(unifi.CodeTLSFailed, "UNIFI_NETWORK_PINNED_CERT_FILE", "file is unreadable")
	}
	if !utf8.Valid(raw) {
		return "", runtime.NewConfigError(unifi.CodeTLSFailed, "UNIFI_NETWORK_PINNED_CERT_FILE", "file is not valid UTF-8")
	}
	pemText := string(raw)
	if strings.TrimSpace(pemText) == "" {
		return "", runtime.NewConfigError(unifi.CodeTLSFailed, "UNIFI_NETWORK_PINNED_CERT_FILE", "file is empty")
	}
	return pemText, nil
}

func loadScopeFile(scopePath string) (*policy.PolicyScope, error) {
	raw, err := os.ReadFile(scopePath)
	if err != nil {
		return nil, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_FIREWALL_SCOPE_FILE", "file is unreadable")
	}
	scope, err := policy.ParseScope(raw)
	if err != nil {
		if serr, ok := errors.AsType[*policy.ScopeError](err); ok {
			return nil, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_FIREWALL_SCOPE_FILE", serr.Error())
		}
		return nil, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_FIREWALL_SCOPE_FILE", "scope file is invalid")
	}
	return scope, nil
}

func parseTransport(env runtime.Env, defaultVal string, allowStdio bool) (string, error) {
	transport := strings.TrimSpace(runtime.EnvGet(env, "UNIFI_MCP_TRANSPORT"))
	if transport == "" {
		transport = defaultVal
	}
	switch transport {
	case "stdio":
		if !allowStdio {
			return "", runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_MCP_TRANSPORT", "authenticated approval mode requires an HTTP transport")
		}
		return transport, nil
	case "http", "sse", "streamable-http":
		return transport, nil
	default:
		if !allowStdio {
			return "", runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_MCP_TRANSPORT", "must be http, sse, or streamable-http")
		}
		return "", runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_MCP_TRANSPORT", "must be stdio, http, sse, or streamable-http")
	}
}

func validateUnauthBind(transport, host string, allowUnauth bool) error {
	if transport != "stdio" && !isLoopbackHost(host) && !allowUnauth {
		return runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_MCP_HOST", "non-loopback bind requires UNIFI_MCP_ALLOW_UNAUTHENTICATED=1")
	}
	return nil
}

func firstSetEnv(env runtime.Env, names []string) string {
	for _, name := range names {
		if strings.TrimSpace(runtime.EnvGet(env, name)) != "" {
			return name
		}
	}
	return ""
}
