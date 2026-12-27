// Command unifi-firewall-executor applies approved UniFi Network firewall changes.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const binaryName = "unifi-firewall-executor"

// version may be set at build time with -ldflags "-X main.version=...".
var version string

type executorConfig struct {
	identity    string
	intervalSec int
	hasInterval bool
	pubKey      ed25519.PublicKey
	scope       *policy.PolicyScope
	brkClient   *broker.Client
	apiClient   *unifi.Client
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	notifier := runtime.NewNotifier(os.LookupEnv, os.Getpid())
	notify := func(state string) bool {
		switch state {
		case "READY=1":
			return notifier.Ready()
		case "STOPPING=1":
			return notifier.Stopping()
		default:
			return notifier.Send(state)
		}
	}
	exitCode := run(ctx, os.Args[1:], os.LookupEnv, os.Stdout, os.Stderr, notify)
	stop()
	os.Exit(exitCode)
}

func run(ctx context.Context, args []string, env runtime.Env, stdout, stderr io.Writer, notify func(string) bool) int {
	handled, code := runtime.RunBasicCLI(
		binaryName,
		"Apply firewall changes that an operator approved.",
		version,
		unifi.CodeExecutorConfig,
		args,
		stdout,
		stderr,
	)
	if handled {
		return code
	}

	cfg, err := loadConfig(env)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 2
	}
	defer cfg.apiClient.CloseIdleConnections()
	defer cfg.brkClient.CloseIdleConnections()

	ctrl := firewall.NewController(cfg.apiClient, cfg.scope, policy.ScopeOptions{})
	if !cfg.hasInterval {
		exitCode, runErr := firewall.RunReady(ctx, cfg.brkClient, ctrl, cfg.identity, cfg.pubKey, stderr, nil)
		if runErr != nil {
			emitFatalError(stderr, runErr)
			return 1
		}
		return exitCode
	}

	serveErr := firewall.Serve(ctx, firewall.ServeConfig{
		Broker:     cfg.brkClient,
		Controller: ctrl,
		Identity:   cfg.identity,
		PublicKey:  cfg.pubKey,
		Interval:   time.Duration(cfg.intervalSec) * time.Second,
		Stderr:     stderr,
		Notify:     notify,
	})
	if serveErr != nil {
		emitFatalError(stderr, serveErr)
		return 1
	}
	return 0
}

func loadConfig(env runtime.Env) (executorConfig, error) {
	identity, err := runtime.ReadNonEmpty(env, "UNIFI_BROKER_EXECUTOR_IDENTITY", unifi.CodeExecutorConfig)
	if err != nil {
		return executorConfig{}, err
	}
	intervalSec, hasInterval, err := runtime.ParseOptionalInt(
		env,
		"UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS",
		unifi.CodeExecutorConfig,
		1,
		60,
		"seconds",
	)
	if err != nil {
		return executorConfig{}, err
	}
	pubKey, err := loadSigningKey(env)
	if err != nil {
		return executorConfig{}, err
	}
	scope, err := loadScope(env)
	if err != nil {
		return executorConfig{}, err
	}
	brokerCfg, err := broker.ConfigFromEnv(env)
	if err != nil {
		return executorConfig{}, err
	}
	brokerCfg.ComponentVersion = "unifi-executor/" + runtime.Version(version)
	certPEM, err := loadPinnedCert(env)
	if err != nil {
		return executorConfig{}, err
	}
	writeKey, err := runtime.ReadSecret(env, "UNIFI_NETWORK_WRITE_KEY", unifi.CodeExecutorConfig, true)
	if err != nil {
		return executorConfig{}, err
	}
	timeoutSec, err := runtime.ParseInt(
		env,
		"UNIFI_NETWORK_TIMEOUT_SECONDS",
		unifi.CodeExecutorConfig,
		unifi.DefaultTimeoutSeconds,
		1,
		60,
		"seconds",
	)
	if err != nil {
		return executorConfig{}, err
	}
	apiCfg, err := unifi.NewConfig(
		runtime.EnvGet(env, "UNIFI_NETWORK_URL"),
		writeKey,
		certPEM,
		timeoutSec,
		"UNIFI_NETWORK_WRITE_KEY",
	)
	if err != nil {
		return executorConfig{}, err
	}
	apiClient, err := unifi.NewClient(apiCfg)
	if err != nil {
		if apiErr, ok := errors.AsType[*unifi.APIError](err); ok && apiErr.Code == unifi.CodeTLSFailed {
			return executorConfig{}, runtime.NewConfigError(unifi.CodeTLSFailed, "UNIFI_NETWORK_PINNED_CERT_FILE", apiErr.Detail)
		}
		return executorConfig{}, err
	}
	brkClient, err := broker.NewClient(brokerCfg)
	if err != nil {
		apiClient.CloseIdleConnections()
		return executorConfig{}, err
	}
	return executorConfig{
		identity:    identity,
		intervalSec: intervalSec,
		hasInterval: hasInterval,
		pubKey:      pubKey,
		scope:       scope,
		brkClient:   brkClient,
		apiClient:   apiClient,
	}, nil
}

func loadSigningKey(env runtime.Env) (ed25519.PublicKey, error) {
	keyPath, err := runtime.ReadNonEmpty(env, "UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE", unifi.CodeExecutorConfig)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, runtime.NewConfigError(unifi.CodeExecutorConfig, "UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE", "file is unreadable")
	}
	pub, err := broker.ParseOpenSSHEd25519PublicKey(raw)
	if err != nil {
		return nil, runtime.NewConfigError(unifi.CodeExecutorConfig, "UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE", err.Error())
	}
	return pub, nil
}

func loadScope(env runtime.Env) (*policy.PolicyScope, error) {
	scopePath, err := runtime.ReadNonEmpty(env, "UNIFI_FIREWALL_SCOPE_FILE", unifi.CodeExecutorConfig)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(scopePath)
	if err != nil {
		return nil, runtime.NewConfigError(unifi.CodeExecutorConfig, "UNIFI_FIREWALL_SCOPE_FILE", "file is unreadable")
	}
	scope, err := policy.ParseScope(raw)
	if err != nil {
		if serr, ok := errors.AsType[*policy.ScopeError](err); ok {
			return nil, runtime.NewConfigError(unifi.CodeExecutorConfig, "UNIFI_FIREWALL_SCOPE_FILE", serr.Error())
		}
		return nil, runtime.NewConfigError(unifi.CodeExecutorConfig, "UNIFI_FIREWALL_SCOPE_FILE", "scope file is invalid")
	}
	return scope, nil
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

func emitFatalError(stderr io.Writer, err error) {
	if apiErr, ok := errors.AsType[*unifi.APIError](err); ok {
		firewall.EmitError(stderr, apiErr.Code, apiErr.HTTPStatus, "")
		return
	}
	firewall.EmitError(stderr, unifi.CodeUpstreamUnavailable, 0, "")
}
