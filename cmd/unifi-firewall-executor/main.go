// Command unifi-firewall-executor applies approved UniFi Network firewall changes.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/cli"
	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const binaryName = "unifi-firewall-executor"

// version may be set at build time with -ldflags "-X main.version=...".
var version string

type executorCLIFlags struct {
	showVersion bool
	showHelp    bool
	check       bool
}

type executorConfig struct {
	identity    string
	intervalSec int
	hasInterval bool
	baseURL     string
	certPEM     string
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
	if len(args) > 0 && args[0] == "doctor" {
		dflags, helpText, showHelp, err := cli.ParseDoctorFlags(binaryName, args[1:], false)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "doctor: %s\n", err.Error())
			return 2
		}
		if showHelp {
			if _, werr := io.WriteString(stdout, helpText); werr != nil {
				return 1
			}
			return 0
		}
		return cli.RunExecutorDoctor(ctx, cli.ExecutorDoctorOptions{
			LoadConfig: func() (cli.ExecutorDoctorTarget, func(), error) {
				cfg, err := loadConfig(env)
				if err != nil {
					return cli.ExecutorDoctorTarget{}, nil, err
				}
				cleanup := func() {
					cfg.apiClient.CloseIdleConnections()
					cfg.brkClient.CloseIdleConnections()
				}
				return cli.ExecutorDoctorTarget{
					BaseURL:   cfg.baseURL,
					CertPEM:   cfg.certPEM,
					PublicKey: cfg.pubKey,
					API:       cfg.apiClient,
					Scope:     cfg.scope,
					Broker:    cfg.brkClient,
				}, cleanup, nil
			},
			JSON:   dflags.JSON,
			Stdout: stdout,
			Stderr: stderr,
		})
	}

	flags, text, err := parseCLI(args)
	if err != nil {
		_, _ = fmt.Fprint(stderr, text)
		if text == "" {
			_, _ = fmt.Fprintln(stderr, err.Error())
		}
		return 2
	}
	if flags.showHelp {
		if _, werr := io.WriteString(stdout, text); werr != nil {
			return 1
		}
		return 0
	}
	if flags.showVersion {
		if _, werr := fmt.Fprintln(stdout, binaryName, runtime.Version(version)); werr != nil {
			return 1
		}
		return 0
	}

	cfg, err := loadConfig(env)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 2
	}
	defer cfg.apiClient.CloseIdleConnections()
	defer cfg.brkClient.CloseIdleConnections()

	if flags.check {
		if err := cli.ValidatePinnedCert(cfg.certPEM, time.Now().UTC()); err != nil {
			_, _ = fmt.Fprintln(stderr, runtime.NewConfigError(unifi.CodeTLSFailed, "UNIFI_NETWORK_PINNED_CERT_FILE", err.Error()).Error())
			return 2
		}
		if _, werr := fmt.Fprintln(stdout, "ok"); werr != nil {
			return 1
		}
		return 0
	}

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

func parseCLI(args []string) (executorCLIFlags, string, error) {
	fs := flag.NewFlagSet(binaryName, flag.ContinueOnError)
	var out bytes.Buffer
	fs.SetOutput(&out)
	fs.Usage = func() {
		fmt.Fprintf(&out, "Usage: %s [--version] [--help] [--check]\n", binaryName)
		fmt.Fprintf(&out, "       %s doctor [--json]\n\n", binaryName)
		fmt.Fprintln(&out, "Apply firewall changes that an operator approved.")
		fmt.Fprintln(&out, "Configuration comes from the environment. See https://github.com/mikomiel/unifi-agent-mcp#readme")
		fmt.Fprintln(&out, "\nOptions:")
		fs.PrintDefaults()
	}
	var parsed executorCLIFlags
	fs.BoolVar(&parsed.showVersion, "version", false, "print the version and exit")
	fs.BoolVar(&parsed.check, "check", false, "validate environment configuration offline and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return executorCLIFlags{showHelp: true}, out.String(), nil
		}
		return executorCLIFlags{}, out.String(), err
	}
	if fs.NArg() > 0 {
		return executorCLIFlags{}, "", fmt.Errorf("%s: unexpected argument %q", unifi.CodeExecutorConfig, fs.Arg(0))
	}
	if parsed.check && parsed.showVersion {
		return executorCLIFlags{}, "", runtime.NewConfigError(unifi.CodeExecutorConfig, "--check", "cannot be combined with --version")
	}
	return parsed, "", nil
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
	baseURL := runtime.EnvGet(env, "UNIFI_NETWORK_URL")
	apiCfg, err := unifi.NewConfig(
		baseURL,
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
		baseURL:     strings.TrimSpace(baseURL),
		certPEM:     certPEM,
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
