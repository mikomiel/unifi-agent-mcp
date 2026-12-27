// Command unifi-agent-mcp serves read-only UniFi Network inspection and optional firewall tools.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/cli"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/tools"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const binaryName = "unifi-agent-mcp"

// version may be set at build time with -ldflags "-X main.version=...".
var version string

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
	if handled, code := dispatchSubcommand(ctx, args, env, stdout, stderr); handled {
		return code
	}

	flags, helpText, err := parseCLI(args)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 2
	}
	if flags.showHelp {
		if _, werr := io.WriteString(stdout, helpText); werr != nil {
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

	cfg, err := loadConfig(flags, env)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 2
	}
	defer cfg.close()

	if flags.check {
		if _, werr := fmt.Fprintln(stdout, "ok"); werr != nil {
			return 1
		}
		return 0
	}

	readServer, fullServer, err := buildServers(cfg, stderr)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 2
	}

	if cfg.transport == "stdio" {
		if notify != nil {
			notify("READY=1")
		}
		runErr := fullServer.Run(ctx, &mcp.StdioTransport{})
		if runErr == nil || errors.Is(runErr, context.Canceled) || ctx.Err() != nil {
			if notify != nil {
				notify("STOPPING=1")
			}
			return 0
		}
		_, _ = fmt.Fprintln(stderr, unifi.CodeUpstreamUnavailable+": MCP stdio transport failed")
		return 1
	}

	listener, err := listen(ctx, net.JoinHostPort(cfg.host, strconv.Itoa(cfg.port)))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if err := serveHTTP(ctx, cfg, listener, readServer, fullServer, stderr, notify); err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		if _, ok := errors.AsType[*runtime.ConfigError](err); ok {
			return 2
		}
		return 1
	}
	return 0
}

func dispatchSubcommand(ctx context.Context, args []string, env runtime.Env, stdout, stderr io.Writer) (bool, int) {
	if len(args) == 0 {
		return false, 0
	}
	switch args[0] {
	case "doctor":
		dflags, helpText, showHelp, err := cli.ParseDoctorFlags(binaryName, args[1:], true)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "doctor: %s\n", err.Error())
			return true, 2
		}
		if showHelp {
			if _, werr := io.WriteString(stdout, helpText); werr != nil {
				return true, 1
			}
			return true, 0
		}
		cfgFlags := cliFlags{
			unsafeDirectWrites:   dflags.UnsafeDirectWrites,
			unsafeDirectUnscoped: dflags.UnsafeDirectUnscoped,
		}
		code := cli.RunServerDoctor(ctx, cli.ServerDoctorOptions{
			LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
				cfg, err := loadConfig(cfgFlags, env)
				if err != nil {
					return cli.ServerDoctorTarget{}, nil, err
				}
				target := cli.ServerDoctorTarget{
					BaseURL: cfg.baseURL,
					CertPEM: cfg.certPEM,
					ReadAPI: cfg.readAPI,
					Scope:   cfg.scope,
				}
				if cfg.broker != nil {
					target.Broker = cfg.broker
				}
				return target, cfg.close, nil
			},
			HasScopeEnv:  strings.TrimSpace(runtime.EnvGet(env, "UNIFI_FIREWALL_SCOPE_FILE")) != "",
			HasBrokerEnv: strings.TrimSpace(runtime.EnvGet(env, "UNIFI_BROKER_URL")) != "",
			JSON:         dflags.JSON,
			Stdout:       stdout,
			Stderr:       stderr,
		})
		return true, code
	case "pin-cert":
		code := cli.RunPinCert(ctx, cli.PinCertOptions{
			Args:   args[1:],
			Stdin:  os.Stdin,
			Stdout: stdout,
			Stderr: stderr,
		})
		return true, code
	case "init-scope":
		code := cli.RunInitScope(ctx, cli.InitScopeOptions{
			Args: args[1:],
			LoadClient: func() (cli.ControllerAPI, func(), error) {
				client, _, _, _, err := loadReadClientFromEnv(env)
				if err != nil {
					return nil, nil, err
				}
				return client, client.CloseIdleConnections, nil
			},
			Stdout: stdout,
			Stderr: stderr,
		})
		return true, code
	default:
		return false, 0
	}
}

func buildServers(cfg loadedConfig, stderr io.Writer) (*mcp.Server, *mcp.Server, error) {
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	impl := &mcp.Implementation{
		Name:    binaryName,
		Version: runtime.Version(version),
	}
	backend := tools.Backend{
		Diagnostics: cfg.readAPI,
		Controller:  cfg.ctrl,
		Broker:      cfg.broker,
		Stderr:      stderr,
		Log:         log,
	}

	switch cfg.mode {
	case modeReadOnly:
		readServer := tools.NewReadOnlyServer(impl, backend)
		return readServer, readServer, nil
	case modeApprovalIsolated:
		fullServer, err := tools.NewApprovalServer(impl, backend)
		if err != nil {
			return nil, nil, err
		}
		return nil, fullServer, nil
	case modeApprovalBearer:
		readServer := tools.NewReadOnlyServer(impl, tools.Backend{
			Diagnostics: cfg.readAPI,
			Stderr:      stderr,
			Log:         log,
		})
		fullServer, err := tools.NewApprovalServer(impl, backend)
		if err != nil {
			return nil, nil, err
		}
		return readServer, fullServer, nil
	case modeDirect:
		writeDirectModeWarning(stderr, cfg)
		fullServer, err := tools.NewDirectServer(impl, backend)
		if err != nil {
			return nil, nil, err
		}
		return nil, fullServer, nil
	default:
		return nil, nil, runtime.NewConfigError(unifi.CodeMCPConfig, "mode", "unsupported server mode")
	}
}

func writeDirectModeWarning(stderr io.Writer, cfg loadedConfig) {
	switch {
	case cfg.unscoped && cfg.scopeLoaded:
		_, _ = fmt.Fprintln(stderr, "WARNING: UNSAFE DIRECT MODE (UNSCOPED): direct firewall and traffic-list writes bypass passkey approval and are not recommended; UNIFI_FIREWALL_SCOPE_FILE is loaded for protected_policy_ids, allow_reorder, and traffic_list_exceptions while site/zone targeting is waived.")
	case cfg.unscoped:
		_, _ = fmt.Fprintln(stderr, "WARNING: UNSAFE DIRECT MODE (UNSCOPED): direct firewall and traffic-list writes bypass passkey approval and are not recommended; UNIFI_FIREWALL_SCOPE_FILE is waived.")
	default:
		_, _ = fmt.Fprintln(stderr, "WARNING: UNSAFE DIRECT MODE (SCOPED): direct firewall and traffic-list writes bypass passkey approval and are not recommended; UNIFI_FIREWALL_SCOPE_FILE is loaded.")
	}
}
