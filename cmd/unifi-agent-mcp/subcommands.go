package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/cli"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

func validateCheckConfig(cfg loadedConfig) error {
	if err := cli.ValidatePinnedCert(cfg.certPEM, time.Now().UTC()); err != nil {
		return runtime.NewConfigError(unifi.CodeTLSFailed, "UNIFI_NETWORK_PINNED_CERT_FILE", err.Error())
	}
	return nil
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
					BaseURL:          cfg.baseURL,
					CertPEM:          cfg.certPEM,
					ReadAPI:          cfg.readAPI,
					ReadUsesWriteKey: cfg.writeAPI != nil && cfg.readAPI == cfg.writeAPI,
					Scope:            cfg.scope,
				}
				if cfg.writeAPI != nil && cfg.writeAPI != cfg.readAPI {
					target.WriteAPI = cfg.writeAPI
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
	case "check-update":
		code := cli.RunCheckUpdate(ctx, cli.CheckUpdateOptions{
			Args:           args[1:],
			CurrentVersion: runtime.Version(version),
			Stdout:         stdout,
			Stderr:         stderr,
		})
		return true, code
	default:
		return false, 0
	}
}
