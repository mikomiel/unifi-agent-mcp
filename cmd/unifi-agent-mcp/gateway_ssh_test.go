package main

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func listServerToolCount(t *testing.T, srv *mcp.Server) int {
	t.Helper()
	ctx := t.Context()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.0-test"}, nil)
	st, ct := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server.Connect: %v", err)
	}
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(func() {
		_ = cs.Close()
		_ = ss.Close()
	})
	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	return len(res.Tools)
}

func TestGatewaySSHConfigAndServerWiring(t *testing.T) {
	fx := buildMCPFixtures(t)
	keyFile := filepath.Join(fx.dir, "gw-key")
	knownHosts := filepath.Join(fx.dir, "gw-known-hosts")
	writeTestFile(t, keyFile, []byte("synthetic-key"))
	writeTestFile(t, knownHosts, []byte("gateway.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISynthetic\n"))

	sshOverrides := map[string]string{
		"UNIFI_GATEWAY_SSH_HOST":             "gateway.example.test",
		"UNIFI_GATEWAY_SSH_KEY_FILE":         keyFile,
		"UNIFI_GATEWAY_SSH_KNOWN_HOSTS_FILE": knownHosts,
	}

	t.Run("disabled keeps typed interface nil", func(t *testing.T) {
		cfg, err := loadConfig(cliFlags{}, mapEnv(map[string]string{
			"UNIFI_NETWORK_URL":     "https://controller.example.test",
			"UNIFI_NETWORK_API_KEY": testAPIKey,
		}))
		if err != nil {
			t.Fatal(err)
		}
		defer cfg.close()
		if cfg.gatewaySSH != nil {
			t.Fatalf("expected gatewaySSH to be nil when unset")
		}
		var stderr bytes.Buffer
		readSrv, fullSrv, err := buildServers(cfg, &stderr)
		if err != nil {
			t.Fatal(err)
		}
		if got := listServerToolCount(t, readSrv); got != 11 {
			t.Fatalf("readSrv tool count = %d, want 11", got)
		}
		if got := listServerToolCount(t, fullSrv); got != 11 {
			t.Fatalf("fullSrv tool count = %d, want 11", got)
		}
	})

	t.Run("mode 1 readonly enabled", func(t *testing.T) {
		cfg, err := loadConfig(cliFlags{}, mapEnv(cloneEnv(sshOverrides, map[string]string{
			"UNIFI_NETWORK_URL":     "https://controller.example.test",
			"UNIFI_NETWORK_API_KEY": testAPIKey,
		})))
		if err != nil {
			t.Fatal(err)
		}
		defer cfg.close()
		var stderr bytes.Buffer
		_, fullSrv, err := buildServers(cfg, &stderr)
		if err != nil {
			t.Fatal(err)
		}
		if got := listServerToolCount(t, fullSrv); got != 18 {
			t.Fatalf("mode 1 tool count = %d, want 18", got)
		}
	})

	t.Run("mode 2 bearer wires both read and full servers", func(t *testing.T) {
		env := cloneEnv(baseApprovalEnv(fx), cloneEnv(sshOverrides, map[string]string{
			"UNIFI_MCP_READ_TOKEN_FILE":    fx.readTokFile,
			"UNIFI_MCP_REQUEST_TOKEN_FILE": fx.reqTokFile,
		}))
		cfg, err := loadConfig(cliFlags{}, mapEnv(env))
		if err != nil {
			t.Fatal(err)
		}
		defer cfg.close()
		var stderr bytes.Buffer
		readSrv, fullSrv, err := buildServers(cfg, &stderr)
		if err != nil {
			t.Fatal(err)
		}
		if got := listServerToolCount(t, readSrv); got != 18 {
			t.Fatalf("bearer readSrv tool count = %d, want 18", got)
		}
		if got := listServerToolCount(t, fullSrv); got != 28 {
			t.Fatalf("bearer fullSrv tool count = %d, want 28", got)
		}
	})

	t.Run("mode 3 direct enabled", func(t *testing.T) {
		env := cloneEnv(sshOverrides, map[string]string{
			"UNIFI_MCP_UNSAFE_DIRECT_WRITES": unsafeDirectConfirmation,
			"UNIFI_FIREWALL_SCOPE_FILE":      fx.scopeFile,
			"UNIFI_NETWORK_URL":              "https://controller.example.test",
			"UNIFI_NETWORK_WRITE_KEY":        testWritKey,
		})
		cfg, err := loadConfig(cliFlags{unsafeDirectWrites: true}, mapEnv(env))
		if err != nil {
			t.Fatal(err)
		}
		defer cfg.close()
		var stderr bytes.Buffer
		_, fullSrv, err := buildServers(cfg, &stderr)
		if err != nil {
			t.Fatal(err)
		}
		if got := listServerToolCount(t, fullSrv); got != 26 {
			t.Fatalf("mode 3 tool count = %d, want 26", got)
		}
	})

	t.Run("partial ssh env refused with exit code 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), nil, mapEnv(map[string]string{
			"UNIFI_NETWORK_URL":      "https://controller.example.test",
			"UNIFI_NETWORK_API_KEY":  testAPIKey,
			"UNIFI_GATEWAY_SSH_PORT": "2222",
		}), &stdout, &stderr, nil)
		if code != 2 {
			t.Fatalf("code = %d, want 2 (stderr=%q)", code, stderr.String())
		}
		if !bytes.Contains(stderr.Bytes(), []byte("UNIFI_MCP_CONFIG: UNIFI_GATEWAY_SSH_HOST:")) {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
	})
}
