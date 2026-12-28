//go:build !windows

package gatewayssh

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

func mapEnv(values map[string]string) runtime.Env {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func writeNonEmptyFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func writeStubScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatalf("write stub %s: %v", name, err)
	}
	return path
}

type recordedRunner struct {
	argvs   [][]string
	replies []runnerReply
	idx     int
}

type runnerReply struct {
	stdout string
	stderr string
	err    error
}

func (r *recordedRunner) Run(_ context.Context, argv []string) (string, string, error) {
	r.argvs = append(r.argvs, slices.Clone(argv))
	if r.idx >= len(r.replies) {
		return "", "", errors.New("unexpected runner call")
	}
	rep := r.replies[r.idx]
	r.idx++
	return rep.stdout, rep.stderr, rep.err
}

func TestConfigFromEnvDisabledAndValid(t *testing.T) {
	t.Run("disabled when all unset", func(t *testing.T) {
		cfg, enabled, err := ConfigFromEnv(mapEnv(nil))
		if err != nil || enabled || cfg != nil {
			t.Fatalf("got (%v, %v, %v), want (nil, false, nil)", cfg, enabled, err)
		}
	})

	t.Run("disabled when all blank", func(t *testing.T) {
		cfg, enabled, err := ConfigFromEnv(mapEnv(map[string]string{
			envHost:           "   ",
			envUser:           "",
			envPort:           "  ",
			envKeyFile:        "",
			envKnownHostsFile: "",
			envTimeoutSeconds: "",
		}))
		if err != nil || enabled || cfg != nil {
			t.Fatalf("got (%v, %v, %v), want (nil, false, nil)", cfg, enabled, err)
		}
	})

	dir := t.TempDir()
	keyFile := writeNonEmptyFile(t, dir, "id_ed25519", "synthetic-key-material")
	knownHosts := writeNonEmptyFile(t, dir, "known_hosts", "gateway.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISynthetic\n")

	validCases := []struct {
		name        string
		env         map[string]string
		wantHost    string
		wantUser    string
		wantPort    int
		wantTimeout time.Duration
	}{
		{
			name: "hostname with defaults",
			env: map[string]string{
				envHost:           "gateway.example.test",
				envKeyFile:        keyFile,
				envKnownHostsFile: knownHosts,
			},
			wantHost:    "gateway.example.test",
			wantUser:    DefaultUser,
			wantPort:    DefaultPort,
			wantTimeout: DefaultTimeoutSeconds * time.Second,
		},
		{
			name: "ipv4 with explicit overrides",
			env: map[string]string{
				envHost:           " 192.0.2.1 ",
				envUser:           "diag_ro-1.user",
				envPort:           "2222",
				envKeyFile:        keyFile,
				envKnownHostsFile: knownHosts,
				envTimeoutSeconds: "45",
			},
			wantHost:    "192.0.2.1",
			wantUser:    "diag_ro-1.user",
			wantPort:    2222,
			wantTimeout: 45 * time.Second,
		},
		{
			name: "ipv6 literal",
			env: map[string]string{
				envHost:           "2001:db8::1",
				envKeyFile:        keyFile,
				envKnownHostsFile: knownHosts,
			},
			wantHost:    "2001:db8::1",
			wantUser:    DefaultUser,
			wantPort:    DefaultPort,
			wantTimeout: DefaultTimeoutSeconds * time.Second,
		},
		{
			name: "single label hostname",
			env: map[string]string{
				envHost:           "gateway",
				envKeyFile:        keyFile,
				envKnownHostsFile: knownHosts,
			},
			wantHost:    "gateway",
			wantUser:    DefaultUser,
			wantPort:    DefaultPort,
			wantTimeout: DefaultTimeoutSeconds * time.Second,
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, enabled, err := ConfigFromEnv(mapEnv(tc.env))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !enabled || cfg == nil {
				t.Fatalf("expected enabled config, got enabled=%v cfg=%v", enabled, cfg)
			}
			if cfg.Host != tc.wantHost || cfg.User != tc.wantUser || cfg.Port != tc.wantPort || cfg.Timeout != tc.wantTimeout {
				t.Fatalf("got cfg=%+v, want host=%q user=%q port=%d timeout=%s", cfg, tc.wantHost, tc.wantUser, tc.wantPort, tc.wantTimeout)
			}
			if cfg.KeyFile != keyFile || cfg.KnownHostsFile != knownHosts || cfg.SSHBinary != DefaultSSHBinary {
				t.Fatalf("unexpected paths/binary: %+v", cfg)
			}
		})
	}
}

func TestConfigFromEnvRefusalsWithoutEcho(t *testing.T) {
	dir := t.TempDir()
	keyFile := writeNonEmptyFile(t, dir, "id_ed25519", "synthetic-key-sentinel")
	knownHosts := writeNonEmptyFile(t, dir, "known_hosts", "synthetic-known-hosts-sentinel")
	emptyFile := writeNonEmptyFile(t, dir, "empty", "")
	spacePath := writeNonEmptyFile(t, dir, "has space", "content-sentinel")
	quotePath := writeNonEmptyFile(t, dir, `has"quote`, "content-sentinel")
	missingPath := filepath.Join(dir, "missing-sentinel-path")
	fifoPath := filepath.Join(dir, "fifo-sentinel")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	base := func(overrides map[string]string) map[string]string {
		out := map[string]string{
			envHost:           "gateway.example.test",
			envKeyFile:        keyFile,
			envKnownHostsFile: knownHosts,
		}
		for k, v := range overrides {
			out[k] = v
		}
		return out
	}

	cases := []struct {
		name        string
		env         map[string]string
		wantSetting string
		forbid      []string
	}{
		{
			name:        "secondary user without host",
			env:         map[string]string{envUser: "user-sentinel"},
			wantSetting: envHost,
			forbid:      []string{"user-sentinel"},
		},
		{
			name:        "secondary port without host",
			env:         map[string]string{envPort: "2222"},
			wantSetting: envHost,
			forbid:      []string{"2222"},
		},
		{
			name:        "secondary key file without host",
			env:         map[string]string{envKeyFile: keyFile},
			wantSetting: envHost,
			forbid:      []string{keyFile},
		},
		{
			name:        "secondary known hosts without host",
			env:         map[string]string{envKnownHostsFile: knownHosts},
			wantSetting: envHost,
			forbid:      []string{knownHosts},
		},
		{
			name:        "secondary timeout without host",
			env:         map[string]string{envTimeoutSeconds: "15"},
			wantSetting: envHost,
			forbid:      []string{"15"},
		},
		{
			name:        "host with leading dash",
			env:         base(map[string]string{envHost: "-oProxyCommand=bad"}),
			wantSetting: envHost,
			forbid:      []string{"ProxyCommand", "-oProxyCommand"},
		},
		{
			name:        "host with at sign",
			env:         base(map[string]string{envHost: "evil@gateway.example.test"}),
			wantSetting: envHost,
			forbid:      []string{"evil@"},
		},
		{
			name:        "host with whitespace",
			env:         base(map[string]string{envHost: "bad host.example.test"}),
			wantSetting: envHost,
			forbid:      []string{"bad host"},
		},
		{
			name:        "host with slash",
			env:         base(map[string]string{envHost: "gateway.example.test/path"}),
			wantSetting: envHost,
			forbid:      []string{"/path"},
		},
		{
			name:        "host with backslash",
			env:         base(map[string]string{envHost: `gateway.example.test\bad`}),
			wantSetting: envHost,
			forbid:      []string{`\bad`},
		},
		{
			name:        "host with colon non-ip",
			env:         base(map[string]string{envHost: "gateway.example.test:22"}),
			wantSetting: envHost,
			forbid:      []string{":22"},
		},
		{
			name:        "host bracketed ipv6",
			env:         base(map[string]string{envHost: "[2001:db8::1]"}),
			wantSetting: envHost,
			forbid:      []string{"2001:db8::1"},
		},
		{
			name:        "host ipv6 with zone",
			env:         base(map[string]string{envHost: "fe80::1%eth0"}),
			wantSetting: envHost,
			forbid:      []string{"eth0"},
		},
		{
			name:        "host too long",
			env:         base(map[string]string{envHost: strings.Repeat("a", 50) + "." + strings.Repeat("b", 50) + "." + strings.Repeat("c", 50) + "." + strings.Repeat("d", 50) + "." + strings.Repeat("e", 55)}),
			wantSetting: envHost,
			forbid:      []string{strings.Repeat("a", 20)},
		},
		{
			name:        "host label too long",
			env:         base(map[string]string{envHost: strings.Repeat("x", 64) + ".example.test"}),
			wantSetting: envHost,
			forbid:      []string{strings.Repeat("x", 20)},
		},
		{
			name:        "host trailing dash label",
			env:         base(map[string]string{envHost: "bad-.example.test"}),
			wantSetting: envHost,
			forbid:      []string{"bad-"},
		},
		{
			name:        "invalid user uppercase",
			env:         base(map[string]string{envUser: "AdminSentinel"}),
			wantSetting: envUser,
			forbid:      []string{"AdminSentinel"},
		},
		{
			name:        "invalid user leading digit",
			env:         base(map[string]string{envUser: "1baduser"}),
			wantSetting: envUser,
			forbid:      []string{"1baduser"},
		},
		{
			name:        "invalid user too long",
			env:         base(map[string]string{envUser: "a" + strings.Repeat("b", 64)}),
			wantSetting: envUser,
			forbid:      []string{strings.Repeat("b", 20)},
		},
		{
			name:        "port zero",
			env:         base(map[string]string{envPort: "0"}),
			wantSetting: envPort,
		},
		{
			name:        "port above max",
			env:         base(map[string]string{envPort: "65536"}),
			wantSetting: envPort,
			forbid:      []string{"65536"},
		},
		{
			name:        "port non-numeric",
			env:         base(map[string]string{envPort: "port-sentinel"}),
			wantSetting: envPort,
			forbid:      []string{"port-sentinel"},
		},
		{
			name:        "timeout zero",
			env:         base(map[string]string{envTimeoutSeconds: "0"}),
			wantSetting: envTimeoutSeconds,
		},
		{
			name:        "timeout above max",
			env:         base(map[string]string{envTimeoutSeconds: "61"}),
			wantSetting: envTimeoutSeconds,
			forbid:      []string{"61"},
		},
		{
			name:        "missing key file",
			env:         base(map[string]string{envKeyFile: ""}),
			wantSetting: envKeyFile,
		},
		{
			name:        "unreadable missing key file path",
			env:         base(map[string]string{envKeyFile: missingPath}),
			wantSetting: envKeyFile,
			forbid:      []string{missingPath, "missing-sentinel-path"},
		},
		{
			name:        "empty key file",
			env:         base(map[string]string{envKeyFile: emptyFile}),
			wantSetting: envKeyFile,
			forbid:      []string{emptyFile},
		},
		{
			name:        "directory as key file",
			env:         base(map[string]string{envKeyFile: dir}),
			wantSetting: envKeyFile,
			forbid:      []string{dir},
		},
		{
			name:        "fifo as key file rejected without blocking",
			env:         base(map[string]string{envKeyFile: fifoPath}),
			wantSetting: envKeyFile,
			forbid:      []string{fifoPath, "fifo-sentinel"},
		},
		{
			name:        "space in key file path",
			env:         base(map[string]string{envKeyFile: spacePath}),
			wantSetting: envKeyFile,
			forbid:      []string{spacePath, "has space", "content-sentinel"},
		},
		{
			name:        "quote in known hosts path",
			env:         base(map[string]string{envKnownHostsFile: quotePath}),
			wantSetting: envKnownHostsFile,
			forbid:      []string{quotePath, "has\"quote"},
		},
		{
			name:        "newline in known hosts path",
			env:         base(map[string]string{envKnownHostsFile: knownHosts + "\nInjected=1"}),
			wantSetting: envKnownHostsFile,
			forbid:      []string{knownHosts, "Injected"},
		},
		{
			name:        "cr in key file path",
			env:         base(map[string]string{envKeyFile: keyFile + "\rBad"}),
			wantSetting: envKeyFile,
			forbid:      []string{keyFile, "Bad"},
		},
		{
			name:        "nul in known hosts path",
			env:         base(map[string]string{envKnownHostsFile: knownHosts + "\x00bad"}),
			wantSetting: envKnownHostsFile,
			forbid:      []string{knownHosts, "bad"},
		},
		{
			name:        "directory as known hosts file",
			env:         base(map[string]string{envKnownHostsFile: dir}),
			wantSetting: envKnownHostsFile,
			forbid:      []string{dir},
		},
		{
			name:        "empty known hosts file",
			env:         base(map[string]string{envKnownHostsFile: emptyFile}),
			wantSetting: envKnownHostsFile,
			forbid:      []string{emptyFile},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, enabled, err := ConfigFromEnv(mapEnv(tc.env))
			if err == nil {
				t.Fatalf("expected error, got cfg=%+v enabled=%v", cfg, enabled)
			}
			if enabled || cfg != nil {
				t.Fatalf("expected nil/false on error, got cfg=%+v enabled=%v", cfg, enabled)
			}
			msg := err.Error()
			wantPrefix := unifi.CodeMCPConfig + ": " + tc.wantSetting + ":"
			if !strings.HasPrefix(msg, wantPrefix) {
				t.Fatalf("error = %q, want prefix %q", msg, wantPrefix)
			}
			for _, bad := range tc.forbid {
				if strings.Contains(msg, bad) {
					t.Fatalf("error %q leaked forbidden token %q", msg, bad)
				}
			}
		})
	}
}

func TestCommandGroupsOrderAndClone(t *testing.T) {
	want := []string{
		"device_info",
		"uptime",
		"memory_storage",
		"network_interfaces",
		"routes",
		"wireguard_tunnels",
		"key_processes",
	}
	got := CommandGroups()
	if !slices.Equal(got, want) {
		t.Fatalf("CommandGroups() = %v, want %v", got, want)
	}
	got[0] = "mutated"
	if CommandGroups()[0] != "device_info" {
		t.Fatal("CommandGroups() did not return a clone")
	}

	routes, ok := lookupCommands("routes")
	if !ok {
		t.Fatal("routes command group missing")
	}
	wantRoutes := []string{
		"ip route show",
		"ip -6 route show 2>/dev/null || true",
		"ip rule show",
	}
	if !slices.Equal(routes, wantRoutes) {
		t.Fatalf("routes commands = %q, want %q", routes, wantRoutes)
	}

	keyProcs, ok := lookupCommands("key_processes")
	if !ok {
		t.Fatal("key_processes command group missing")
	}
	wantKeyProcs := []string{
		"ps -eo pid,comm,args --no-headers | awk '/dnsmasq|miniupnpd|mongod|ubios-udapi-server/ && !/awk/ {print; if (++n>=40) exit}'",
	}
	if !slices.Equal(keyProcs, wantKeyProcs) {
		t.Fatalf("key_processes commands = %q, want %q", keyProcs, wantKeyProcs)
	}
}

func TestHardenedSSHArgvPinned(t *testing.T) {
	cfg := Config{
		Host:           "gateway.example.test",
		User:           "root",
		Port:           2222,
		KeyFile:        "/run/example/key",
		KnownHostsFile: "/run/example/known_hosts",
		Timeout:        15 * time.Second,
		SSHBinary:      "/usr/bin/ssh",
	}
	got := buildSSHArgv(cfg, "ip -br addr show")
	want := []string{
		"/usr/bin/ssh",
		"-F", "/dev/null",
		"-T",
		"-i", "/run/example/key",
		"-p", "2222",
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=5",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "UserKnownHostsFile=/run/example/known_hosts",
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "CheckHostIP=no",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "ForwardAgent=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "PermitLocalCommand=no",
		"--",
		"root@gateway.example.test",
		"ip -br addr show",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("buildSSHArgv mismatch:\ngot:  %q\nwant: %q", got, want)
	}
	for _, arg := range got {
		if strings.Contains(arg, "accept-new") || strings.Contains(arg, "StrictHostKeyChecking=no") {
			t.Fatalf("unsafe host key option present: %q", arg)
		}
	}
}

func TestInspectEnvelopeAndMultiCommand(t *testing.T) {
	fixedTime := time.Date(2026, 6, 1, 10, 20, 30, 0, time.UTC)
	cfg := Config{
		Host:           "gateway.example.test",
		User:           "root",
		Port:           22,
		KeyFile:        "/run/example/key",
		KnownHostsFile: "/run/example/known_hosts",
		Timeout:        5 * time.Second,
	}

	t.Run("multi-command join and envelope", func(t *testing.T) {
		rec := &recordedRunner{
			replies: []runnerReply{
				{stdout: "Linux gw 6.1\n"},
				{stdout: "ID=debian\n"},
			},
		}
		client := NewClientWithRunner(cfg, rec, func() time.Time { return fixedTime })
		out, err := client.Inspect(t.Context(), "device_info")
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if out["schema"] != GatewayOSSchema {
			t.Fatalf("schema = %v, want %q", out["schema"], GatewayOSSchema)
		}
		if out["observed_at"] != "2026-06-01T10:20:30Z" {
			t.Fatalf("observed_at = %v", out["observed_at"])
		}
		if out["command_group"] != "device_info" {
			t.Fatalf("command_group = %v", out["command_group"])
		}
		if out["output"] != "Linux gw 6.1\nID=debian" {
			t.Fatalf("output = %q", out["output"])
		}
		if out["truncated"] != false {
			t.Fatalf("truncated = %v, want false", out["truncated"])
		}
		if len(rec.argvs) != 2 || rec.argvs[0][len(rec.argvs[0])-1] != "uname -a" || rec.argvs[1][len(rec.argvs[1])-1] != "cat /etc/os-release" {
			t.Fatalf("unexpected commands: %q", rec.argvs)
		}
	})

	t.Run("empty optional command skipped cleanly", func(t *testing.T) {
		rec := &recordedRunner{
			replies: []runnerReply{
				{stdout: "Mem: 1024 512\n"},
				{stdout: "/ 10G 2G\n"},
				{stdout: ""},
			},
		}
		client := NewClientWithRunner(cfg, rec, func() time.Time { return fixedTime })
		out, err := client.Inspect(t.Context(), "memory_storage")
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if out["output"] != "Mem: 1024 512\n/ 10G 2G" {
			t.Fatalf("output = %q", out["output"])
		}
	})

	t.Run("unknown command group refused", func(t *testing.T) {
		client := NewClientWithRunner(cfg, &recordedRunner{}, nil)
		_, err := client.Inspect(t.Context(), "reboot")
		if unifi.CodeOf(err) != unifi.CodeInputInvalid {
			t.Fatalf("err = %v, want code %s", err, unifi.CodeInputInvalid)
		}
	})

	t.Run("command failure does not leak stderr or key path", func(t *testing.T) {
		failRunner := &recordedRunner{
			replies: []runnerReply{
				{stderr: "/run/example/key: secret-failure-marker", err: errors.New("exit status 255")},
			},
		}
		_, err := NewClientWithRunner(cfg, failRunner, nil).Inspect(t.Context(), "uptime")
		if unifi.CodeOf(err) != unifi.CodeUpstreamUnavailable {
			t.Fatalf("Inspect err = %v, want %s", err, unifi.CodeUpstreamUnavailable)
		}
		if strings.Contains(err.Error(), "secret-failure-marker") || strings.Contains(err.Error(), "/run/example/key") {
			t.Fatalf("error leaked failure detail: %v", err)
		}
	})
}

func TestOutputGuardBeforeTruncationAndBoundaries(t *testing.T) {
	cfg := Config{
		Host:           "gateway.example.test",
		KeyFile:        "/run/example/key",
		KnownHostsFile: "/run/example/known_hosts",
		Timeout:        5 * time.Second,
	}

	t.Run("exact max bytes not truncated", func(t *testing.T) {
		payload := strings.Repeat("a", MaxOutputBytes)
		client := NewClientWithRunner(cfg, &recordedRunner{
			replies: []runnerReply{{stdout: payload}},
		}, nil)
		out, err := client.Inspect(t.Context(), "network_interfaces")
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if out["truncated"] != false || len(out["output"].(string)) != MaxOutputBytes {
			t.Fatalf("truncated=%v len=%d", out["truncated"], len(out["output"].(string)))
		}
	})

	t.Run("between max and refusal truncates at utf8 boundary", func(t *testing.T) {
		// Place a 3-byte rune so byte MaxOutputBytes cuts inside it.
		payload := strings.Repeat("a", MaxOutputBytes-1) + "€" + "tail"
		client := NewClientWithRunner(cfg, &recordedRunner{
			replies: []runnerReply{{stdout: payload}},
		}, nil)
		out, err := client.Inspect(t.Context(), "network_interfaces")
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		got := out["output"].(string)
		if out["truncated"] != true {
			t.Fatalf("truncated = %v, want true", out["truncated"])
		}
		if !utf8.ValidString(got) || len(got) != MaxOutputBytes-1 {
			t.Fatalf("len=%d valid=%v", len(got), utf8.ValidString(got))
		}
	})

	t.Run("sensitive markers refused before truncation", func(t *testing.T) {
		markers := []struct {
			name   string
			marker string
			stderr bool
		}{
			{name: "exact uppercase PRIVATE KEY after max", marker: "PRIVATE KEY"},
			{name: "lowercase privatekey after max", marker: "privatekey"},
			{name: "mixed PrivateKey after max", marker: "PrivateKey"},
			{name: "mixed PreSharedKey after max", marker: "PreSharedKey"},
			{name: "lowercase presharedkey after max", marker: "presharedkey"},
			{name: "uppercase X-API-KEY after max", marker: "X-API-KEY"},
			{name: "lowercase x-api-key in stderr", marker: "x-api-key", stderr: true},
		}
		for _, tc := range markers {
			t.Run(tc.name, func(t *testing.T) {
				rep := runnerReply{stdout: strings.Repeat("a", MaxOutputBytes) + " " + tc.marker}
				if tc.stderr {
					rep = runnerReply{stdout: "ok\n", stderr: "warn " + tc.marker}
				}
				client := NewClientWithRunner(cfg, &recordedRunner{replies: []runnerReply{rep}}, nil)
				_, err := client.Inspect(t.Context(), "network_interfaces")
				if unifi.CodeOf(err) != unifi.CodeResponseInvalid {
					t.Fatalf("err = %v, want %s", err, unifi.CodeResponseInvalid)
				}
				if !strings.Contains(err.Error(), errMsgSensitiveOut) {
					t.Fatalf("unexpected error text: %v", err)
				}
				if strings.Contains(err.Error(), tc.marker) {
					t.Fatalf("error echoed marker %q: %v", tc.marker, err)
				}
			})
		}
	})

	t.Run("lowercase private key phrase allowed", func(t *testing.T) {
		client := NewClientWithRunner(cfg, &recordedRunner{
			replies: []runnerReply{{stdout: "no private key configured\n"}},
		}, nil)
		out, err := client.Inspect(t.Context(), "network_interfaces")
		if err != nil {
			t.Fatalf("unexpected refusal: %v", err)
		}
		if out["output"] != "no private key configured" {
			t.Fatalf("output = %q", out["output"])
		}
	})

	t.Run("runner exceeding refusal bytes refused as defense in depth", func(t *testing.T) {
		client := NewClientWithRunner(cfg, &recordedRunner{
			replies: []runnerReply{{stdout: strings.Repeat("a", OutputRefusalBytes+1)}},
		}, nil)
		_, err := client.Inspect(t.Context(), "network_interfaces")
		if unifi.CodeOf(err) != unifi.CodeResponseInvalid {
			t.Fatalf("err = %v, want %s", err, unifi.CodeResponseInvalid)
		}
	})
}

func TestExecRunnerOverflowAndTimeoutWithRealStub(t *testing.T) {
	dir := t.TempDir()
	keyFile := writeNonEmptyFile(t, dir, "key", "synthetic-key")
	knownHosts := writeNonEmptyFile(t, dir, "known_hosts", "synthetic-kh")

	t.Run("stdout within refusal limit succeeds and truncates", func(t *testing.T) {
		stub := writeStubScript(t, dir, "ssh-truncate.sh", `head -c 8200 /dev/zero | tr '\0' 'x'`)
		client := NewClient(Config{
			Host:           "gateway.example.test",
			KeyFile:        keyFile,
			KnownHostsFile: knownHosts,
			Timeout:        5 * time.Second,
			SSHBinary:      stub,
		})
		out, err := client.Inspect(t.Context(), "network_interfaces")
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if out["truncated"] != true || len(out["output"].(string)) != MaxOutputBytes {
			t.Fatalf("truncated=%v len=%d", out["truncated"], len(out["output"].(string)))
		}
	})

	t.Run("stdout exceeding refusal limit killed and refused", func(t *testing.T) {
		stub := writeStubScript(t, dir, "ssh-overflow.sh", `head -c 16384 /dev/zero | tr '\0' 'x'`)
		client := NewClient(Config{
			Host:           "gateway.example.test",
			KeyFile:        keyFile,
			KnownHostsFile: knownHosts,
			Timeout:        5 * time.Second,
			SSHBinary:      stub,
		})
		_, err := client.Inspect(t.Context(), "network_interfaces")
		if unifi.CodeOf(err) != unifi.CodeResponseInvalid {
			t.Fatalf("err = %v, want %s", err, unifi.CodeResponseInvalid)
		}
		if !strings.Contains(err.Error(), errMsgOverflowOut) {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("combined stdout and stderr exceeding refusal limit refused", func(t *testing.T) {
		stub := writeStubScript(t, dir, "ssh-combined-overflow.sh", "head -c 5000 /dev/zero | tr '\\0' 'a'\nhead -c 4000 /dev/zero | tr '\\0' 'b' >&2")
		client := NewClient(Config{
			Host:           "gateway.example.test",
			KeyFile:        keyFile,
			KnownHostsFile: knownHosts,
			Timeout:        5 * time.Second,
			SSHBinary:      stub,
		})
		_, err := client.Inspect(t.Context(), "network_interfaces")
		if unifi.CodeOf(err) != unifi.CodeResponseInvalid {
			t.Fatalf("err = %v, want %s", err, unifi.CodeResponseInvalid)
		}
	})

	t.Run("timeout kills sleeping stub and descendant", func(t *testing.T) {
		stub := writeStubScript(t, dir, "ssh-sleep.sh", "sleep 30 &\nwait")
		client := NewClient(Config{
			Host:           "gateway.example.test",
			KeyFile:        keyFile,
			KnownHostsFile: knownHosts,
			Timeout:        200 * time.Millisecond,
			SSHBinary:      stub,
		})
		start := time.Now()
		_, err := client.Inspect(t.Context(), "network_interfaces")
		elapsed := time.Since(start)
		if unifi.CodeOf(err) != unifi.CodeUpstreamUnavailable {
			t.Fatalf("err = %v, want %s", err, unifi.CodeUpstreamUnavailable)
		}
		if elapsed > 5*time.Second {
			t.Fatalf("timeout took too long: %s", elapsed)
		}
	})
}
