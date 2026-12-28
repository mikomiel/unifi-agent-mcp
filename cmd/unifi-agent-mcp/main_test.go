package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	json "encoding/json/v2"
	"encoding/pem"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	testSiteID  = "00000000-0000-4000-8000-000000000001"
	testSrcZone = "00000000-0000-4000-8000-000000000010"
	testDstZone = "00000000-0000-4000-8000-000000000011"
	testReadTok = "synthetic-read-bearer-token-0123456789abcdef"
	testReqTok  = "synthetic-request-bearer-token-fedcba9876543210"
	testAPIKey  = "synthetic-api-key-value-0001"
	testWritKey = "synthetic-write-key-value-0002"
)

func mapEnv(values map[string]string) runtime.Env {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

type mcpTestFixtures struct {
	dir            string
	scopeFile      string
	caCertFile     string
	clientCertFile string
	clientKeyFile  string
	pinCertFile    string
	multiPEMFile   string
	emptyFile      string
	invalidUTF8    string
	missingFile    string
	apiKeyFile     string
	writeKeyFile   string
	readTokFile    string
	reqTokFile     string
}

func buildMCPFixtures(t *testing.T) mcpTestFixtures {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caCertFile := filepath.Join(dir, "broker-ca.pem")
	writeTestFile(t, caCertFile, caPEM)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "test-client"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("leaf cert: %v", err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	clientCertFile := filepath.Join(dir, "client.pem")
	clientKeyFile := filepath.Join(dir, "client-key.pem")
	writeTestFile(t, clientCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
	writeTestFile(t, clientKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}))

	pinPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	pinCertFile := filepath.Join(dir, "pinned.pem")
	multiPEMFile := filepath.Join(dir, "multi.pem")
	writeTestFile(t, pinCertFile, pinPEM)
	writeTestFile(t, multiPEMFile, append(append([]byte{}, pinPEM...), caPEM...))

	scopeFile := filepath.Join(dir, "scope.json")
	writeTestFile(t, scopeFile, []byte(`{"targets":[{"site_id":"`+testSiteID+`","source_zone":"`+testSrcZone+`","destination_zone":"`+testDstZone+`"}],"traffic_list_sites":["`+testSiteID+`"],"allow_reorder":true}`))

	emptyFile := filepath.Join(dir, "empty")
	invalidUTF8 := filepath.Join(dir, "invalid-utf8")
	writeTestFile(t, emptyFile, []byte("  \n"))
	writeTestFile(t, invalidUTF8, []byte{0xff, 0xfe, 0xfd})

	apiKeyFile := filepath.Join(dir, "api-key")
	writeKeyFile := filepath.Join(dir, "write-key")
	readTokFile := filepath.Join(dir, "read-tok")
	reqTokFile := filepath.Join(dir, "req-tok")
	writeTestFile(t, apiKeyFile, []byte(testAPIKey+"\n"))
	writeTestFile(t, writeKeyFile, []byte(testWritKey+"\n"))
	writeTestFile(t, readTokFile, []byte(testReadTok+"\n"))
	writeTestFile(t, reqTokFile, []byte(testReqTok+"\n"))

	return mcpTestFixtures{
		dir:            dir,
		scopeFile:      scopeFile,
		caCertFile:     caCertFile,
		clientCertFile: clientCertFile,
		clientKeyFile:  clientKeyFile,
		pinCertFile:    pinCertFile,
		multiPEMFile:   multiPEMFile,
		emptyFile:      emptyFile,
		invalidUTF8:    invalidUTF8,
		missingFile:    filepath.Join(dir, "does-not-exist"),
		apiKeyFile:     apiKeyFile,
		writeKeyFile:   writeKeyFile,
		readTokFile:    readTokFile,
		reqTokFile:     reqTokFile,
	}
}

func baseApprovalEnv(fx mcpTestFixtures) map[string]string {
	return map[string]string{
		"UNIFI_NETWORK_URL":              "https://controller.example.test",
		"UNIFI_NETWORK_API_KEY":          testAPIKey,
		"UNIFI_NETWORK_PINNED_CERT_FILE": fx.pinCertFile,
		"UNIFI_FIREWALL_SCOPE_FILE":      fx.scopeFile,
		"UNIFI_BROKER_URL":               "https://broker.example.test",
		"UNIFI_BROKER_CA_FILE":           fx.caCertFile,
		"UNIFI_BROKER_CLIENT_CERT_FILE":  fx.clientCertFile,
		"UNIFI_BROKER_CLIENT_KEY_FILE":   fx.clientKeyFile,
	}
}

func cloneEnv(base map[string]string, overrides map[string]string, deletes ...string) map[string]string {
	out := maps.Clone(base)
	for _, k := range deletes {
		delete(out, k)
	}
	maps.Copy(out, overrides)
	return out
}

func TestCLI(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{
			name:       "version",
			args:       []string{"--version"},
			wantCode:   0,
			wantStdout: "unifi-agent-mcp ",
		},
		{
			name:       "help long",
			args:       []string{"--help"},
			wantCode:   0,
			wantStdout: "Usage: unifi-agent-mcp",
		},
		{
			name:       "help short",
			args:       []string{"-h"},
			wantCode:   0,
			wantStdout: "Usage: unifi-agent-mcp",
		},
		{
			name:       "unknown flag",
			args:       []string{"--unknown"},
			wantCode:   2,
			wantStderr: "UNIFI_MCP_CONFIG:",
		},
		{
			name:       "unexpected argument",
			args:       []string{"extra"},
			wantCode:   2,
			wantStderr: "UNIFI_MCP_CONFIG:",
		},
		{
			name:       "unsafe-direct-unscoped alone",
			args:       []string{"--unsafe-direct-unscoped"},
			wantCode:   2,
			wantStderr: "UNIFI_MCP_CONFIG: --unsafe-direct-unscoped: requires --unsafe-direct-writes",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := run(context.Background(), tc.args, mapEnv(nil), &stdout, &stderr, nil)
			if got != tc.wantCode {
				t.Fatalf("run(%v) code = %d, want %d (stdout=%q stderr=%q)", tc.args, got, tc.wantCode, stdout.String(), stderr.String())
			}
			if tc.wantStdout == "" && stdout.Len() != 0 {
				t.Fatalf("run(%v) stdout = %q, want empty", tc.args, stdout.String())
			}
			if tc.wantStdout != "" && !strings.Contains(stdout.String(), tc.wantStdout) {
				t.Fatalf("run(%v) stdout = %q, want substring %q", tc.args, stdout.String(), tc.wantStdout)
			}
			if tc.wantStderr == "" && stderr.Len() != 0 {
				t.Fatalf("run(%v) stderr = %q, want empty", tc.args, stderr.String())
			}
			if tc.wantStderr != "" && !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("run(%v) stderr = %q, want substring %q", tc.args, stderr.String(), tc.wantStderr)
			}
		})
	}
}

func TestVersionOverride(t *testing.T) {
	prev := version
	t.Cleanup(func() { version = prev })
	for _, raw := range []string{"1.2.3", "v1.2.3"} {
		version = raw
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"--version"}, mapEnv(nil), &stdout, &stderr, nil); code != 0 {
			t.Fatalf("run(--version) with %q code = %d, stderr=%q", raw, code, stderr.String())
		}
		want := "unifi-agent-mcp 1.2.3\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
		if stderr.Len() != 0 {
			t.Fatalf("stderr = %q, want empty", stderr.String())
		}
	}
}

func TestLoadConfigModes(t *testing.T) {
	fx := buildMCPFixtures(t)
	approvalBase := baseApprovalEnv(fx)

	t.Run("mode 1 readonly defaults", func(t *testing.T) {
		cfg, err := loadConfig(cliFlags{}, mapEnv(map[string]string{
			"UNIFI_NETWORK_URL":     "https://controller.example.test",
			"UNIFI_NETWORK_API_KEY": testAPIKey,
		}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer cfg.close()
		if cfg.mode != modeReadOnly || cfg.transport != "stdio" || cfg.host != "127.0.0.1" || cfg.port != 8080 || !cfg.requireLoopback {
			t.Fatalf("unexpected config: %+v", cfg)
		}
	})

	t.Run("mode 1 readonly non-loopback allowed with opt-in", func(t *testing.T) {
		cfg, err := loadConfig(cliFlags{}, mapEnv(map[string]string{
			"UNIFI_NETWORK_URL":               "https://controller.example.test",
			"UNIFI_NETWORK_API_KEY":           testAPIKey,
			"UNIFI_MCP_TRANSPORT":             "streamable-http",
			"UNIFI_MCP_HOST":                  "192.0.2.1",
			"UNIFI_MCP_ALLOW_UNAUTHENTICATED": "1",
		}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer cfg.close()
		if cfg.mode != modeReadOnly || cfg.requireLoopback || !cfg.allowUnauth {
			t.Fatalf("unexpected config: %+v", cfg)
		}
	})

	t.Run("mode 2 isolated defaults", func(t *testing.T) {
		cfg, err := loadConfig(cliFlags{}, mapEnv(cloneEnv(approvalBase, map[string]string{
			"UNIFI_MCP_ISOLATED_APPROVAL": "1",
		})))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer cfg.close()
		if cfg.mode != modeApprovalIsolated || cfg.transport != "streamable-http" || !cfg.scopeLoaded || cfg.broker == nil {
			t.Fatalf("unexpected config: %+v", cfg)
		}
	})

	t.Run("mode 2 bearer defaults and ipv6 loopback", func(t *testing.T) {
		for _, host := range []string{"127.0.0.1", "localhost", "::1", "[::1]"} {
			cfg, err := loadConfig(cliFlags{}, mapEnv(cloneEnv(approvalBase, map[string]string{
				"UNIFI_MCP_HOST":               host,
				"UNIFI_MCP_READ_TOKEN_FILE":    fx.readTokFile,
				"UNIFI_MCP_REQUEST_TOKEN_FILE": fx.reqTokFile,
			})))
			if err != nil {
				t.Fatalf("host %q unexpected error: %v", host, err)
			}
			if cfg.mode != modeApprovalBearer || cfg.transport != "streamable-http" || !cfg.requireLoopback || cfg.broker == nil {
				cfg.close()
				t.Fatalf("host %q unexpected config: %+v", host, cfg)
			}
			if host == "[::1]" {
				if cfg.host != "::1" {
					cfg.close()
					t.Fatalf("normalized host = %q, want %q", cfg.host, "::1")
				}
				joined := net.JoinHostPort(cfg.host, strconv.Itoa(cfg.port))
				if joined != "[::1]:8080" {
					cfg.close()
					t.Fatalf("JoinHostPort = %q, want [::1]:8080", joined)
				}
				if _, _, err := net.SplitHostPort(joined); err != nil {
					cfg.close()
					t.Fatalf("SplitHostPort(%q) failed: %v", joined, err)
				}
			}
			cfg.close()
		}
	})

	t.Run("mode 3 direct scoped reuses write client", func(t *testing.T) {
		cfg, err := loadConfig(cliFlags{unsafeDirectWrites: true}, mapEnv(map[string]string{
			"UNIFI_MCP_UNSAFE_DIRECT_WRITES": unsafeDirectConfirmation,
			"UNIFI_FIREWALL_SCOPE_FILE":      fx.scopeFile,
			"UNIFI_NETWORK_URL":              "https://controller.example.test",
			"UNIFI_NETWORK_WRITE_KEY_FILE":   fx.writeKeyFile,
		}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer cfg.close()
		if cfg.mode != modeDirect || cfg.unscoped || !cfg.scopeLoaded || cfg.transport != "stdio" || cfg.broker != nil || cfg.readAPI != cfg.writeAPI {
			t.Fatalf("unexpected config: %+v", cfg)
		}
	})

	t.Run("mode 3 direct scoped uses distinct read client when set", func(t *testing.T) {
		cfg, err := loadConfig(cliFlags{unsafeDirectWrites: true}, mapEnv(map[string]string{
			"UNIFI_MCP_UNSAFE_DIRECT_WRITES": unsafeDirectConfirmation,
			"UNIFI_FIREWALL_SCOPE_FILE":      fx.scopeFile,
			"UNIFI_NETWORK_URL":              "https://controller.example.test",
			"UNIFI_NETWORK_WRITE_KEY":        testWritKey,
			"UNIFI_NETWORK_API_KEY":          testAPIKey,
		}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer cfg.close()
		if cfg.readAPI == nil || cfg.writeAPI == nil || cfg.readAPI == cfg.writeAPI {
			t.Fatalf("expected distinct readAPI and writeAPI clients")
		}
	})

	t.Run("mode 3 direct unscoped with scope file keeps scope loaded", func(t *testing.T) {
		cfg, err := loadConfig(cliFlags{unsafeDirectWrites: true, unsafeDirectUnscoped: true}, mapEnv(map[string]string{
			"UNIFI_MCP_UNSAFE_DIRECT_WRITES": unsafeDirectConfirmation,
			"UNIFI_FIREWALL_SCOPE_FILE":      fx.scopeFile,
			"UNIFI_NETWORK_URL":              "https://controller.example.test",
			"UNIFI_NETWORK_WRITE_KEY":        testWritKey,
		}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer cfg.close()
		if cfg.mode != modeDirect || !cfg.unscoped || !cfg.scopeLoaded || !cfg.ctrl.Unscoped() {
			t.Fatalf("unexpected config: mode=%v unscoped=%v scopeLoaded=%v", cfg.mode, cfg.unscoped, cfg.scopeLoaded)
		}
	})

	t.Run("mode 3 direct unscoped without scope file", func(t *testing.T) {
		cfg, err := loadConfig(cliFlags{unsafeDirectWrites: true, unsafeDirectUnscoped: true}, mapEnv(map[string]string{
			"UNIFI_MCP_UNSAFE_DIRECT_WRITES": unsafeDirectConfirmation,
			"UNIFI_NETWORK_URL":              "https://controller.example.test",
			"UNIFI_NETWORK_WRITE_KEY":        testWritKey,
		}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer cfg.close()
		if cfg.mode != modeDirect || !cfg.unscoped || cfg.scopeLoaded || !cfg.ctrl.Unscoped() {
			t.Fatalf("unexpected config: mode=%v unscoped=%v scopeLoaded=%v", cfg.mode, cfg.unscoped, cfg.scopeLoaded)
		}
	})
}

func TestConfigRefusals(t *testing.T) {
	fx := buildMCPFixtures(t)
	approvalBase := baseApprovalEnv(fx)
	badScope := filepath.Join(fx.dir, "bad-scope.json")
	writeTestFile(t, badScope, []byte(`{"targets":[{"site_id":"not-a-uuid-marker","source_zone":"`+testSrcZone+`","destination_zone":"`+testDstZone+`"}]}`))

	readOnlyBase := map[string]string{
		"UNIFI_NETWORK_URL":     "https://controller.example.test",
		"UNIFI_NETWORK_API_KEY": testAPIKey,
	}
	directBase := map[string]string{
		"UNIFI_MCP_UNSAFE_DIRECT_WRITES": unsafeDirectConfirmation,
		"UNIFI_FIREWALL_SCOPE_FILE":      fx.scopeFile,
		"UNIFI_NETWORK_URL":              "https://controller.example.test",
		"UNIFI_NETWORK_WRITE_KEY":        testWritKey,
	}

	tests := []struct {
		name        string
		args        []string
		env         map[string]string
		wantSubstr  string
		wantExclude string
	}{
		{
			name:       "readonly missing url",
			env:        cloneEnv(readOnlyBase, nil, "UNIFI_NETWORK_URL"),
			wantSubstr: unifi.CodeAPINotConfigured + ": UNIFI_NETWORK_URL:",
		},
		{
			name:       "readonly plain http url",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_NETWORK_URL": "http://controller.example.test"}),
			wantSubstr: unifi.CodeAPINotConfigured + ": UNIFI_NETWORK_URL:",
		},
		{
			name:       "readonly missing api key",
			env:        cloneEnv(readOnlyBase, nil, "UNIFI_NETWORK_API_KEY"),
			wantSubstr: unifi.CodeAPINotConfigured + ": UNIFI_NETWORK_API_KEY: not set",
		},
		{
			name:       "readonly api key conflict",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_NETWORK_API_KEY_FILE": fx.apiKeyFile}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_NETWORK_API_KEY:",
		},
		{
			name:       "readonly invalid port never mentions approval",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_MCP_PORT": "bad"}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_PORT: must be an integer from 1 to 65535",
		},
		{
			name:       "readonly invalid timeout",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_NETWORK_TIMEOUT_SECONDS": "99"}),
			wantSubstr: unifi.CodeAPINotConfigured + ": UNIFI_NETWORK_TIMEOUT_SECONDS:",
		},
		{
			name:       "readonly empty pinned cert",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_NETWORK_PINNED_CERT_FILE": fx.emptyFile}),
			wantSubstr: unifi.CodeTLSFailed + ": UNIFI_NETWORK_PINNED_CERT_FILE: file is empty",
		},
		{
			name:       "readonly unreadable pinned cert",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_NETWORK_PINNED_CERT_FILE": fx.missingFile}),
			wantSubstr: unifi.CodeTLSFailed + ": UNIFI_NETWORK_PINNED_CERT_FILE: file is unreadable",
		},
		{
			name:       "readonly non-utf8 pinned cert",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_NETWORK_PINNED_CERT_FILE": fx.invalidUTF8}),
			wantSubstr: unifi.CodeTLSFailed + ": UNIFI_NETWORK_PINNED_CERT_FILE: file is not valid UTF-8",
		},
		{
			name:       "readonly multi-pem pinned cert",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_NETWORK_PINNED_CERT_FILE": fx.multiPEMFile}),
			wantSubstr: unifi.CodeTLSFailed + ": UNIFI_NETWORK_PINNED_CERT_FILE:",
		},
		{
			name:       "readonly isolated without scope",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_MCP_ISOLATED_APPROVAL": "1"}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_ISOLATED_APPROVAL: requires UNIFI_FIREWALL_SCOPE_FILE",
		},
		{
			name:       "readonly rejects write key",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_NETWORK_WRITE_KEY": testWritKey}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_NETWORK_WRITE_KEY: write key is forbidden without unsafe direct mode",
		},
		{
			name:       "readonly rejects write key file",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_NETWORK_WRITE_KEY_FILE": fx.writeKeyFile}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_NETWORK_WRITE_KEY_FILE: write key is forbidden without unsafe direct mode",
		},
		{
			name:       "readonly rejects read token",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_MCP_READ_TOKEN": testReadTok}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_READ_TOKEN: read-only mode does not accept MCP bearer tokens",
		},
		{
			name:       "readonly rejects request token file",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_MCP_REQUEST_TOKEN_FILE": fx.reqTokFile}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_REQUEST_TOKEN_FILE: read-only mode does not accept MCP bearer tokens",
		},
		{
			name:       "readonly non-loopback without opt-in",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_MCP_TRANSPORT": "streamable-http", "UNIFI_MCP_HOST": "0.0.0.0"}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_HOST: non-loopback bind requires UNIFI_MCP_ALLOW_UNAUTHENTICATED=1",
		},
		{
			name:       "readonly invalid transport",
			env:        cloneEnv(readOnlyBase, map[string]string{"UNIFI_MCP_TRANSPORT": "grpc"}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_TRANSPORT:",
		},
		{
			name:       "isolated rejects write key",
			env:        cloneEnv(approvalBase, map[string]string{"UNIFI_MCP_ISOLATED_APPROVAL": "1", "UNIFI_NETWORK_WRITE_KEY": testWritKey}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_NETWORK_WRITE_KEY: write key is forbidden without unsafe direct mode",
		},
		{
			name:       "isolated rejects bearer token file",
			env:        cloneEnv(approvalBase, map[string]string{"UNIFI_MCP_ISOLATED_APPROVAL": "1", "UNIFI_MCP_READ_TOKEN_FILE": fx.readTokFile}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_READ_TOKEN_FILE: isolated approval must not configure MCP bearer tokens",
		},
		{
			name:       "isolated non-loopback without opt-in",
			env:        cloneEnv(approvalBase, map[string]string{"UNIFI_MCP_ISOLATED_APPROVAL": "1", "UNIFI_MCP_HOST": "0.0.0.0"}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_HOST: non-loopback bind requires UNIFI_MCP_ALLOW_UNAUTHENTICATED=1",
		},
		{
			name:       "isolated unreadable scope file",
			env:        cloneEnv(approvalBase, map[string]string{"UNIFI_MCP_ISOLATED_APPROVAL": "1", "UNIFI_FIREWALL_SCOPE_FILE": fx.missingFile}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_FIREWALL_SCOPE_FILE: file is unreadable",
		},
		{
			name:        "isolated invalid scope file omits value",
			env:         cloneEnv(approvalBase, map[string]string{"UNIFI_MCP_ISOLATED_APPROVAL": "1", "UNIFI_FIREWALL_SCOPE_FILE": badScope}),
			wantSubstr:  unifi.CodeMCPConfig + ": UNIFI_FIREWALL_SCOPE_FILE: invalid at targets.0.site_id",
			wantExclude: "not-a-uuid-marker",
		},
		{
			name:       "isolated missing broker mtls",
			env:        cloneEnv(approvalBase, map[string]string{"UNIFI_MCP_ISOLATED_APPROVAL": "1"}, "UNIFI_BROKER_CLIENT_CERT_FILE", "UNIFI_BROKER_CLIENT_KEY_FILE"),
			wantSubstr: unifi.CodeBrokerConfig + ": UNIFI_BROKER_CLIENT_CERT_FILE:",
		},
		{
			name:       "bearer rejects write key",
			env:        cloneEnv(approvalBase, map[string]string{"UNIFI_MCP_READ_TOKEN": testReadTok, "UNIFI_MCP_REQUEST_TOKEN": testReqTok, "UNIFI_NETWORK_WRITE_KEY": testWritKey}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_NETWORK_WRITE_KEY: write key is forbidden without unsafe direct mode",
		},
		{
			name:       "bearer rejects stdio",
			env:        cloneEnv(approvalBase, map[string]string{"UNIFI_MCP_TRANSPORT": "stdio", "UNIFI_MCP_READ_TOKEN": testReadTok, "UNIFI_MCP_REQUEST_TOKEN": testReqTok}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_TRANSPORT: authenticated approval mode requires an HTTP transport",
		},
		{
			name:       "bearer rejects non-loopback even with opt-in",
			env:        cloneEnv(approvalBase, map[string]string{"UNIFI_MCP_HOST": "0.0.0.0", "UNIFI_MCP_ALLOW_UNAUTHENTICATED": "1", "UNIFI_MCP_READ_TOKEN": testReadTok, "UNIFI_MCP_REQUEST_TOKEN": testReqTok}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_HOST: bearer-token mode must bind loopback behind a TLS frontend",
		},
		{
			name:       "bearer missing read token",
			env:        cloneEnv(approvalBase, map[string]string{"UNIFI_MCP_REQUEST_TOKEN": testReqTok}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_READ_TOKEN: not set",
		},
		{
			name:       "bearer short read token",
			env:        cloneEnv(approvalBase, map[string]string{"UNIFI_MCP_READ_TOKEN": "too-short", "UNIFI_MCP_REQUEST_TOKEN": testReqTok}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_READ_TOKEN: must be at least 32 characters",
		},
		{
			name:       "bearer short request token",
			env:        cloneEnv(approvalBase, map[string]string{"UNIFI_MCP_READ_TOKEN": testReadTok, "UNIFI_MCP_REQUEST_TOKEN": "too-short"}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_REQUEST_TOKEN: must be at least 32 characters",
		},
		{
			name:       "bearer identical tokens",
			env:        cloneEnv(approvalBase, map[string]string{"UNIFI_MCP_READ_TOKEN": testReadTok, "UNIFI_MCP_REQUEST_TOKEN": testReadTok}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_REQUEST_TOKEN: must differ from UNIFI_MCP_READ_TOKEN",
		},
		{
			name:       "direct env without flag",
			env:        directBase,
			wantSubstr: unifi.CodeMCPConfig + ": --unsafe-direct-writes: required when UNIFI_MCP_UNSAFE_DIRECT_WRITES is set",
		},
		{
			name:       "direct flag without env",
			args:       []string{"--unsafe-direct-writes"},
			env:        cloneEnv(directBase, nil, "UNIFI_MCP_UNSAFE_DIRECT_WRITES"),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_UNSAFE_DIRECT_WRITES: must equal " + unsafeDirectConfirmation,
		},
		{
			name:       "direct flag with wrong env",
			args:       []string{"--unsafe-direct-writes"},
			env:        cloneEnv(directBase, map[string]string{"UNIFI_MCP_UNSAFE_DIRECT_WRITES": "yes"}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_UNSAFE_DIRECT_WRITES: must equal " + unsafeDirectConfirmation,
		},
		{
			name:       "direct rejects broker url",
			args:       []string{"--unsafe-direct-writes"},
			env:        cloneEnv(directBase, map[string]string{"UNIFI_BROKER_URL": "https://broker.example.test"}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_BROKER_URL: cannot be set in unsafe direct mode",
		},
		{
			name:       "direct rejects isolated flag",
			args:       []string{"--unsafe-direct-writes"},
			env:        cloneEnv(directBase, map[string]string{"UNIFI_MCP_ISOLATED_APPROVAL": "1"}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_ISOLATED_APPROVAL: cannot be set in unsafe direct mode",
		},
		{
			name:       "direct rejects bearer token",
			args:       []string{"--unsafe-direct-writes"},
			env:        cloneEnv(directBase, map[string]string{"UNIFI_MCP_REQUEST_TOKEN": testReqTok}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_REQUEST_TOKEN: cannot be set in unsafe direct mode",
		},
		{
			name:       "direct scoped requires scope file",
			args:       []string{"--unsafe-direct-writes"},
			env:        cloneEnv(directBase, nil, "UNIFI_FIREWALL_SCOPE_FILE"),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_FIREWALL_SCOPE_FILE: not set",
		},
		{
			name:       "direct unscoped still validates present scope file",
			args:       []string{"--unsafe-direct-writes", "--unsafe-direct-unscoped"},
			env:        cloneEnv(directBase, map[string]string{"UNIFI_FIREWALL_SCOPE_FILE": badScope}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_FIREWALL_SCOPE_FILE: invalid at targets.0.site_id",
		},
		{
			name:       "direct missing write key",
			args:       []string{"--unsafe-direct-writes"},
			env:        cloneEnv(directBase, nil, "UNIFI_NETWORK_WRITE_KEY"),
			wantSubstr: unifi.CodeAPINotConfigured + ": UNIFI_NETWORK_WRITE_KEY: not set",
		},
		{
			name:       "direct non-loopback without opt-in",
			args:       []string{"--unsafe-direct-writes"},
			env:        cloneEnv(directBase, map[string]string{"UNIFI_MCP_TRANSPORT": "http", "UNIFI_MCP_HOST": "198.51.100.1"}),
			wantSubstr: unifi.CodeMCPConfig + ": UNIFI_MCP_HOST: non-loopback bind requires UNIFI_MCP_ALLOW_UNAUTHENTICATED=1",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), tc.args, mapEnv(tc.env), &stdout, &stderr, nil)
			if code != 2 {
				t.Fatalf("code = %d, want 2 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", stdout.String())
			}
			errText := stderr.String()
			if !strings.Contains(errText, tc.wantSubstr) {
				t.Fatalf("stderr = %q, want substring %q", errText, tc.wantSubstr)
			}
			if tc.wantExclude != "" && strings.Contains(errText, tc.wantExclude) {
				t.Fatalf("stderr leaked forbidden value %q: %q", tc.wantExclude, errText)
			}
			if tc.name == "readonly invalid port never mentions approval" && strings.Contains(strings.ToLower(errText), "approval") {
				t.Fatalf("read-only port error unexpectedly mentioned approval: %q", errText)
			}
		})
	}
}

func TestConfigErrorsNeverLeakSecretMarkers(t *testing.T) {
	dir := t.TempDir()
	markers := map[string]string{
		"api_env":      "MARKER-API-ENV-9a8b7c6d",
		"api_file":     "MARKER-API-FILE-1e2f3a4b",
		"write_env":    "MARKER-WRITE-ENV-5c6d7e8f",
		"write_file":   "MARKER-WRITE-FILE-2b3c4d5e",
		"read_env":     "MARKER-READ-ENV-7f8e9d0c-0123456789abcdef",
		"read_file":    "MARKER-READ-FILE-6a5b4c3d-0123456789abcdef",
		"req_env":      "MARKER-REQ-ENV-4d3c2b1a-0123456789abcdef",
		"req_file":     "MARKER-REQ-FILE-8e7d6c5b-0123456789abcdef",
		"broker_key":   "marker-broker-key-sentinel",
		"scope_val":    "MARKER-SCOPE-VALUE-9f0e1d2c",
		"direct_wrong": "MARKER-DIRECT-CONFIRM-1a2b3c4d",
	}

	writeMarker := func(name, val string) string {
		p := filepath.Join(dir, name)
		writeTestFile(t, p, []byte(val))
		return p
	}
	apiFile := writeMarker("api", markers["api_file"])
	writeFile := writeMarker("write", markers["write_file"])
	readFile := writeMarker("read", markers["read_file"])
	reqFile := writeMarker("req", markers["req_file"])
	brokerKeyFile := writeMarker("broker.key", markers["broker_key"])
	brokerCertFile := writeMarker("broker.pem", "not-a-cert-"+markers["broker_key"])
	badScopeFile := writeMarker("scope.json", `{"targets":[{"site_id":"`+markers["scope_val"]+`","source_zone":"`+testSrcZone+`","destination_zone":"`+testDstZone+`"}]}`)

	cases := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{
			name: "api env and file conflict",
			env: map[string]string{
				"UNIFI_NETWORK_URL":          "https://controller.example.test",
				"UNIFI_NETWORK_API_KEY":      markers["api_env"],
				"UNIFI_NETWORK_API_KEY_FILE": apiFile,
			},
		},
		{
			name: "write env and file conflict",
			args: []string{"--unsafe-direct-writes"},
			env: map[string]string{
				"UNIFI_MCP_UNSAFE_DIRECT_WRITES": unsafeDirectConfirmation,
				"UNIFI_FIREWALL_SCOPE_FILE":      badScopeFile,
				"UNIFI_NETWORK_URL":              "https://controller.example.test",
				"UNIFI_NETWORK_WRITE_KEY":        markers["write_env"],
				"UNIFI_NETWORK_WRITE_KEY_FILE":   writeFile,
			},
		},
		{
			name: "readonly refuses write and bearer secrets",
			env: map[string]string{
				"UNIFI_NETWORK_URL":       "https://controller.example.test",
				"UNIFI_NETWORK_API_KEY":   markers["api_env"],
				"UNIFI_NETWORK_WRITE_KEY": markers["write_env"],
				"UNIFI_MCP_READ_TOKEN":    markers["read_env"],
				"UNIFI_MCP_REQUEST_TOKEN": markers["req_env"],
			},
		},
		{
			name: "bearer env and file conflict",
			env: map[string]string{
				"UNIFI_NETWORK_URL":            "https://controller.example.test",
				"UNIFI_NETWORK_API_KEY":        markers["api_env"],
				"UNIFI_FIREWALL_SCOPE_FILE":    badScopeFile,
				"UNIFI_MCP_READ_TOKEN":         markers["read_env"],
				"UNIFI_MCP_READ_TOKEN_FILE":    readFile,
				"UNIFI_MCP_REQUEST_TOKEN":      markers["req_env"],
				"UNIFI_MCP_REQUEST_TOKEN_FILE": reqFile,
			},
		},
		{
			name: "bearer identical short tokens",
			env: map[string]string{
				"UNIFI_NETWORK_URL":         "https://controller.example.test",
				"UNIFI_NETWORK_API_KEY":     markers["api_env"],
				"UNIFI_FIREWALL_SCOPE_FILE": badScopeFile,
				"UNIFI_MCP_READ_TOKEN":      markers["read_env"],
				"UNIFI_MCP_REQUEST_TOKEN":   markers["read_env"],
			},
		},
		{
			name: "invalid scope and broker key",
			env: map[string]string{
				"UNIFI_NETWORK_URL":             "https://controller.example.test",
				"UNIFI_NETWORK_API_KEY":         markers["api_env"],
				"UNIFI_FIREWALL_SCOPE_FILE":     badScopeFile,
				"UNIFI_MCP_ISOLATED_APPROVAL":   "1",
				"UNIFI_BROKER_URL":              "https://broker.example.test",
				"UNIFI_BROKER_CLIENT_CERT_FILE": brokerCertFile,
				"UNIFI_BROKER_CLIENT_KEY_FILE":  brokerKeyFile,
			},
		},
		{
			name: "invalid broker keypair",
			env: map[string]string{
				"UNIFI_NETWORK_URL":             "https://controller.example.test",
				"UNIFI_NETWORK_API_KEY":         markers["api_env"],
				"UNIFI_FIREWALL_SCOPE_FILE":     writeMarker("good-scope.json", `{"targets":[{"site_id":"`+testSiteID+`","source_zone":"`+testSrcZone+`","destination_zone":"`+testDstZone+`"}]}`),
				"UNIFI_MCP_ISOLATED_APPROVAL":   "1",
				"UNIFI_BROKER_URL":              "https://broker.example.test",
				"UNIFI_BROKER_CLIENT_CERT_FILE": brokerCertFile,
				"UNIFI_BROKER_CLIENT_KEY_FILE":  brokerKeyFile,
			},
		},
		{
			name: "wrong direct confirmation value",
			args: []string{"--unsafe-direct-writes"},
			env: map[string]string{
				"UNIFI_MCP_UNSAFE_DIRECT_WRITES": markers["direct_wrong"],
				"UNIFI_NETWORK_WRITE_KEY":        markers["write_env"],
				"UNIFI_NETWORK_API_KEY":          markers["api_env"],
			},
		},
		{
			name: "direct confirmation without flag",
			env: map[string]string{
				"UNIFI_MCP_UNSAFE_DIRECT_WRITES": markers["direct_wrong"],
				"UNIFI_NETWORK_WRITE_KEY":        markers["write_env"],
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), tc.args, mapEnv(tc.env), &stdout, &stderr, nil)
			if code != 2 {
				t.Fatalf("code = %d, want 2 (stderr=%q)", code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", stdout.String())
			}
			out := stderr.String()
			for label, marker := range markers {
				if strings.Contains(out, marker) {
					t.Fatalf("stderr leaked %s marker: %q", label, out)
				}
			}
		})
	}
}

func TestDirectModeWarningOnStderrOnly(t *testing.T) {
	fx := buildMCPFixtures(t)
	cases := []struct {
		name     string
		args     []string
		env      map[string]string
		wantText string
	}{
		{
			name: "scoped",
			args: []string{"--unsafe-direct-writes"},
			env: map[string]string{
				"UNIFI_MCP_UNSAFE_DIRECT_WRITES": unsafeDirectConfirmation,
				"UNIFI_FIREWALL_SCOPE_FILE":      fx.scopeFile,
				"UNIFI_NETWORK_URL":              "https://controller.example.test",
				"UNIFI_NETWORK_WRITE_KEY":        testWritKey,
			},
			wantText: "UNSAFE DIRECT MODE (SCOPED)",
		},
		{
			name: "unscoped with scope file",
			args: []string{"--unsafe-direct-writes", "--unsafe-direct-unscoped"},
			env: map[string]string{
				"UNIFI_MCP_UNSAFE_DIRECT_WRITES": unsafeDirectConfirmation,
				"UNIFI_FIREWALL_SCOPE_FILE":      fx.scopeFile,
				"UNIFI_NETWORK_URL":              "https://controller.example.test",
				"UNIFI_NETWORK_WRITE_KEY":        testWritKey,
			},
			wantText: "protected_policy_ids",
		},
		{
			name: "unscoped without scope file",
			args: []string{"--unsafe-direct-writes", "--unsafe-direct-unscoped"},
			env: map[string]string{
				"UNIFI_MCP_UNSAFE_DIRECT_WRITES": unsafeDirectConfirmation,
				"UNIFI_NETWORK_URL":              "https://controller.example.test",
				"UNIFI_NETWORK_WRITE_KEY":        testWritKey,
			},
			wantText: "UNIFI_FIREWALL_SCOPE_FILE is waived",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			var stdout, stderr bytes.Buffer
			code := run(ctx, tc.args, mapEnv(tc.env), &stdout, &stderr, nil)
			if code != 0 {
				t.Fatalf("code = %d, want 0 (stderr=%q)", code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout must be empty, got %q", stdout.String())
			}
			errText := stderr.String()
			if !strings.Contains(errText, tc.wantText) {
				t.Fatalf("stderr = %q, want substring %q", errText, tc.wantText)
			}
			if !strings.Contains(errText, "bypass passkey approval") || !strings.Contains(errText, "not recommended") {
				t.Fatalf("stderr warning missing risk statement: %q", errText)
			}
			if strings.Contains(errText, testWritKey) {
				t.Fatalf("stderr leaked write key")
			}
		})
	}
}

func TestCheckFlagOfflineAndSubcommandRejection(t *testing.T) {
	fx := buildMCPFixtures(t)
	validReadOnly := map[string]string{
		"UNIFI_NETWORK_URL":     "https://192.0.2.1",
		"UNIFI_NETWORK_API_KEY": testAPIKey,
		"UNIFI_MCP_TRANSPORT":   "streamable-http",
		"UNIFI_MCP_HOST":        "127.0.0.1",
		"UNIFI_MCP_PORT":        "18999",
	}

	t.Run("valid config exits 0 without network or bind", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"--check"}, mapEnv(validReadOnly), &stdout, &stderr, nil)
		if code != 0 || stdout.String() != "ok\n" || stderr.Len() != 0 {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})

	t.Run("invalid config exits 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"--check"}, mapEnv(map[string]string{"UNIFI_NETWORK_URL": "http://192.0.2.1"}), &stdout, &stderr, nil)
		if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), unifi.CodeAPINotConfigured) {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})

	t.Run("incompatible subcommand and flag combinations exit 2", func(t *testing.T) {
		for _, args := range [][]string{
			{"--check", "doctor"},
			{"doctor", "--check"},
			{"--check", "--version"},
			{"--check", "pin-cert"},
			{"--check", "init-scope"},
		} {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), args, mapEnv(validReadOnly), &stdout, &stderr, nil)
			if code != 2 || stdout.Len() != 0 {
				t.Fatalf("args=%v code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
			}
		}
	})

	t.Run("valid approval mode check exits 0 offline", func(t *testing.T) {
		env := cloneEnv(baseApprovalEnv(fx), map[string]string{"UNIFI_MCP_ISOLATED_APPROVAL": "1"})
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"--check"}, mapEnv(env), &stdout, &stderr, nil)
		if code != 0 || stdout.String() != "ok\n" || stderr.Len() != 0 {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})

	t.Run("expired and not-yet-valid pinned certs exit 2", func(t *testing.T) {
		now := time.Now().UTC()
		cases := []struct {
			name      string
			notBefore time.Time
			notAfter  time.Time
		}{
			{"expired", now.Add(-48 * time.Hour), now.Add(-24 * time.Hour)},
			{"not yet valid", now.Add(24 * time.Hour), now.Add(48 * time.Hour)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				tmpl := &x509.Certificate{
					SerialNumber:          big.NewInt(1),
					Subject:               pkix.Name{CommonName: "controller.example.test"},
					NotBefore:             tc.notBefore,
					NotAfter:              tc.notAfter,
					KeyUsage:              x509.KeyUsageDigitalSignature,
					BasicConstraintsValid: true,
				}
				der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
				if err != nil {
					t.Fatal(err)
				}
				certPath := filepath.Join(t.TempDir(), "pin.pem")
				writeTestFile(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

				env := cloneEnv(validReadOnly, map[string]string{"UNIFI_NETWORK_PINNED_CERT_FILE": certPath})
				var stdout, stderr bytes.Buffer
				code := run(context.Background(), []string{"--check"}, mapEnv(env), &stdout, &stderr, nil)
				if code != 2 || stdout.Len() != 0 || !strings.HasPrefix(stderr.String(), unifi.CodeTLSFailed+": UNIFI_NETWORK_PINNED_CERT_FILE:") {
					t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
				}
			})
		}
	})
}

func TestSubcommandDispatch(t *testing.T) {
	t.Run("doctor config failure exits 2 with json", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"doctor", "--json"}, mapEnv(nil), &stdout, &stderr, nil)
		if code != 2 {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		var rep struct {
			OK bool `json:"ok"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil || rep.OK {
			t.Fatalf("unexpected doctor json: %q err=%v", stdout.String(), err)
		}
	})

	t.Run("doctor healthy readonly server exits 0", func(t *testing.T) {
		const siteID = "00000000-0000-4000-8000-000000000001"
		const zone1 = "00000000-0000-4000-8000-000000000010"
		const zone2 = "00000000-0000-4000-8000-000000000011"
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-API-Key") != testAPIKey {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/info":
				_, _ = w.Write([]byte(`{"applicationVersion":"10.0.1"}`))
			case "/v1/sites":
				_, _ = w.Write([]byte(`{"data":[{"id":"` + siteID + `","name":"Default"}],"totalCount":1}`))
			case "/v1/sites/" + siteID + "/firewall/zones":
				_, _ = w.Write([]byte(`{"data":[{"id":"` + zone1 + `","name":"Internal"},{"id":"` + zone2 + `","name":"IoT"}],"totalCount":2}`))
			default:
				_, _ = w.Write([]byte(`{"data":[],"totalCount":0}`))
			}
		}))
		defer srv.Close()

		pinPath := filepath.Join(t.TempDir(), "ctrl.pem")
		var pinOut, pinErr bytes.Buffer
		if code := run(context.Background(), []string{"pin-cert", "--url", srv.URL, "--out", pinPath, "--yes"}, mapEnv(nil), &pinOut, &pinErr, nil); code != 0 {
			t.Fatalf("pin-cert code=%d stderr=%q", code, pinErr.String())
		}

		env := map[string]string{
			"UNIFI_NETWORK_URL":              srv.URL,
			"UNIFI_NETWORK_API_KEY":          testAPIKey,
			"UNIFI_NETWORK_PINNED_CERT_FILE": pinPath,
		}
		var docOut, docErr bytes.Buffer
		if code := run(context.Background(), []string{"doctor"}, mapEnv(env), &docOut, &docErr, nil); code != 0 {
			t.Fatalf("doctor code=%d stdout=%q stderr=%q", code, docOut.String(), docErr.String())
		}
		if !strings.Contains(docOut.String(), "ok: controller_sites:") {
			t.Fatalf("unexpected doctor stdout: %q", docOut.String())
		}

		// init-scope must work without UNIFI_FIREWALL_SCOPE_FILE or broker settings.
		var initOut, initErr bytes.Buffer
		if code := run(context.Background(), []string{"init-scope", "--site-id", siteID, "--source-zone", zone1, "--destination-zone", zone2}, mapEnv(env), &initOut, &initErr, nil); code != 0 {
			t.Fatalf("init-scope code=%d stdout=%q stderr=%q", code, initOut.String(), initErr.String())
		}
		if !strings.Contains(initOut.String(), siteID) || !strings.Contains(initErr.String(), "keep Gateway/management zones outside targets") {
			t.Fatalf("unexpected init-scope output: stdout=%q stderr=%q", initOut.String(), initErr.String())
		}
	})

	t.Run("doctor mode 3 checks distinct write key", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-API-Key") != testAPIKey {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/info":
				_, _ = w.Write([]byte(`{"applicationVersion":"10.0.1"}`))
			case "/v1/sites":
				_, _ = w.Write([]byte(`{"data":[{"id":"00000000-0000-4000-8000-000000000001","name":"Default"}],"totalCount":1}`))
			default:
				_, _ = w.Write([]byte(`{"data":[],"totalCount":0}`))
			}
		}))
		defer srv.Close()

		pinPath := filepath.Join(t.TempDir(), "ctrl.pem")
		var pinOut, pinErr bytes.Buffer
		if code := run(context.Background(), []string{"pin-cert", "--url", srv.URL, "--out", pinPath, "--yes"}, mapEnv(nil), &pinOut, &pinErr, nil); code != 0 {
			t.Fatalf("pin-cert code=%d stderr=%q", code, pinErr.String())
		}

		env := map[string]string{
			"UNIFI_NETWORK_URL":              srv.URL,
			"UNIFI_NETWORK_API_KEY":          testAPIKey,
			"UNIFI_NETWORK_WRITE_KEY":        testWritKey,
			"UNIFI_NETWORK_PINNED_CERT_FILE": pinPath,
			"UNIFI_MCP_UNSAFE_DIRECT_WRITES": unsafeDirectConfirmation,
		}
		var docOut, docErr bytes.Buffer
		code := run(context.Background(), []string{"doctor", "--unsafe-direct-writes", "--unsafe-direct-unscoped"}, mapEnv(env), &docOut, &docErr, nil)
		if code != 1 {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, docOut.String(), docErr.String())
		}
		out := docOut.String()
		if !strings.Contains(out, "ok: controller_info:") || !strings.Contains(out, "FAIL: controller_write_auth:") || !strings.Contains(out, "UNIFI_NETWORK_WRITE_KEY") {
			t.Fatalf("unexpected mode 3 doctor output: %q", out)
		}
	})

	t.Run("help lists subcommands and check flag", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"--help"}, mapEnv(nil), &stdout, &stderr, nil)
		if code != 0 {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
		for _, want := range []string{"--check", "--demo", "doctor", "pin-cert", "init-scope", "check-update"} {
			if !strings.Contains(stdout.String(), want) {
				t.Fatalf("help missing %q: %q", want, stdout.String())
			}
		}
	})

	t.Run("check-update help and bad flags", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"check-update", "--help"}, mapEnv(nil), &stdout, &stderr, nil); code != 0 || !strings.Contains(stdout.String(), "check-update") || stderr.Len() != 0 {
			t.Fatalf("help code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		for _, args := range [][]string{{"check-update", "--bad"}, {"check-update", "extra"}} {
			stdout.Reset()
			stderr.Reset()
			if code := run(context.Background(), args, mapEnv(nil), &stdout, &stderr, nil); code != 2 || stdout.Len() != 0 {
				t.Fatalf("args=%v code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
			}
		}
	})
}

func TestDemoModeRefusalsAndHTTPStartup(t *testing.T) {
	t.Run("refuses incompatible flags", func(t *testing.T) {
		for _, args := range [][]string{
			{"--demo", "--version"},
			{"--demo", "--check"},
			{"--demo", "--unsafe-direct-writes"},
			{"--demo", "--unsafe-direct-unscoped"},
		} {
			var stdout, stderr bytes.Buffer
			if code := run(t.Context(), args, mapEnv(nil), &stdout, &stderr, nil); code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "--demo") {
				t.Fatalf("args=%v code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
			}
		}
	})

	t.Run("refuses forbidden env vars", func(t *testing.T) {
		cases := []map[string]string{
			{"UNIFI_FIREWALL_SCOPE_FILE": "/tmp/scope.json"},
			{"UNIFI_NETWORK_WRITE_KEY": testWritKey},
			{"UNIFI_NETWORK_WRITE_KEY_FILE": "/tmp/key"},
			{"UNIFI_BROKER_URL": "https://broker.example.test"},
			{"UNIFI_MCP_ISOLATED_APPROVAL": "1"},
			{"UNIFI_MCP_READ_TOKEN": testReadTok},
			{"UNIFI_MCP_REQUEST_TOKEN_FILE": "/tmp/tok"},
			{"UNIFI_GATEWAY_SSH_HOST": "192.0.2.1"},
			{"UNIFI_GATEWAY_SSH_PORT": "2222"},
			{"UNIFI_MCP_UNSAFE_DIRECT_WRITES": unsafeDirectConfirmation},
			{"UNIFI_MCP_TRANSPORT": "streamable-http", "UNIFI_MCP_HOST": "192.0.2.1"},
		}
		for _, env := range cases {
			var stdout, stderr bytes.Buffer
			if code := run(t.Context(), []string{"--demo"}, mapEnv(env), &stdout, &stderr, nil); code != 2 || stdout.Len() != 0 {
				t.Fatalf("env=%v code=%d stdout=%q stderr=%q", env, code, stdout.String(), stderr.String())
			}
		}
	})

	t.Run("starts http health with zero credentials", func(t *testing.T) {
		cfg, err := loadConfig(cliFlags{demo: true}, mapEnv(map[string]string{
			"UNIFI_MCP_TRANSPORT": "streamable-http",
			"UNIFI_MCP_HOST":      "127.0.0.1",
			"UNIFI_MCP_PORT":      "18999",
		}))
		if err != nil {
			t.Fatalf("loadConfig demo: %v", err)
		}
		defer cfg.close()
		if !cfg.demo || cfg.mode != modeReadOnly || cfg.readAPI != nil || cfg.diagAPI == nil {
			t.Fatalf("unexpected demo config: demo=%v mode=%v readAPI=%v diagAPI=%v", cfg.demo, cfg.mode, cfg.readAPI, cfg.diagAPI)
		}
		var stderr bytes.Buffer
		readSrv, fullSrv, err := buildServers(cfg, &stderr)
		if err != nil || readSrv == nil || fullSrv == nil {
			t.Fatalf("buildServers demo: err=%v read=%v full=%v", err, readSrv, fullSrv)
		}
		if !strings.Contains(stderr.String(), "DEMO MODE: serving synthetic UniFi Network 11 data (read-only, no controller connection).") {
			t.Fatalf("missing demo banner on stderr: %q", stderr.String())
		}
		srv := httptest.NewServer(buildHTTPHandler(cfg, readSrv, fullSrv, t.Context()))
		defer srv.Close()
		resp, err := http.Get(srv.URL + healthPath)
		if err != nil {
			t.Fatalf("GET /health: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /health status = %d, want 200", resp.StatusCode)
		}
	})
}
