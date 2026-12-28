package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	json "encoding/json/v2"
	"encoding/pem"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	mainTestSite = "00000000-0000-4000-8000-000000000001"
	mainTestSrc  = "00000000-0000-4000-8000-000000000010"
	mainTestDst  = "00000000-0000-4000-8000-000000000011"
	mainTestList = "00000000-0000-4000-8000-000000000201"
	mainTestReq1 = "00000000-0000-4000-8000-000000000301"
	mainTestPol1 = "00000000-0000-4000-8000-000000000101"
)

func mapEnv(values map[string]string) runtime.Env {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func TestRunCLI(t *testing.T) {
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
			wantStdout: "unifi-firewall-executor ",
		},
		{
			name:       "help long",
			args:       []string{"--help"},
			wantCode:   0,
			wantStdout: "Usage: unifi-firewall-executor",
		},
		{
			name:       "help short",
			args:       []string{"-h"},
			wantCode:   0,
			wantStdout: "Usage: unifi-firewall-executor",
		},
		{
			name:       "unknown flag",
			args:       []string{"--unknown"},
			wantCode:   2,
			wantStderr: "flag provided but not defined",
		},
		{
			name:       "unexpected argument",
			args:       []string{"extra"},
			wantCode:   2,
			wantStderr: "UNIFI_EXECUTOR_CONFIG: unexpected argument",
		},
		{
			name:       "empty environment returns named config error",
			args:       nil,
			wantCode:   2,
			wantStderr: "UNIFI_EXECUTOR_CONFIG: UNIFI_BROKER_EXECUTOR_IDENTITY: not set",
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
		want := "unifi-firewall-executor 1.2.3\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	}
}

type testFixtures struct {
	dir           string
	caCertFile    string
	clientCert    tls.Certificate
	clientCertPEM string
	clientKeyPEM  string
	serverTLS     *tls.Config
	pinCertFile   string
	pinServerTLS  *tls.Config
	pubKeyFile    string
	privKey       ed25519.PrivateKey
	scopeFile     string
	writeKeyFile  string
	writeKeyVal   string
}

func buildFixtures(t *testing.T) testFixtures {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()

	// Ephemeral CA + mTLS broker server + client certs.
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
	caCertFile := filepath.Join(dir, "ca.pem")
	writeFile(t, caCertFile, caPEM)

	makeLeaf := func(serial int64, isServer bool) (tls.Certificate, []byte, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("leaf key: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "test-leaf"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatalf("leaf cert: %v", err)
		}
		kDER, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatalf("marshal leaf key: %v", err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})
		tc, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("key pair: %v", err)
		}
		return tc, certPEM, keyPEM
	}

	brokerSrvCert, _, _ := makeLeaf(2, true)
	clientCert, clientCertPEM, clientKeyPEM := makeLeaf(3, false)
	clientCertFile := filepath.Join(dir, "client.pem")
	clientKeyFile := filepath.Join(dir, "client-key.pem")
	writeFile(t, clientCertFile, clientCertPEM)
	writeFile(t, clientKeyFile, clientKeyPEM)

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	brokerTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{brokerSrvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	}

	// Ephemeral self-signed pinned controller cert.
	pinKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("pin key: %v", err)
	}
	pinTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(4),
		Subject:      pkix.Name{CommonName: "controller.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	pinDER, err := x509.CreateCertificate(rand.Reader, pinTmpl, pinTmpl, &pinKey.PublicKey, pinKey)
	if err != nil {
		t.Fatalf("pin cert: %v", err)
	}
	pinKeyDER, err := x509.MarshalECPrivateKey(pinKey)
	if err != nil {
		t.Fatalf("marshal pin key: %v", err)
	}
	pinCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pinDER})
	pinKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: pinKeyDER})
	pinTLSCert, err := tls.X509KeyPair(pinCertPEM, pinKeyPEM)
	if err != nil {
		t.Fatalf("pin keypair: %v", err)
	}
	pinCertFile := filepath.Join(dir, "pinned.pem")
	writeFile(t, pinCertFile, pinCertPEM)

	// Ephemeral Ed25519 signing key formatted as RFC 8709 OpenSSH public key.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	pubKeyFile := filepath.Join(dir, "signing.pub")
	writeFile(t, pubKeyFile, []byte(marshalOpenSSHEd25519(pub)))

	// Valid scope file.
	scopeFile := filepath.Join(dir, "scope.json")
	writeFile(t, scopeFile, []byte(`{"targets":[{"site_id":"`+mainTestSite+`","source_zone":"`+mainTestSrc+`","destination_zone":"`+mainTestDst+`"}],"traffic_list_sites":["`+mainTestSite+`"],"allow_reorder":true}`))

	const writeKeyVal = "synthetic-write-key-value"
	writeKeyFile := filepath.Join(dir, "write-key")
	writeFile(t, writeKeyFile, []byte(writeKeyVal+"\n"))

	return testFixtures{
		dir:           dir,
		caCertFile:    caCertFile,
		clientCert:    clientCert,
		clientCertPEM: clientCertFile,
		clientKeyPEM:  clientKeyFile,
		serverTLS:     brokerTLS,
		pinCertFile:   pinCertFile,
		pinServerTLS:  &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pinTLSCert}},
		pubKeyFile:    pubKeyFile,
		privKey:       priv,
		scopeFile:     scopeFile,
		writeKeyFile:  writeKeyFile,
		writeKeyVal:   writeKeyVal,
	}
}

func marshalOpenSSHEd25519(pub ed25519.PublicKey) string {
	appendStr := func(dst, s []byte) []byte {
		n := len(s)
		return append(append(dst, byte(n>>24), byte(n>>16), byte(n>>8), byte(n)), s...)
	}
	var wire []byte
	wire = appendStr(wire, []byte("ssh-ed25519"))
	wire = appendStr(wire, pub)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire) + " test\n"
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func baseValidEnv(fx testFixtures) map[string]string {
	return map[string]string{
		"UNIFI_BROKER_EXECUTOR_IDENTITY":       "exec-1",
		"UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE": fx.pubKeyFile,
		"UNIFI_FIREWALL_SCOPE_FILE":            fx.scopeFile,
		"UNIFI_BROKER_URL":                     "https://broker.example.test",
		"UNIFI_BROKER_CLIENT_CERT_FILE":        fx.clientCertPEM,
		"UNIFI_BROKER_CLIENT_KEY_FILE":         fx.clientKeyPEM,
		"UNIFI_BROKER_CA_FILE":                 fx.caCertFile,
		"UNIFI_NETWORK_URL":                    "https://controller.example.test",
		"UNIFI_NETWORK_PINNED_CERT_FILE":       fx.pinCertFile,
		"UNIFI_NETWORK_WRITE_KEY_FILE":         fx.writeKeyFile,
	}
}

func TestConfigErrorsAndNoLeak(t *testing.T) {
	fx := buildFixtures(t)
	markers := map[string]string{
		"identity":  "MARKER_IDENTITY_VAL",
		"write_env": "MARKER_WRITE_ENV_VAL",
		"write_f":   "MARKER_WRITE_FILE_VAL",
		"scope":     "MARKER_SCOPE_VAL",
		"sign":      "MARKER_SIGNING_VAL",
		"cert":      "MARKER_CERT_VAL",
		"broker":    "MARKER_BROKER_URL_VAL",
		"net":       "MARKER_NET_URL_VAL",
	}
	badScope := filepath.Join(fx.dir, "bad-scope.json")
	writeFile(t, badScope, []byte(`{"targets":[{"site_id":"`+markers["scope"]+`","source_zone":"`+mainTestSrc+`","destination_zone":"`+mainTestDst+`"}]}`))
	badSign := filepath.Join(fx.dir, "bad-sign.pub")
	writeFile(t, badSign, []byte("ssh-rsa "+markers["sign"]))
	emptyFile := filepath.Join(fx.dir, "empty")
	writeFile(t, emptyFile, []byte("   \n"))
	badUTF8 := filepath.Join(fx.dir, "bad-utf8")
	writeFile(t, badUTF8, []byte{0xff, 0xfe, 0x00})
	markerWriteFile := filepath.Join(fx.dir, "marker-write")
	writeFile(t, markerWriteFile, []byte(markers["write_f"]))
	badCert := filepath.Join(fx.dir, "bad-cert.pem")
	writeFile(t, badCert, []byte("NOT-A-CERT-"+markers["cert"]))

	tests := []struct {
		name       string
		mutate     func(env map[string]string)
		wantPrefix string
	}{
		{"missing identity", func(e map[string]string) { delete(e, "UNIFI_BROKER_EXECUTOR_IDENTITY") }, "UNIFI_EXECUTOR_CONFIG: UNIFI_BROKER_EXECUTOR_IDENTITY:"},
		{"invalid interval zero", func(e map[string]string) { e["UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS"] = "0" }, "UNIFI_EXECUTOR_CONFIG: UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS:"},
		{"invalid interval over 60", func(e map[string]string) { e["UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS"] = "61" }, "UNIFI_EXECUTOR_CONFIG: UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS:"},
		{"invalid interval text", func(e map[string]string) { e["UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS"] = markers["identity"] }, "UNIFI_EXECUTOR_CONFIG: UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS:"},
		{"missing signing key file", func(e map[string]string) { delete(e, "UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE") }, "UNIFI_EXECUTOR_CONFIG: UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE:"},
		{"bad signing key file", func(e map[string]string) { e["UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE"] = badSign }, "UNIFI_EXECUTOR_CONFIG: UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE:"},
		{"missing scope file", func(e map[string]string) { delete(e, "UNIFI_FIREWALL_SCOPE_FILE") }, "UNIFI_EXECUTOR_CONFIG: UNIFI_FIREWALL_SCOPE_FILE:"},
		{"nested invalid scope field path", func(e map[string]string) { e["UNIFI_FIREWALL_SCOPE_FILE"] = badScope }, "UNIFI_EXECUTOR_CONFIG: UNIFI_FIREWALL_SCOPE_FILE: invalid at targets.0.site_id:"},
		{"invalid broker url", func(e map[string]string) { e["UNIFI_BROKER_URL"] = "http://" + markers["broker"] }, "UNIFI_BROKER_CONFIG: UNIFI_BROKER_URL:"},
		{"missing broker client cert", func(e map[string]string) { delete(e, "UNIFI_BROKER_CLIENT_CERT_FILE") }, "UNIFI_BROKER_CONFIG: UNIFI_BROKER_CLIENT_CERT_FILE:"},
		{"empty pinned cert file", func(e map[string]string) { e["UNIFI_NETWORK_PINNED_CERT_FILE"] = emptyFile }, "UNIFI_TLS_FAILED: UNIFI_NETWORK_PINNED_CERT_FILE:"},
		{"bad utf8 pinned cert file", func(e map[string]string) { e["UNIFI_NETWORK_PINNED_CERT_FILE"] = badUTF8 }, "UNIFI_TLS_FAILED: UNIFI_NETWORK_PINNED_CERT_FILE:"},
		{"bad pem pinned cert file", func(e map[string]string) { e["UNIFI_NETWORK_PINNED_CERT_FILE"] = badCert }, "UNIFI_TLS_FAILED: UNIFI_NETWORK_PINNED_CERT_FILE:"},
		{"missing write key", func(e map[string]string) { delete(e, "UNIFI_NETWORK_WRITE_KEY_FILE") }, "UNIFI_EXECUTOR_CONFIG: UNIFI_NETWORK_WRITE_KEY:"},
		{"write key env and file both set", func(e map[string]string) {
			e["UNIFI_NETWORK_WRITE_KEY"] = markers["write_env"]
			e["UNIFI_NETWORK_WRITE_KEY_FILE"] = markerWriteFile
		}, "UNIFI_EXECUTOR_CONFIG: UNIFI_NETWORK_WRITE_KEY:"},
		{"empty write key file", func(e map[string]string) { e["UNIFI_NETWORK_WRITE_KEY_FILE"] = emptyFile }, "UNIFI_EXECUTOR_CONFIG: UNIFI_NETWORK_WRITE_KEY_FILE:"},
		{"bad utf8 write key file", func(e map[string]string) { e["UNIFI_NETWORK_WRITE_KEY_FILE"] = badUTF8 }, "UNIFI_EXECUTOR_CONFIG: UNIFI_NETWORK_WRITE_KEY_FILE:"},
		{"invalid controller url", func(e map[string]string) { e["UNIFI_NETWORK_URL"] = "http://" + markers["net"] }, "UNIFI_API_NOT_CONFIGURED: UNIFI_NETWORK_URL:"},
		{"invalid timeout", func(e map[string]string) { e["UNIFI_NETWORK_TIMEOUT_SECONDS"] = "61" }, "UNIFI_EXECUTOR_CONFIG: UNIFI_NETWORK_TIMEOUT_SECONDS:"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := baseValidEnv(fx)
			tc.mutate(env)
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), nil, mapEnv(env), &stdout, &stderr, nil)
			if code != 2 {
				t.Fatalf("code = %d, want 2 (stderr=%q)", code, stderr.String())
			}
			got := stderr.String()
			if !strings.HasPrefix(got, tc.wantPrefix) {
				t.Fatalf("stderr = %q, want prefix %q", got, tc.wantPrefix)
			}
			combined := stdout.String() + got
			for label, marker := range markers {
				if strings.Contains(combined, marker) {
					t.Fatalf("output leaked marker %s (%q): %q", label, marker, combined)
				}
			}
		})
	}
}

func TestRunOneShotAndDaemonEndToEnd(t *testing.T) {
	fx := buildFixtures(t)
	now := time.Now().UTC()

	// Mock UniFi HTTPS controller with pinned leaf cert.
	var (
		mu             sync.Mutex
		controllerList map[string]any
		ignoreCreate   bool
	)
	ctrlSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != fx.writeKeyVal {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sites/"+mainTestSite+"/traffic-matching-lists":
			mu.Lock()
			if !ignoreCreate {
				controllerList = map[string]any{
					"id":    mainTestList,
					"name":  "Ports",
					"type":  "PORTS",
					"items": []any{map[string]any{"type": "PORT_NUMBER", "value": int64(443)}},
				}
			}
			mu.Unlock()
			enc, _ := json.Marshal(map[string]any{"id": mainTestList})
			_, _ = w.Write(enc)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sites/"+mainTestSite+"/traffic-matching-lists/"+mainTestList:
			mu.Lock()
			item := controllerList
			mu.Unlock()
			if item == nil {
				http.NotFound(w, r)
				return
			}
			enc, _ := json.Marshal(item)
			_, _ = w.Write(enc)
		default:
			http.NotFound(w, r)
		}
	}))
	ctrlSrv.TLS = fx.pinServerTLS
	ctrlSrv.StartTLS()
	defer ctrlSrv.Close()

	// Mock mTLS privilege-broker.
	var (
		readyIDs  []string
		claimBody map[string]any
		reported  []map[string]any
	)
	brkSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/unifi/work":
			mu.Lock()
			ids := append([]string(nil), readyIDs...)
			mu.Unlock()
			enc, _ := json.Marshal(map[string]any{"request_ids": ids, "recover_ids": []string{}})
			_, _ = w.Write(enc)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/unifi/requests/"+mainTestReq1+"/claim":
			mu.Lock()
			body := claimBody
			mu.Unlock()
			enc, _ := json.Marshal(body)
			_, _ = w.Write(enc)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/unifi/requests/"+mainTestReq1+"/result":
			var obj map[string]any
			if err := json.UnmarshalRead(r.Body, &obj); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			mu.Lock()
			reported = append(reported, obj)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	brkSrv.TLS = fx.serverTLS
	brkSrv.StartTLS()
	defer brkSrv.Close()

	makeClaim := func(propMap map[string]any) map[string]any {
		digest, err := policy.ProposalDigest(propMap)
		if err != nil {
			t.Fatalf("digest: %v", err)
		}
		grant := map[string]any{
			"schema":          "unifi-firewall-approval.v1",
			"request_id":      mainTestReq1,
			"proposal_digest": digest,
			"executor":        "exec-1",
			"issued_at":       now.Unix() - 5,
			"expires_at":      now.Unix() + 60,
		}
		canon, err := policy.CanonicalJSON(grant)
		if err != nil {
			t.Fatalf("canon grant: %v", err)
		}
		return map[string]any{
			"grant":     grant,
			"signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(fx.privKey, canon)),
			"proposal":  propMap,
		}
	}

	env := baseValidEnv(fx)
	env["UNIFI_BROKER_URL"] = brkSrv.URL
	env["UNIFI_NETWORK_URL"] = ctrlSrv.URL

	t.Run("one-shot empty queue returns 0", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), nil, mapEnv(env), &stdout, &stderr, nil); code != 0 {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
	})

	createProp := map[string]any{
		"operation": "traffic_list_create",
		"site_id":   mainTestSite,
		"list_id":   nil,
		"before":    nil,
		"after": map[string]any{
			"name":  "Ports",
			"type":  "PORTS",
			"items": []any{map[string]any{"type": "PORT_NUMBER", "value": int64(443)}},
		},
		"reason": "create test list",
	}

	t.Run("one-shot succeeded returns 0", func(t *testing.T) {
		mu.Lock()
		controllerList = nil
		ignoreCreate = false
		readyIDs = []string{mainTestReq1}
		claimBody = makeClaim(createProp)
		reported = nil
		mu.Unlock()
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), nil, mapEnv(env), &stdout, &stderr, nil)
		mu.Lock()
		gotReported := slices.Clone(reported)
		mu.Unlock()
		if code != 0 || len(gotReported) != 1 || gotReported[0]["state"] != "succeeded" {
			t.Fatalf("code=%d reported=%+v stderr=%q", code, gotReported, stderr.String())
		}
	})

	t.Run("one-shot uncertain returns 1", func(t *testing.T) {
		mu.Lock()
		controllerList = nil
		ignoreCreate = true
		readyIDs = []string{mainTestReq1}
		claimBody = makeClaim(createProp)
		reported = nil
		mu.Unlock()
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), nil, mapEnv(env), &stdout, &stderr, nil)
		mu.Lock()
		gotReported := slices.Clone(reported)
		mu.Unlock()
		if code != 1 || len(gotReported) != 1 || gotReported[0]["state"] != "uncertain" {
			t.Fatalf("code=%d reported=%+v stderr=%q", code, gotReported, stderr.String())
		}
	})

	t.Run("one-shot broker unreachable returns 1 not 2", func(t *testing.T) {
		deadSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		deadURL := deadSrv.URL
		deadSrv.Close()
		deadEnv := maps.Clone(env)
		deadEnv["UNIFI_BROKER_URL"] = strings.Replace(deadURL, "http://", "https://", 1)
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), nil, mapEnv(deadEnv), &stdout, &stderr, nil)
		if code != 1 || !strings.Contains(stderr.String(), unifi.CodeBrokerUnavailable) {
			t.Fatalf("code=%d stderr=%q, want 1 and %s", code, stderr.String(), unifi.CodeBrokerUnavailable)
		}
	})

	t.Run("daemon mode exits 0 on canceled context", func(t *testing.T) {
		mu.Lock()
		readyIDs = nil
		mu.Unlock()
		dEnv := maps.Clone(env)
		dEnv["UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS"] = "1"
		ctx, cancel := context.WithCancel(context.Background())
		var stdout, stderr bytes.Buffer
		var notifies []string
		code := run(ctx, nil, mapEnv(dEnv), &stdout, &stderr, func(state string) bool {
			notifies = append(notifies, state)
			if state == "WATCHDOG=1" {
				cancel()
			}
			return true
		})
		if code != 0 {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
		if len(notifies) == 0 || notifies[0] != "READY=1" || notifies[len(notifies)-1] != "STOPPING=1" {
			t.Fatalf("notifies = %v", notifies)
		}
	})
}

func TestExecutorCheckAndDoctor(t *testing.T) {
	fx := buildFixtures(t)
	env := baseValidEnv(fx)

	t.Run("check valid exits 0 offline", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"--check"}, mapEnv(env), &stdout, &stderr, nil)
		if code != 0 || stdout.String() != "ok\n" || stderr.Len() != 0 {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})

	t.Run("check invalid exits 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"--check"}, mapEnv(nil), &stdout, &stderr, nil)
		if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), unifi.CodeExecutorConfig) {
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
				writeFile(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

				pinEnv := maps.Clone(env)
				pinEnv["UNIFI_NETWORK_PINNED_CERT_FILE"] = certPath
				var stdout, stderr bytes.Buffer
				code := run(context.Background(), []string{"--check"}, mapEnv(pinEnv), &stdout, &stderr, nil)
				if code != 2 || stdout.Len() != 0 || !strings.HasPrefix(stderr.String(), unifi.CodeTLSFailed+": UNIFI_NETWORK_PINNED_CERT_FILE:") {
					t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
				}
			})
		}
	})

	t.Run("incompatible subcommand and flag combinations exit 2", func(t *testing.T) {
		for _, args := range [][]string{
			{"--check", "doctor"},
			{"doctor", "--check"},
			{"--check", "--version"},
		} {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), args, mapEnv(env), &stdout, &stderr, nil)
			if code != 2 || stdout.Len() != 0 {
				t.Fatalf("args=%v code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
			}
		}
	})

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

	t.Run("doctor end-to-end ok and broker 400 diagnostic", func(t *testing.T) {
		ctrlSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-API-Key") != fx.writeKeyVal {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/info":
				_, _ = w.Write([]byte(`{"applicationVersion":"10.0.1"}`))
			case "/v1/sites":
				_, _ = w.Write([]byte(`{"data":[{"id":"` + mainTestSite + `","name":"Default"}],"totalCount":1}`))
			case "/v1/sites/" + mainTestSite + "/firewall/zones":
				_, _ = w.Write([]byte(`{"data":[{"id":"` + mainTestSrc + `","name":"Internal"},{"id":"` + mainTestDst + `","name":"IoT"}],"totalCount":2}`))
			default:
				http.NotFound(w, r)
			}
		}))
		ctrlSrv.TLS = fx.pinServerTLS
		ctrlSrv.StartTLS()
		defer ctrlSrv.Close()

		var brokerStatus = http.StatusOK
		brkSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/unifi/work" {
				if brokerStatus != http.StatusOK {
					http.Error(w, "bad caps", brokerStatus)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"request_ids":[],"recover_ids":[]}`))
				return
			}
			http.NotFound(w, r)
		}))
		brkSrv.TLS = fx.serverTLS
		brkSrv.StartTLS()
		defer brkSrv.Close()

		liveEnv := maps.Clone(env)
		liveEnv["UNIFI_NETWORK_URL"] = ctrlSrv.URL
		liveEnv["UNIFI_BROKER_URL"] = brkSrv.URL

		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"doctor"}, mapEnv(liveEnv), &stdout, &stderr, nil); code != 0 {
			t.Fatalf("doctor ok code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "ok: broker_mtls:") || !strings.Contains(stdout.String(), "ok: scope_uuids:") {
			t.Fatalf("unexpected doctor stdout: %q", stdout.String())
		}

		brokerStatus = http.StatusBadRequest
		stdout.Reset()
		stderr.Reset()
		if code := run(context.Background(), []string{"doctor"}, mapEnv(liveEnv), &stdout, &stderr, nil); code != 1 {
			t.Fatalf("doctor 400 code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "privilege-broker < 0.12.0") || !strings.Contains(stdout.String(), "policy_batch") {
			t.Fatalf("missing policy_batch upgrade hint: %q", stdout.String())
		}
	})

	t.Run("help lists check and doctor", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"--help"}, mapEnv(nil), &stdout, &stderr, nil); code != 0 {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
		for _, want := range []string{"--check", "doctor"} {
			if !strings.Contains(stdout.String(), want) {
				t.Fatalf("help missing %q: %q", want, stdout.String())
			}
		}
	})
}
