package cli_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/cli"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

func buildChainTLSServer(t *testing.T, cn string, dnsNames []string, notBefore, notAfter time.Time) (*httptest.Server, *x509.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-root-ca"},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("leaf cert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"applicationVersion":"10.0.1"}`))
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafKey,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, leafCert
}

func TestRunPinCertWritesLeafAndMatchesUnifiClient(t *testing.T) {
	now := time.Now().UTC()
	srv, leaf := buildChainTLSServer(t, "controller.example.test", []string{"controller.example.test"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	outPath := filepath.Join(t.TempDir(), "controller.pem")

	var stdout, stderr bytes.Buffer
	code := cli.RunPinCert(t.Context(), cli.PinCertOptions{
		Args:   []string{"--url", srv.URL + "/proxy/network/integration", "--out", outPath, "--yes"},
		Stdout: &stdout,
		Stderr: &stderr,
		IsTTY:  func() bool { return false },
		Now:    func() time.Time { return now },
	})
	if code != 0 {
		t.Fatalf("code=%d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read pinned cert: %v", err)
	}
	fi, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat pinned cert: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %o, want 0644", fi.Mode().Perm())
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		t.Fatalf("expected exactly one CERTIFICATE PEM block, got rest=%q", string(rest))
	}
	if !bytes.Equal(block.Bytes, leaf.Raw) {
		t.Fatalf("pinned DER does not match server leaf certificate")
	}

	errText := stderr.String()
	for _, want := range []string{"Subject:", "Issuer:", "DNS SANs: controller.example.test", "IP SANs: 127.0.0.1", "NotBefore:", "NotAfter:", "SHA-256: " + cli.CertSHA256Fingerprint(leaf)} {
		if !strings.Contains(errText, want) {
			t.Fatalf("stderr missing %q: %q", want, errText)
		}
	}

	// Verify exact DER round-trip matches unifi.NewClient leaf pinning.
	cfg, err := unifi.NewConfig(srv.URL, "synthetic-key", string(raw), 5, "UNIFI_NETWORK_API_KEY")
	if err != nil {
		t.Fatalf("unifi.NewConfig: %v", err)
	}
	client, err := unifi.NewClient(cfg)
	if err != nil {
		t.Fatalf("unifi.NewClient: %v", err)
	}
	defer client.CloseIdleConnections()
	info, err := client.Get(t.Context(), "/v1/info", nil)
	if err != nil || info["applicationVersion"] != "10.0.1" {
		t.Fatalf("pinned unifi client GET failed: info=%v err=%v", info, err)
	}
}

func TestRunPinCertPromptAndRefusals(t *testing.T) {
	now := time.Now().UTC()
	srv, _ := buildChainTLSServer(t, "bad\x1b[31mcn", []string{"ctrl\n.example.test"}, now.Add(-time.Hour), now.Add(24*time.Hour))

	t.Run("non-tty without yes exits 2", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "out.pem")
		var stdout, stderr bytes.Buffer
		code := cli.RunPinCert(t.Context(), cli.PinCertOptions{
			Args:   []string{"--url", srv.URL, "--out", outPath},
			Stdout: &stdout,
			Stderr: &stderr,
			IsTTY:  func() bool { return false },
		})
		if code != 2 || !strings.Contains(stderr.String(), "--yes is required") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
		if _, err := os.Stat(outPath); !os.IsNotExist(err) {
			t.Fatalf("file should not exist")
		}
	})

	t.Run("prompt abort on n exits 1", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "out.pem")
		var stdout, stderr bytes.Buffer
		code := cli.RunPinCert(t.Context(), cli.PinCertOptions{
			Args:   []string{"--url", srv.URL, "--out", outPath},
			Stdin:  strings.NewReader("n\n"),
			Stdout: &stdout,
			Stderr: &stderr,
			IsTTY:  func() bool { return true },
			Now:    func() time.Time { return now },
		})
		if code != 1 || !strings.Contains(stderr.String(), "aborted") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
		if strings.Contains(stderr.String(), "\x1b") || strings.Contains(stderr.String(), "ctrl\n") {
			t.Fatalf("control chars were not sanitized: %q", stderr.String())
		}
		if _, err := os.Stat(outPath); !os.IsNotExist(err) {
			t.Fatalf("file should not exist")
		}
	})

	t.Run("prompt confirm on y writes file", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "out.pem")
		var stdout, stderr bytes.Buffer
		code := cli.RunPinCert(t.Context(), cli.PinCertOptions{
			Args:   []string{"--url", srv.URL, "--out", outPath},
			Stdin:  strings.NewReader("y\n"),
			Stdout: &stdout,
			Stderr: &stderr,
			IsTTY:  func() bool { return true },
			Now:    func() time.Time { return now },
		})
		if code != 0 {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
		if _, err := os.Stat(outPath); err != nil {
			t.Fatalf("expected file to exist: %v", err)
		}
	})

	t.Run("invalid flags and urls exit 2", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "out.pem")
		cases := [][]string{
			{"--out", outPath, "--yes"},
			{"--url", "http://controller.example.test", "--out", outPath, "--yes"},
			{"--url", "https://user:pass@controller.example.test", "--out", outPath, "--yes"},
			{"--url", "https://controller.example.test?a=1", "--out", outPath, "--yes"},
			{"--url", "https://controller.example.test#frag", "--out", outPath, "--yes"},
			{"--url", "https://controller.example.test:99999", "--out", outPath, "--yes"},
			{"--url", srv.URL, "--yes"},
			{"--url", srv.URL, "--out", outPath, "--timeout", "0", "--yes"},
			{"--url", srv.URL, "--out", outPath, "--timeout", "61", "--yes"},
			{"--url", srv.URL, "--out", outPath, "--yes", "extra"},
		}
		for _, args := range cases {
			var stdout, stderr bytes.Buffer
			if code := cli.RunPinCert(t.Context(), cli.PinCertOptions{Args: args, Stdout: &stdout, Stderr: &stderr}); code != 2 {
				t.Fatalf("args=%v code=%d, want 2 stderr=%q", args, code, stderr.String())
			}
		}
	})

	t.Run("expired self-signed cert extracts leaf and warns", func(t *testing.T) {
		expiredSrv, expiredLeaf := buildChainTLSServer(t, "expired.example.test", []string{"expired.example.test"}, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
		outPath := filepath.Join(t.TempDir(), "expired.pem")
		var stdout, stderr bytes.Buffer
		code := cli.RunPinCert(t.Context(), cli.PinCertOptions{
			Args:   []string{"--url", expiredSrv.URL, "--out", outPath, "--yes"},
			Stdout: &stdout,
			Stderr: &stderr,
			IsTTY:  func() bool { return false },
			Now:    func() time.Time { return now },
		})
		if code != 0 {
			t.Fatalf("code=%d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
		}
		if !strings.Contains(stderr.String(), "WARNING: certificate is already expired") {
			t.Fatalf("stderr missing expiry warning: %q", stderr.String())
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read expired cert: %v", err)
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" || !bytes.Equal(block.Bytes, expiredLeaf.Raw) {
			t.Fatalf("pinned expired DER did not match leaf certificate")
		}
	})

	t.Run("non-tls server fails closed", func(t *testing.T) {
		plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("plain http"))
		}))
		t.Cleanup(plainSrv.Close)
		httpsURL := "https://" + strings.TrimPrefix(plainSrv.URL, "http://")
		outPath := filepath.Join(t.TempDir(), "plain.pem")
		var stdout, stderr bytes.Buffer
		code := cli.RunPinCert(t.Context(), cli.PinCertOptions{
			Args:   []string{"--url", httpsURL, "--out", outPath, "--yes"},
			Stdout: &stdout,
			Stderr: &stderr,
			IsTTY:  func() bool { return false },
		})
		if code != 1 || !strings.Contains(stderr.String(), "pin-cert: TLS connection failed") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
		if _, err := os.Stat(outPath); !os.IsNotExist(err) {
			t.Fatalf("file should not exist")
		}
	})

	t.Run("help exits 0", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := cli.RunPinCert(t.Context(), cli.PinCertOptions{Args: []string{"--help"}, Stdout: &stdout, Stderr: &stderr}); code != 0 || !strings.Contains(stdout.String(), "Usage:") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})
}

func TestIsTTYFileRejectsDevNullAndRegularFile(t *testing.T) {
	if cli.IsTTYFile(nil) {
		t.Fatal("nil file must not be treated as a TTY")
	}

	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	t.Cleanup(func() { _ = devNull.Close() })
	if cli.IsTTYFile(devNull) {
		t.Fatalf("%s must not be treated as a TTY", os.DevNull)
	}

	regFile, err := os.CreateTemp(t.TempDir(), "not-a-tty-*")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	t.Cleanup(func() { _ = regFile.Close() })
	if cli.IsTTYFile(regFile) {
		t.Fatal("regular file must not be treated as a TTY")
	}
}
