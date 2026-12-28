package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultPinTimeoutSeconds = 10
	maxPinTimeoutSeconds     = 60
	maxPromptReplyBytes      = 256
)

// PinCertOptions configures RunPinCert for in-process testing and CLI execution.
type PinCertOptions struct {
	Args   []string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	IsTTY  func() bool
	Now    func() time.Time
}

type pinCertFlags struct {
	rawURL     string
	outPath    string
	yes        bool
	timeoutSec int
}

// RunPinCert implements `unifi-agent-mcp pin-cert`.
// It fetches strictly the server leaf certificate via explicit interactive TOFU,
// displays its identity and SHA-256 fingerprint on stderr, and writes a single
// CERTIFICATE PEM block atomically.
func RunPinCert(ctx context.Context, opts PinCertOptions) int {
	flags, helpText, showHelp, err := parsePinCertFlags(opts.Args)
	if err != nil {
		_, _ = fmt.Fprintf(opts.Stderr, "pin-cert: %s\n", err.Error())
		return 2
	}
	if showHelp {
		if _, werr := io.WriteString(opts.Stdout, helpText); werr != nil {
			return 1
		}
		return 0
	}

	targetAddr, serverName, err := parsePinURL(flags.rawURL)
	if err != nil {
		_, _ = fmt.Fprintf(opts.Stderr, "pin-cert: %s\n", err.Error())
		return 2
	}
	if flags.outPath == "" {
		_, _ = fmt.Fprintln(opts.Stderr, "pin-cert: --out is required")
		return 2
	}
	if flags.timeoutSec < 1 || flags.timeoutSec > maxPinTimeoutSeconds {
		_, _ = fmt.Fprintf(opts.Stderr, "pin-cert: --timeout must be an integer from 1 to %d\n", maxPinTimeoutSeconds)
		return 2
	}
	if !flags.yes {
		isTTY := opts.IsTTY
		if isTTY == nil {
			isTTY = stdinIsTTY
		}
		if !isTTY() {
			_, _ = fmt.Fprintln(opts.Stderr, "pin-cert: --yes is required when stdin is not a terminal")
			return 2
		}
	}

	timeout := time.Duration(flags.timeoutSec) * time.Second
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Keep standard TLS verification enabled so no unverified TLS session completes.
	// For self-signed or untrusted controller certificates, crypto/tls aborts the
	// handshake and exposes UnverifiedCertificates via *tls.CertificateVerificationError
	// so the operator can inspect the leaf fingerprint before pinning.
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if serverName != "" {
		tlsCfg.ServerName = serverName
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    tlsCfg,
	}
	var leaf *x509.Certificate
	conn, err := dialer.DialContext(dialCtx, "tcp", targetAddr)
	if err != nil {
		verr, ok := errors.AsType[*tls.CertificateVerificationError](err)
		if !ok || len(verr.UnverifiedCertificates) == 0 || verr.UnverifiedCertificates[0] == nil {
			_, _ = fmt.Fprintln(opts.Stderr, "pin-cert: TLS connection failed")
			return 1
		}
		leaf = verr.UnverifiedCertificates[0]
	} else {
		// Read-only TLS connection; close errors do not affect the already-received certificate.
		defer func() { _ = conn.Close() }()

		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			_, _ = fmt.Fprintln(opts.Stderr, "pin-cert: unexpected connection type")
			return 1
		}
		peers := tlsConn.ConnectionState().PeerCertificates
		if len(peers) == 0 || peers[0] == nil {
			_, _ = fmt.Fprintln(opts.Stderr, "pin-cert: server presented no leaf certificate")
			return 1
		}
		leaf = peers[0]
	}

	if _, err := io.WriteString(opts.Stderr, FormatCertSummary(leaf)); err != nil {
		return 1
	}
	now := resolveNow(opts.Now)()
	if now.Before(leaf.NotBefore) {
		_, _ = fmt.Fprintln(opts.Stderr, "WARNING: certificate is not yet valid")
	} else if !now.Before(leaf.NotAfter) {
		_, _ = fmt.Fprintln(opts.Stderr, "WARNING: certificate is already expired")
	}

	if !flags.yes {
		_, _ = fmt.Fprintf(opts.Stderr, "Write pinned leaf certificate to %s? [y/N]: ", SanitizeText(flags.outPath, maxSanitizedLen))
		if !confirmYes(opts.Stdin) {
			_, _ = fmt.Fprintln(opts.Stderr, "aborted")
			return 1
		}
	}

	// Write strictly the single leaf certificate, never an intermediate or root chain.
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	if err := WriteFileAtomic(flags.outPath, pemBytes, 0o644); err != nil {
		_, _ = fmt.Fprintf(opts.Stderr, "pin-cert: %s\n", err.Error())
		return 1
	}
	if _, err := fmt.Fprintf(opts.Stdout, "wrote pinned leaf certificate to %s\n", flags.outPath); err != nil {
		return 1
	}
	return 0
}

// FormatCertSummary formats the leaf certificate identity, validity, and SHA-256 fingerprint.
func FormatCertSummary(cert *x509.Certificate) string {
	dnsNames := "none"
	if len(cert.DNSNames) > 0 {
		safe := make([]string, len(cert.DNSNames))
		for i, name := range cert.DNSNames {
			safe[i] = SanitizeText(name, maxSanitizedLen)
		}
		dnsNames = strings.Join(safe, ", ")
	}
	ipSANs := "none"
	if len(cert.IPAddresses) > 0 {
		ips := make([]string, len(cert.IPAddresses))
		for i, ip := range cert.IPAddresses {
			ips[i] = ip.String()
		}
		ipSANs = strings.Join(ips, ", ")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Subject: %s\n", SanitizeText(cert.Subject.String(), maxSanitizedLen))
	fmt.Fprintf(&b, "Issuer: %s\n", SanitizeText(cert.Issuer.String(), maxSanitizedLen))
	fmt.Fprintf(&b, "DNS SANs: %s\n", dnsNames)
	fmt.Fprintf(&b, "IP SANs: %s\n", ipSANs)
	fmt.Fprintf(&b, "NotBefore: %s\n", cert.NotBefore.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "NotAfter: %s\n", cert.NotAfter.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "SHA-256: %s\n", CertSHA256Fingerprint(cert))
	return b.String()
}

// CertSHA256Fingerprint returns the uppercase colon-hex SHA-256 fingerprint of cert.Raw.
func CertSHA256Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	var b strings.Builder
	b.Grow(len(sum)*3 - 1)
	for i, byt := range sum {
		if i > 0 {
			b.WriteByte(':')
		}
		fmt.Fprintf(&b, "%02X", byt)
	}
	return b.String()
}

// WriteFileAtomic writes data to a temporary file in the destination directory,
// sets mode, syncs, closes, and atomically renames it into place.
func WriteFileAtomic(targetPath string, data []byte, mode os.FileMode) error {
	clean := strings.TrimSpace(targetPath)
	if clean == "" {
		return errors.New("output path is empty")
	}
	dir := filepath.Dir(clean)
	tmp, err := os.CreateTemp(dir, ".unifi-agent-mcp-*.tmp")
	if err != nil {
		return errors.New("failed to create temporary output file")
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return errors.New("failed to write temporary output file")
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return errors.New("failed to set output file permissions")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return errors.New("failed to sync temporary output file")
	}
	if err := tmp.Close(); err != nil {
		return errors.New("failed to close temporary output file")
	}
	if err := os.Rename(tmpPath, clean); err != nil {
		return errors.New("failed to replace output file")
	}
	committed = true
	return nil
}

// WriteFileExclusive creates a new file atomically without overwriting an existing file or symlink.
func WriteFileExclusive(targetPath string, data []byte, mode os.FileMode) error {
	clean := strings.TrimSpace(targetPath)
	if clean == "" {
		return errors.New("output path is empty")
	}
	f, err := os.OpenFile(clean, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing file %s; remove or back it up first", SanitizeText(clean, maxSanitizedLen))
		}
		return errors.New("failed to create output file")
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(clean)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return errors.New("failed to write output file")
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return errors.New("failed to set output file permissions")
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return errors.New("failed to sync output file")
	}
	if err := f.Close(); err != nil {
		return errors.New("failed to close output file")
	}
	committed = true
	return nil
}

func parsePinCertFlags(args []string) (pinCertFlags, string, bool, error) {
	fs := flag.NewFlagSet("unifi-agent-mcp pin-cert", flag.ContinueOnError)
	var out bytes.Buffer
	fs.SetOutput(&out)
	fs.Usage = func() {
		fmt.Fprintln(&out, "Usage: unifi-agent-mcp pin-cert --url <https-url> --out <path> [--yes] [--timeout <1..60>]")
		fmt.Fprintln(&out, "\nFetch and pin a controller's single leaf TLS certificate via explicit TOFU.")
		fmt.Fprintln(&out, "\nOptions:")
		fs.PrintDefaults()
	}
	var parsed pinCertFlags
	fs.StringVar(&parsed.rawURL, "url", "", "controller HTTPS URL")
	fs.StringVar(&parsed.outPath, "out", "", "destination PEM file path")
	fs.BoolVar(&parsed.yes, "yes", false, "write the leaf certificate without prompting (required when stdin is not a terminal)")
	fs.IntVar(&parsed.timeoutSec, "timeout", defaultPinTimeoutSeconds, "TLS connect timeout in seconds (1 to 60)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return pinCertFlags{}, out.String(), true, nil
		}
		return pinCertFlags{}, "", false, errors.New(strings.TrimSpace(out.String()))
	}
	if fs.NArg() > 0 {
		return pinCertFlags{}, "", false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	parsed.rawURL = strings.TrimSpace(parsed.rawURL)
	parsed.outPath = strings.TrimSpace(parsed.outPath)
	return parsed, "", false, nil
}

func parsePinURL(rawURL string) (addr, serverName string, err error) {
	if rawURL == "" {
		return "", "", errors.New("--url is required")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", "", errors.New("--url must be an HTTPS URL without query, fragment, or credentials")
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	} else {
		p, perr := strconv.Atoi(port)
		if perr != nil || p < 1 || p > 65535 {
			return "", "", errors.New("--url must specify a valid port from 1 to 65535")
		}
	}
	host := parsed.Hostname()
	if net.ParseIP(host) == nil {
		serverName = host
	}
	return net.JoinHostPort(host, port), serverName, nil
}

func stdinIsTTY() bool {
	return IsTTYFile(os.Stdin)
}

// IsTTYFile reports whether f is a character device other than os.DevNull.
func IsTTYFile(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	if (fi.Mode() & os.ModeCharDevice) == 0 {
		return false
	}
	if devNullInfo, err := os.Stat(os.DevNull); err == nil && os.SameFile(fi, devNullInfo) {
		return false
	}
	return true
}

func confirmYes(r io.Reader) bool {
	if r == nil {
		return false
	}
	br := bufio.NewReader(io.LimitReader(r, maxPromptReplyBytes))
	line, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	reply := strings.ToLower(strings.TrimSpace(line))
	return reply == "y" || reply == "yes"
}
