package unifi_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

func createTestCert(t *testing.T, notBefore, notAfter time.Time) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "controller.example.test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// Intentionally omit IP SANs to verify exact leaf DER pinning works without them.
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return tlsCert, string(certPEM)
}

func newPinnedServer(t *testing.T, cert tls.Certificate, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestNewConfigAndNonLeak(t *testing.T) {
	const secretMarker = "MARKER_API_KEY_VALUE"
	tests := []struct {
		name    string
		url     string
		key     string
		timeout int
		setting string
		wantErr string
	}{
		{
			name:    "valid",
			url:     "https://controller.example.test:8443/proxy/network/integration/",
			key:     secretMarker,
			timeout: 10,
		},
		{
			name:    "missing url",
			url:     "",
			key:     secretMarker,
			timeout: 10,
			wantErr: "UNIFI_API_NOT_CONFIGURED: UNIFI_NETWORK_URL: not set",
		},
		{
			name:    "plain http url",
			url:     "http://controller.example.test",
			key:     secretMarker,
			timeout: 10,
			wantErr: "UNIFI_API_NOT_CONFIGURED: UNIFI_NETWORK_URL: must be an HTTPS origin without query, fragment, or credentials",
		},
		{
			name:    "trailing force query",
			url:     "https://controller.example.test?",
			key:     secretMarker,
			timeout: 10,
			wantErr: "UNIFI_API_NOT_CONFIGURED: UNIFI_NETWORK_URL: must be an HTTPS origin without query, fragment, or credentials",
		},
		{
			name:    "missing key with custom setting",
			url:     "https://controller.example.test",
			key:     "   ",
			timeout: 10,
			setting: "UNIFI_NETWORK_WRITE_KEY",
			wantErr: "UNIFI_API_NOT_CONFIGURED: UNIFI_NETWORK_WRITE_KEY: not set",
		},
		{
			name:    "timeout out of range",
			url:     "https://controller.example.test",
			key:     secretMarker,
			timeout: 61,
			wantErr: "UNIFI_API_NOT_CONFIGURED: UNIFI_NETWORK_TIMEOUT_SECONDS: must be an integer from 1 to 60 seconds",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := unifi.NewConfig(tc.url, tc.key, "", tc.timeout, tc.setting)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), secretMarker) {
					t.Fatalf("err leaked secret marker: %q", err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if strings.HasSuffix(cfg.BaseURL, "/") {
				t.Fatalf("BaseURL %q should trim trailing slash", cfg.BaseURL)
			}
		})
	}
}

func TestTLSPinning(t *testing.T) {
	now := time.Now().UTC()
	validCert, validPEM := createTestCert(t, now.Add(-time.Hour), now.Add(time.Hour))
	_, otherPEM := createTestCert(t, now.Add(-time.Hour), now.Add(time.Hour))
	expiredCert, expiredPEM := createTestCert(t, now.Add(-2*time.Hour), now.Add(-time.Hour))

	srv := newPinnedServer(t, validCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))

	cfg, err := unifi.NewConfig(srv.URL, "test-key", validPEM, 5, "")
	if err != nil {
		t.Fatal(err)
	}
	client, err := unifi.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)

	got, err := client.Get(t.Context(), "/v1/info", nil)
	if err != nil || got["ok"] != true {
		t.Fatalf("pinned GET = (%v, %v), want ok=true", got, err)
	}

	wrongCfg, err := unifi.NewConfig(srv.URL, "test-key", otherPEM, 5, "")
	if err != nil {
		t.Fatal(err)
	}
	wrongClient, err := unifi.NewClient(wrongCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wrongClient.CloseIdleConnections)
	if _, err := wrongClient.Get(t.Context(), "/v1/info", nil); unifi.CodeOf(err) != unifi.CodeTLSFailed {
		t.Fatalf("wrong pin err = %v, want %s", err, unifi.CodeTLSFailed)
	}

	expiredSrv := newPinnedServer(t, expiredCert, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	expiredCfg, err := unifi.NewConfig(expiredSrv.URL, "test-key", expiredPEM, 5, "")
	if err != nil {
		t.Fatal(err)
	}
	expiredClient, err := unifi.NewClient(expiredCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(expiredClient.CloseIdleConnections)
	if _, err := expiredClient.Get(t.Context(), "/v1/info", nil); unifi.CodeOf(err) != unifi.CodeTLSFailed {
		t.Fatalf("expired pin err = %v, want %s", err, unifi.CodeTLSFailed)
	}

	for _, bad := range []struct {
		name string
		pem  string
	}{
		{"whitespace only", "   \n"},
		{"invalid pem", "not-a-pem"},
		{"multi pem", validPEM + otherPEM},
	} {
		t.Run(bad.name, func(t *testing.T) {
			badCfg := unifi.Config{BaseURL: srv.URL, APIKey: "test-key", CertificatePEM: bad.pem, Timeout: 5 * time.Second}
			if _, err := unifi.NewClient(badCfg); unifi.CodeOf(err) != unifi.CodeTLSFailed {
				t.Fatalf("bad pin %s err = %v, want %s", bad.name, err, unifi.CodeTLSFailed)
			}
		})
	}
}

func TestRequestErrorsAndBounds(t *testing.T) {
	now := time.Now().UTC()
	cert, pemData := createTestCert(t, now.Add(-time.Hour), now.Add(time.Hour))
	srv := newPinnedServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/redirect":
			http.Redirect(w, r, "/v1/info", http.StatusFound)
		case "/v1/401":
			w.WriteHeader(http.StatusUnauthorized)
		case "/v1/403":
			w.WriteHeader(http.StatusForbidden)
		case "/v1/404":
			w.WriteHeader(http.StatusNotFound)
		case "/v1/429":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/v1/503":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/v1/oversize":
			_, _ = w.Write([]byte(`{"x":"` + strings.Repeat("a", unifi.MaxResponseBytes) + `"}`))
		case "/v1/badjson":
			_, _ = w.Write([]byte(`{not-json`))
		case "/v1/array":
			_, _ = w.Write([]byte(`[1,2,3]`))
		case "/v1/delete-empty":
			w.WriteHeader(http.StatusNoContent)
		case "/v1/typed-numbers":
			_, _ = w.Write([]byte(`{"index":2147483647,"port":443,"ratio":1.5,"dup":1,"dup":2}`))
		}
	}))
	cfg, err := unifi.NewConfig(srv.URL, "test-key", pemData, 5, "")
	if err != nil {
		t.Fatal(err)
	}
	client, err := unifi.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)

	tests := []struct {
		method   string
		path     string
		wantCode string
	}{
		{http.MethodGet, "/api/v1/info", unifi.CodeAPIUnsupported},
		{http.MethodGet, "/v1/../secret", unifi.CodeAPIUnsupported},
		{http.MethodGet, "/v1/%2e%2e/secret", unifi.CodeAPIUnsupported},
		{http.MethodGet, "/v1/%2E%2E/secret", unifi.CodeAPIUnsupported},
		{http.MethodGet, "/v1/sites/%2f..", unifi.CodeAPIUnsupported},
		{http.MethodGet, "/v1/sites/%2fsecret", unifi.CodeAPIUnsupported},
		{http.MethodGet, "/v1/sites/%5c..", unifi.CodeAPIUnsupported},
		{http.MethodGet, "/v1/sites/%5csecret", unifi.CodeAPIUnsupported},
		{http.MethodGet, "/v1/sites/%zz", unifi.CodeAPIUnsupported},
		{http.MethodGet, "/v1/sites?x=1", unifi.CodeAPIUnsupported},
		{http.MethodGet, "/v1/sites#frag", unifi.CodeAPIUnsupported},
		{http.MethodGet, `/v1/sites\secret`, unifi.CodeAPIUnsupported},
		{http.MethodGet, "/v1/redirect", unifi.CodeUpstreamUnavailable},
		{http.MethodGet, "/v1/401", unifi.CodeAuthFailed},
		{http.MethodGet, "/v1/403", unifi.CodeAuthFailed},
		{http.MethodGet, "/v1/404", unifi.CodeAPIUnsupported},
		{http.MethodGet, "/v1/429", unifi.CodeRateLimited},
		{http.MethodGet, "/v1/503", unifi.CodeUpstreamUnavailable},
		{http.MethodGet, "/v1/oversize", unifi.CodeResponseInvalid},
		{http.MethodGet, "/v1/badjson", unifi.CodeResponseInvalid},
		{http.MethodGet, "/v1/array", unifi.CodeResponseInvalid},
		{http.MethodDelete, "/v1/delete-empty", ""},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			got, err := client.Request(t.Context(), tc.method, tc.path, nil, nil)
			if tc.wantCode != "" {
				if unifi.CodeOf(err) != tc.wantCode {
					t.Fatalf("err = %v, want code %s", err, tc.wantCode)
				}
				return
			}
			if err != nil || len(got) != 0 {
				t.Fatalf("got (%v, %v), want empty map", got, err)
			}
		})
	}

	nums, err := client.Get(t.Context(), "/v1/typed-numbers", nil)
	if err != nil {
		t.Fatalf("typed-numbers GET failed: %v", err)
	}
	if nums["index"] != int64(2147483647) || nums["port"] != int64(443) || nums["ratio"] != float64(1.5) || nums["dup"] != int64(2) {
		t.Fatalf("unexpected decoded types/values: index=%T(%v) port=%T(%v) ratio=%T(%v) dup=%T(%v)",
			nums["index"], nums["index"], nums["port"], nums["port"], nums["ratio"], nums["ratio"], nums["dup"], nums["dup"])
	}
}

func TestGetAllPaginationAndFilterFallback(t *testing.T) {
	now := time.Now().UTC()
	cert, pemData := createTestCert(t, now.Add(-time.Hour), now.Add(time.Hour))
	var filterCalls atomic.Int32
	srv := newPinnedServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sites/s1/items":
			offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
			total := unifi.MaxItemsPerFamily + 5
			count := min(unifi.PageLimit, total-offset)
			var b strings.Builder
			b.WriteString(`{"totalCount":`)
			b.WriteString(strconv.Itoa(total))
			b.WriteString(`,"data":[`)
			for i := range count {
				if i > 0 {
					b.WriteByte(',')
				}
				fmt.Fprintf(&b, `{"id":"item-%d"}`, offset+i)
			}
			b.WriteString(`]}`)
			_, _ = w.Write([]byte(b.String()))
		case "/v1/sites/s1/filtered":
			if r.URL.Query().Get("filter") != "" {
				filterCalls.Add(1)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"totalCount":1,"data":[{"id":"fallback"}]}`))
		case "/v1/sites/s1/short":
			if r.URL.Query().Get("offset") == "0" {
				_, _ = w.Write([]byte(`{"totalCount":5,"data":[{"id":"a"},{"id":"b"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"totalCount":5,"data":[]}`))
		case "/v1/sites/s1/authfail":
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	cfg, err := unifi.NewConfig(srv.URL, "test-key", pemData, 5, "")
	if err != nil {
		t.Fatal(err)
	}
	client, err := unifi.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)

	extra := url.Values{"k": {"v"}}
	page, err := client.GetAll(t.Context(), "/v1/sites/s1/items", extra)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != unifi.MaxItemsPerFamily || !page.Truncated || page.Total != unifi.MaxItemsPerFamily+5 {
		t.Fatalf("unexpected page result: len=%d total=%d truncated=%v", len(page.Items), page.Total, page.Truncated)
	}
	if extra.Get("offset") != "" || extra.Get("limit") != "" {
		t.Fatalf("GetAll mutated caller query: %v", extra)
	}

	filtered, err := client.GetAllFiltered(t.Context(), "/v1/sites/s1/filtered", "zone.eq('abc')")
	if err != nil || len(filtered.Items) != 1 || filtered.Items[0]["id"] != "fallback" || filterCalls.Load() != 1 {
		t.Fatalf("GetAllFiltered = (%v, %v, calls=%d)", filtered, err, filterCalls.Load())
	}

	if _, err := client.GetAllFiltered(t.Context(), "/v1/sites/s1/authfail", "zone.eq('abc')"); unifi.CodeOf(err) != unifi.CodeAuthFailed {
		t.Fatalf("expected 401 without fallback, got %v", err)
	}

	short, err := client.GetAll(t.Context(), "/v1/sites/s1/short", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(short.Items) != 2 || short.Total != 5 || !short.Truncated {
		t.Fatalf("short page = len=%d total=%d truncated=%v, want len=2 total=5 truncated=true", len(short.Items), short.Total, short.Truncated)
	}
}

func TestFetchConcurrentOrderDegradeAndCancel(t *testing.T) {
	ids := []string{"a", "missing", "b", "c"}
	vals, present, err := unifi.FetchConcurrent(t.Context(), ids, 99, func(_ context.Context, id string) (string, error) {
		if id == "missing" {
			return "", unifi.NewError(unifi.CodeAPIUnsupported, "not found")
		}
		return "val-" + id, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if vals[0] != "val-a" || present[0] != true || present[1] != false || vals[2] != "val-b" || vals[3] != "val-c" {
		t.Fatalf("unexpected results: vals=%v present=%v", vals, present)
	}

	if _, _, err := unifi.FetchConcurrent(t.Context(), ids, 2, func(_ context.Context, id string) (string, error) {
		if id == "a" {
			return "", unifi.NewError(unifi.CodeAuthFailed, "denied")
		}
		return id, nil
	}); unifi.CodeOf(err) != unifi.CodeAuthFailed {
		t.Fatalf("expected %s, got %v", unifi.CodeAuthFailed, err)
	}

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := unifi.FetchConcurrent(canceledCtx, ids, 2, func(_ context.Context, id string) (string, error) {
		t.Fatalf("fetch should not run for canceled context (id=%s)", id)
		return id, nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestFetchConcurrentRecoversWorkerPanicAndCancelsSiblings(t *testing.T) {
	started := make(chan struct{})
	siblingCanceled := make(chan struct{}, 1)
	ids := []string{"boom", "sibling", "queued-1", "queued-2"}
	_, _, err := unifi.FetchConcurrent(t.Context(), ids, 2, func(ctx context.Context, id string) (string, error) {
		switch id {
		case "boom":
			<-started
			panic("synthetic-worker-boom")
		case "sibling":
			close(started)
			<-ctx.Done()
			siblingCanceled <- struct{}{}
			return "", ctx.Err()
		default:
			return "val-" + id, nil
		}
	})
	panicErr, ok := errors.AsType[*unifi.WorkerPanicError](err)
	if !ok {
		t.Fatalf("err = %T(%v), want *unifi.WorkerPanicError", err, err)
	}
	if unifi.CodeOf(err) != unifi.CodeUpstreamUnavailable {
		t.Fatalf("CodeOf(err) = %q, want %q", unifi.CodeOf(err), unifi.CodeUpstreamUnavailable)
	}
	if panicErr.Cause != "synthetic-worker-boom" || len(panicErr.Stack) == 0 {
		t.Fatalf("unexpected WorkerPanicError: cause=%v stackLen=%d", panicErr.Cause, len(panicErr.Stack))
	}
	select {
	case <-siblingCanceled:
	default:
		t.Fatal("sibling worker was not canceled after panic")
	}
}
