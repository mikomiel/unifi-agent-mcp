package broker_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json/v2"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

type mTLSFixture struct {
	caFile     string
	caPool     *x509.CertPool
	serverCert tls.Certificate
	clientFile string
	clientKey  string
	clientCert tls.Certificate
}

func newMTLSFixture(t *testing.T) mTLSFixture {
	t.Helper()
	now := time.Now().UTC()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "broker-ca.example.test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	issue := func(serial int64, cn string, eku x509.ExtKeyUsage, ips []net.IP, dns []string) (tls.Certificate, []byte, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			IPAddresses:  ips,
			DNSNames:     dns,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		tc, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return tc, certPEM, keyPEM
	}

	serverCert, _, _ := issue(2, "127.0.0.1", x509.ExtKeyUsageServerAuth, []net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"})
	clientCert, clientPEM, clientKeyPEM := issue(3, "client.example.test", x509.ExtKeyUsageClientAuth, nil, nil)
	clientFile := filepath.Join(dir, "client.pem")
	clientKeyFile := filepath.Join(dir, "client.key")
	if err := os.WriteFile(clientFile, clientPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientKeyFile, clientKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return mTLSFixture{
		caFile:     caFile,
		caPool:     pool,
		serverCert: serverCert,
		clientFile: clientFile,
		clientKey:  clientKeyFile,
		clientCert: clientCert,
	}
}

func newMTLSServer(t *testing.T, f mTLSFixture, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{f.serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    f.caPool,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func mapEnv(m map[string]string) runtime.Env {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestConfigFromEnvNonLeak(t *testing.T) {
	f := newMTLSFixture(t)
	const marker = "MARKER_BROKER_SECRET"
	badURL := "http://broker.example.test/" + marker

	tests := []struct {
		name        string
		env         map[string]string
		wantSetting string
	}{
		{"missing url", map[string]string{}, "UNIFI_BROKER_URL"},
		{"bad scheme and path", map[string]string{"UNIFI_BROKER_URL": badURL}, "UNIFI_BROKER_URL"},
		{"force query", map[string]string{"UNIFI_BROKER_URL": "https://broker.example.test?"}, "UNIFI_BROKER_URL"},
		{"missing cert", map[string]string{"UNIFI_BROKER_URL": "https://broker.example.test"}, "UNIFI_BROKER_CLIENT_CERT_FILE"},
		{"missing key", map[string]string{"UNIFI_BROKER_URL": "https://broker.example.test", "UNIFI_BROKER_CLIENT_CERT_FILE": f.clientFile}, "UNIFI_BROKER_CLIENT_KEY_FILE"},
		{"unreadable cert", map[string]string{"UNIFI_BROKER_URL": "https://broker.example.test", "UNIFI_BROKER_CLIENT_CERT_FILE": "/nonexistent/" + marker, "UNIFI_BROKER_CLIENT_KEY_FILE": f.clientKey}, "UNIFI_BROKER_CLIENT_CERT_FILE"},
		{"unreadable ca", map[string]string{"UNIFI_BROKER_URL": "https://broker.example.test", "UNIFI_BROKER_CLIENT_CERT_FILE": f.clientFile, "UNIFI_BROKER_CLIENT_KEY_FILE": f.clientKey, "UNIFI_BROKER_CA_FILE": "/nonexistent/" + marker}, "UNIFI_BROKER_CA_FILE"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := broker.ConfigFromEnv(mapEnv(tc.env))
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			wantPrefix := unifi.CodeBrokerConfig + ": " + tc.wantSetting + ": "
			if !strings.HasPrefix(err.Error(), wantPrefix) {
				t.Fatalf("err = %q, want prefix %q", err.Error(), wantPrefix)
			}
			if strings.Contains(err.Error(), marker) {
				t.Fatalf("err %q leaked marker %q", err.Error(), marker)
			}
		})
	}

	cfg, err := broker.ConfigFromEnv(mapEnv(map[string]string{
		"UNIFI_BROKER_URL":              "https://broker.example.test/",
		"UNIFI_BROKER_CLIENT_CERT_FILE": f.clientFile,
		"UNIFI_BROKER_CLIENT_KEY_FILE":  f.clientKey,
		"UNIFI_BROKER_CA_FILE":          f.caFile,
	}))
	if err != nil {
		t.Fatalf("valid ConfigFromEnv failed: %v", err)
	}
	if cfg.BaseURL != "https://broker.example.test" {
		t.Fatalf("BaseURL = %q, want trimmed origin", cfg.BaseURL)
	}
}

func TestBrokerClientMTLSWireVerifyAndErrors(t *testing.T) {
	f := newMTLSFixture(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Now().UTC().Truncate(time.Second)
	const secret429 = "MARKER_RATE_LIMIT_BODY"
	proposal := map[string]any{
		"operation": "create",
		"target": map[string]any{
			"site_id":          "11111111-1111-4111-8111-111111111111",
			"source_zone":      "22222222-2222-4222-8222-222222222222",
			"destination_zone": "33333333-3333-4333-8333-333333333333",
		},
		"policy_id": nil,
		"before":    nil,
		"after": map[string]any{
			"name": "Rule",
			"items": []any{
				map[string]any{"type": "PORT_NUMBER", "value": 443},
			},
			"applicationIds": []any{101},
		},
		"order": map[string]any{
			"beforeSystemDefined": []any{},
			"afterSystemDefined":  []any{},
		},
		"reason": "Create synthetic rule",
	}

	var listStatus int
	var badRecovery bool
	srv := newMTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caps := r.Header.Values(broker.CapabilitiesHeader)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == broker.Prefix:
			if len(caps) != 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"request_id":"` + testReqID + `","status":"pending","approval_url":"https://broker.example.test/v1/unifi/requests/` + testReqID + `/approval"}`))
		case r.Method == http.MethodGet && r.URL.Path == broker.Prefix+"/"+testReqID:
			if len(caps) != 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"request_id":"` + testReqID + `","status":"approved","execution_state":"succeeded","result":{"state":"succeeded","code":"UNIFI_VERIFIED","observed_policy_id":"` + testReqID + `"}}`))
		case r.Method == http.MethodGet && r.URL.Path == broker.Prefix:
			if len(caps) != 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if listStatus != 0 {
				w.WriteHeader(listStatus)
				return
			}
			_, _ = w.Write([]byte(`{"requests":[{"request_id":"` + testReqID + `","operation":"create","status":"pending","execution_state":null,"created_at":"2026-12-25T16:00:00Z","expires_at":"2026-12-25T16:05:00Z","secret_ignored":"drop-me"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/unifi/work":
			if len(caps) != 1 || caps[0] != broker.ExecutorCapabilities {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"request_ids":["` + testReqID + `"],"recover_ids":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == broker.Prefix+"/"+testReqID+"/claim":
			if len(caps) != 1 || caps[0] != broker.ExecutorCapabilities {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			claim := signClaim(t, priv, testReqID, "exec-1", proposal, fixedNow.Unix()-5, fixedNow.Unix()+60, false)
			b, _ := json.Marshal(claim)
			_, _ = w.Write(b)
		case r.Method == http.MethodGet && r.URL.Path == broker.Prefix+"/"+testReqID+"/recovery":
			if len(caps) != 1 || caps[0] != broker.ExecutorCapabilities {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if badRecovery {
				_, _ = w.Write([]byte(`{"proposal":{"operation":"unadopt_device"}}`))
				return
			}
			b, _ := json.Marshal(map[string]any{"proposal": proposal})
			_, _ = w.Write(b)
		case r.Method == http.MethodPost && r.URL.Path == broker.Prefix+"/"+testReqID+"/result":
			if len(caps) != 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == "/v1/unifi/requests/11111111-1111-4111-8111-111111111111":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(secret429))
		case r.URL.Path == "/v1/unifi/requests/22222222-2222-4222-8222-222222222222":
			http.Redirect(w, r, "/other", http.StatusFound)
		case r.URL.Path == "/v1/unifi/requests/33333333-3333-4333-8333-333333333333":
			_, _ = w.Write([]byte(`{"x":"` + strings.Repeat("a", broker.MaxResponseBytes) + `"}`))
		}
	}))

	client, err := broker.NewClient(broker.Config{
		BaseURL:    srv.URL,
		ClientCert: f.clientCert,
		RootCAs:    f.caPool,
		Timeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)

	sub, err := client.Submit(t.Context(), proposal)
	if err != nil || sub.RequestID != testReqID || sub.Status != "pending" {
		t.Fatalf("Submit = (%+v, %v)", sub, err)
	}
	oversize := map[string]any{"pad": strings.Repeat("x", broker.MaxProposalBytes)}
	if _, err := client.Submit(t.Context(), oversize); unifi.CodeOf(err) != unifi.CodeInputInvalid {
		t.Fatalf("oversize Submit err = %v, want %s", err, unifi.CodeInputInvalid)
	}

	st, err := client.Status(t.Context(), testReqID)
	if err != nil || st.RequestID != testReqID || st.Result == nil || *st.Result.Code != unifi.CodeVerified {
		t.Fatalf("Status = (%+v, %v)", st, err)
	}

	summaries, err := client.ListRequests(t.Context(), "pending", 0)
	if err != nil || len(summaries) != 1 || summaries[0].RequestID != testReqID {
		t.Fatalf("ListRequests = (%+v, %v)", summaries, err)
	}
	for _, code := range []int{http.StatusNotFound, http.StatusMethodNotAllowed} {
		listStatus = code
		if _, err := client.ListRequests(t.Context(), "", 10); unifi.CodeOf(err) != unifi.CodeBrokerUnsupported {
			t.Fatalf("ListRequests HTTP %d err = %v, want %s", code, err, unifi.CodeBrokerUnsupported)
		}
	}
	if _, err := client.ListRequests(t.Context(), "bogus", 10); unifi.CodeOf(err) != unifi.CodeInputInvalid {
		t.Fatalf("invalid status err = %v, want %s", err, unifi.CodeInputInvalid)
	}
	if _, err := client.ListRequests(t.Context(), "", 101); unifi.CodeOf(err) != unifi.CodeInputInvalid {
		t.Fatalf("limit > 100 err = %v, want %s", err, unifi.CodeInputInvalid)
	}

	ready, rec, err := client.Work(t.Context())
	if err != nil || len(ready) != 1 || ready[0] != testReqID || len(rec) != 0 {
		t.Fatalf("Work = (%v, %v, %v)", ready, rec, err)
	}

	// End-to-end wire Claim -> VerifyClaim preserving exact JSON integers (443, 101).
	claim, err := client.Claim(t.Context(), testReqID)
	if err != nil {
		t.Fatalf("Claim failed: %v", err)
	}
	verifiedProp, _, err := broker.VerifyClaim(claim, testReqID, "exec-1", pub, func() time.Time { return fixedNow })
	if err != nil {
		t.Fatalf("VerifyClaim over wire failed (integer preservation check): %v", err)
	}
	if got := verifiedProp.After["applicationIds"].([]any)[0]; got != int64(101) {
		t.Fatalf("applicationIds[0] = %T(%v), want int64(101)", got, got)
	}

	if _, err := client.Recovery(t.Context(), testReqID); err != nil {
		t.Fatalf("Recovery failed: %v", err)
	}
	badRecovery = true
	if _, err := client.Recovery(t.Context(), testReqID); unifi.CodeOf(err) != unifi.CodeBrokerInvalid {
		t.Fatalf("invalid recovery proposal err = %v, want %s", err, unifi.CodeBrokerInvalid)
	}
	if err := client.Report(t.Context(), testReqID, map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED"}); err != nil {
		t.Fatalf("Report failed: %v", err)
	}

	// HTTP 429 must map to UNIFI_BROKER_RATE_LIMITED with zero body leakage.
	_, err = client.Status(t.Context(), "11111111-1111-4111-8111-111111111111")
	if unifi.CodeOf(err) != unifi.CodeBrokerRateLimited || strings.Contains(err.Error(), secret429) {
		t.Fatalf("429 err = %v, want %s without body leak", err, unifi.CodeBrokerRateLimited)
	}
	// Redirect refused.
	if _, err := client.Status(t.Context(), "22222222-2222-4222-8222-222222222222"); unifi.CodeOf(err) != unifi.CodeBrokerUnavailable {
		t.Fatalf("redirect err = %v, want %s", err, unifi.CodeBrokerUnavailable)
	}
	// 64 KiB cap enforced.
	if _, err := client.Status(t.Context(), "33333333-3333-4333-8333-333333333333"); unifi.CodeOf(err) != unifi.CodeBrokerInvalid {
		t.Fatalf("oversize err = %v, want %s", err, unifi.CodeBrokerInvalid)
	}
}

func TestSubmitUnknownOutcomeAfterDispatch(t *testing.T) {
	f := newMTLSFixture(t)
	proposal := map[string]any{
		"operation": "create",
		"target": map[string]any{
			"site_id":          "11111111-1111-4111-8111-111111111111",
			"source_zone":      "22222222-2222-4222-8222-222222222222",
			"destination_zone": "33333333-3333-4333-8333-333333333333",
		},
		"policy_id": nil,
		"before":    nil,
		"after":     map[string]any{"name": "Rule"},
		"order": map[string]any{
			"beforeSystemDefined": []any{},
			"afterSystemDefined":  []any{},
		},
		"reason": "Synthetic unknown outcome test",
	}

	cases := []struct {
		name        string
		timeout     time.Duration
		handler     func(w http.ResponseWriter, r *http.Request)
		wantCode    string
		wantUnknown bool
		wantSubstr  string
	}{
		{
			name: "closed connection after POST",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
						return
					}
				}
				panic(http.ErrAbortHandler)
			},
			wantCode:    unifi.CodeBrokerUnavailable,
			wantUnknown: true,
		},
		{
			name:    "timeout after POST",
			timeout: 100 * time.Millisecond,
			handler: func(_ http.ResponseWriter, r *http.Request) {
				select {
				case <-time.After(500 * time.Millisecond):
				case <-r.Context().Done():
				}
			},
			wantCode:    unifi.CodeBrokerUnavailable,
			wantUnknown: true,
		},
		{
			name: "malformed JSON after HTTP 200",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{not-json`))
			},
			wantCode:    unifi.CodeBrokerInvalid,
			wantUnknown: true,
		},
		{
			name: "missing fields after HTTP 200",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"pending"}`))
			},
			wantCode:    unifi.CodeBrokerInvalid,
			wantUnknown: true,
		},
		{
			name: "invalid request UUID after HTTP 200",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"request_id":"not-a-uuid","status":"pending","approval_url":"https://broker.example.test/v1/unifi/requests/not-a-uuid/approval"}`))
			},
			wantCode:    unifi.CodeBrokerInvalid,
			wantUnknown: true,
		},
		{
			name: "invalid approval URL after HTTP 200",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"request_id":"` + testReqID + `","status":"pending","approval_url":"http://broker.example.test/wrong"}`))
			},
			wantCode:    unifi.CodeBrokerInvalid,
			wantUnknown: true,
		},
		{
			name: "HTTP 503 after POST",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
			wantCode:    unifi.CodeBrokerUnavailable,
			wantUnknown: true,
			wantSubstr:  "HTTP 503",
		},
		{
			name: "HTTP 400 refused",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
			},
			wantCode:    unifi.CodeBrokerRefused,
			wantUnknown: false,
		},
		{
			name: "HTTP 403 refused",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
			wantCode:    unifi.CodeBrokerRefused,
			wantUnknown: false,
		},
		{
			name: "HTTP 429 rate limited",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusTooManyRequests)
			},
			wantCode:    unifi.CodeBrokerRateLimited,
			wantUnknown: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var posts atomic.Int32
			srv := newMTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && r.URL.Path == broker.Prefix {
					posts.Add(1)
				}
				tc.handler(w, r)
			}))
			timeout := tc.timeout
			if timeout == 0 {
				timeout = 5 * time.Second
			}
			client, err := broker.NewClient(broker.Config{
				BaseURL:    srv.URL,
				ClientCert: f.clientCert,
				RootCAs:    f.caPool,
				Timeout:    timeout,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.CloseIdleConnections)

			_, err = client.Submit(t.Context(), proposal)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if got := unifi.CodeOf(err); got != tc.wantCode {
				t.Fatalf("code = %q, want %q (err=%v)", got, tc.wantCode, err)
			}
			if got := posts.Load(); got != 1 {
				t.Fatalf("POST count = %d, want 1", got)
			}
			msg := strings.ToLower(err.Error())
			hasUnknown := strings.Contains(msg, "outcome is unknown")
			hasNoRetry := strings.Contains(msg, "do not retry")
			if tc.wantUnknown && (!hasUnknown || !hasNoRetry) {
				t.Fatalf("err = %q, want unknown-outcome and do-not-retry guidance", err.Error())
			}
			if !tc.wantUnknown && hasUnknown {
				t.Fatalf("err = %q must not report unknown outcome for %s", err.Error(), tc.name)
			}
			if tc.wantSubstr != "" && !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("err = %q, want substring %q", err.Error(), tc.wantSubstr)
			}
		})
	}
}

func TestComponentVersionHeader(t *testing.T) {
	f := newMTLSFixture(t)
	var gotHeaders []string
	srv := newMTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = append([]string(nil), r.Header.Values(broker.ComponentVersionHeader)...)
		switch r.URL.Path {
		case broker.Prefix + "/" + testReqID:
			_, _ = w.Write([]byte(`{"request_id":"` + testReqID + `","status":"pending","execution_state":null,"result":null}`))
		case "/v1/unifi/work":
			_, _ = w.Write([]byte(`{"request_ids":[],"recover_ids":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	t.Run("sent when configured", func(t *testing.T) {
		client, err := broker.NewClient(broker.Config{
			BaseURL:          srv.URL,
			ClientCert:       f.clientCert,
			RootCAs:          f.caPool,
			Timeout:          5 * time.Second,
			ComponentVersion: "unifi-mcp/1.2.0",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.CloseIdleConnections)

		gotHeaders = nil
		if _, err := client.Status(t.Context(), testReqID); err != nil {
			t.Fatalf("Status failed: %v", err)
		}
		if len(gotHeaders) != 1 || gotHeaders[0] != "unifi-mcp/1.2.0" {
			t.Fatalf("Status %s = %v, want [unifi-mcp/1.2.0]", broker.ComponentVersionHeader, gotHeaders)
		}

		gotHeaders = nil
		if _, _, err := client.Work(t.Context()); err != nil {
			t.Fatalf("Work failed: %v", err)
		}
		if len(gotHeaders) != 1 || gotHeaders[0] != "unifi-mcp/1.2.0" {
			t.Fatalf("Work %s = %v, want [unifi-mcp/1.2.0]", broker.ComponentVersionHeader, gotHeaders)
		}
	})

	t.Run("max length accepted", func(t *testing.T) {
		tok := strings.Repeat("a", 64)
		client, err := broker.NewClient(broker.Config{
			BaseURL:          srv.URL,
			ClientCert:       f.clientCert,
			RootCAs:          f.caPool,
			Timeout:          5 * time.Second,
			ComponentVersion: tok,
		})
		if err != nil {
			t.Fatalf("64-byte token rejected: %v", err)
		}
		t.Cleanup(client.CloseIdleConnections)

		gotHeaders = nil
		if _, err := client.Status(t.Context(), testReqID); err != nil {
			t.Fatalf("Status failed: %v", err)
		}
		if len(gotHeaders) != 1 || gotHeaders[0] != tok {
			t.Fatalf("%s = %v, want [%s]", broker.ComponentVersionHeader, gotHeaders, tok)
		}
	})

	t.Run("omitted when empty", func(t *testing.T) {
		client, err := broker.NewClient(broker.Config{
			BaseURL:    srv.URL,
			ClientCert: f.clientCert,
			RootCAs:    f.caPool,
			Timeout:    5 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.CloseIdleConnections)

		gotHeaders = []string{"sentinel"}
		if _, err := client.Status(t.Context(), testReqID); err != nil {
			t.Fatalf("Status failed: %v", err)
		}
		if len(gotHeaders) != 0 {
			t.Fatalf("%s = %v, want omitted", broker.ComponentVersionHeader, gotHeaders)
		}
	})

	invalidCases := []struct {
		name  string
		value string
	}{
		{"cr injected", "unifi-mcp/1.2.0\rX-Evil: 1"},
		{"lf trailing", "unifi-mcp/1.2.0\n"},
		{"crlf trailing", "unifi-mcp/1.2.0\r\n"},
		{"embedded space", "unifi mcp/1.2.0"},
		{"leading space", " unifi-mcp/1.2.0"},
		{"whitespace only", "   "},
		{"overlong 65", strings.Repeat("a", 65)},
		{"control char", "unifi-mcp/1.2.0\x00"},
		{"disallowed punctuation", "unifi-mcp/1.2.0;bad"},
	}
	for _, tc := range invalidCases {
		t.Run("reject "+tc.name, func(t *testing.T) {
			_, err := broker.NewClient(broker.Config{
				BaseURL:          srv.URL,
				ClientCert:       f.clientCert,
				RootCAs:          f.caPool,
				Timeout:          5 * time.Second,
				ComponentVersion: tc.value,
			})
			want := unifi.CodeBrokerConfig + ": ComponentVersion: must be a valid component version token"
			if err == nil || err.Error() != want {
				t.Fatalf("NewClient(%q) err = %v, want %q", tc.value, err, want)
			}
		})
	}
}
