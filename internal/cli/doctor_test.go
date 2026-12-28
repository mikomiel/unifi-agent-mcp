package cli_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	json "encoding/json/v2"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/cli"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	docSite1 = "00000000-0000-4000-8000-000000000001"
	docSite2 = "00000000-0000-4000-8000-000000000002"
	docZone1 = "00000000-0000-4000-8000-000000000011"
	docZone2 = "00000000-0000-4000-8000-000000000012"
	docZone3 = "00000000-0000-4000-8000-000000000013"
)

type fakeController struct {
	getFn    func(ctx context.Context, path string, query url.Values) (map[string]any, error)
	getAllFn func(ctx context.Context, path string, extra url.Values) (unifi.PageResult, error)
	calls    []string
}

func (f *fakeController) Get(ctx context.Context, path string, query url.Values) (map[string]any, error) {
	f.calls = append(f.calls, "GET "+path)
	if f.getFn != nil {
		return f.getFn(ctx, path, query)
	}
	return map[string]any{}, nil
}

func (f *fakeController) GetAll(ctx context.Context, path string, extra url.Values) (unifi.PageResult, error) {
	f.calls = append(f.calls, "GETALL "+path)
	if f.getAllFn != nil {
		return f.getAllFn(ctx, path, extra)
	}
	return unifi.PageResult{Items: []map[string]any{}}, nil
}

type fakeServerBroker struct {
	err error
}

func (f *fakeServerBroker) ListRequests(context.Context, string, int) ([]broker.RequestSummary, error) {
	return []broker.RequestSummary{}, f.err
}

type fakeExecutorBroker struct {
	ready   []string
	recover []string
	err     error
}

func (f *fakeExecutorBroker) Work(context.Context) ([]string, []string, error) {
	return f.ready, f.recover, f.err
}

func makeCertPEM(t *testing.T, notBefore, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "controller.example.test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func makeDocScope() *policy.PolicyScope {
	return &policy.PolicyScope{
		Targets: []policy.RuleTarget{
			{SiteID: docSite1, SourceZone: docZone1, DestinationZone: docZone2},
		},
		TrafficListSites: []string{docSite1},
	}
}

func healthyController() *fakeController {
	return &fakeController{
		getFn: func(_ context.Context, path string, _ url.Values) (map[string]any, error) {
			if path == "/v1/info" {
				return map[string]any{"applicationVersion": "10.0.1"}, nil
			}
			return map[string]any{"data": []any{}}, nil
		},
		getAllFn: func(_ context.Context, path string, _ url.Values) (unifi.PageResult, error) {
			switch path {
			case "/v1/sites":
				return unifi.PageResult{Items: []map[string]any{{"id": docSite1, "name": "Default"}}}, nil
			case "/v1/sites/" + docSite1 + "/firewall/zones":
				return unifi.PageResult{Items: []map[string]any{
					{"id": docZone1, "name": "Internal"},
					{"id": docZone2, "name": "IoT"},
				}}, nil
			default:
				return unifi.PageResult{Items: []map[string]any{}}, nil
			}
		},
	}
}

func decodeReport(t *testing.T, data []byte) cli.Report {
	t.Helper()
	var rep cli.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatalf("unmarshal report %q: %v", string(data), err)
	}
	return rep
}

func findCheck(t *testing.T, rep cli.Report, name string) cli.Check {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check %q not found in %+v", name, rep.Checks)
	return cli.Check{}
}

func TestParseDoctorFlags(t *testing.T) {
	flags, _, help, err := cli.ParseDoctorFlags("unifi-agent-mcp", []string{"--json", "--unsafe-direct-writes"}, true)
	if err != nil || help || !flags.JSON || !flags.UnsafeDirectWrites {
		t.Fatalf("unexpected parse: flags=%+v help=%v err=%v", flags, help, err)
	}
	if _, helpText, help, err := cli.ParseDoctorFlags("unifi-agent-mcp", []string{"--help"}, true); err != nil || !help || !strings.Contains(helpText, "doctor") {
		t.Fatalf("help parse failed: help=%v err=%v text=%q", help, err, helpText)
	}
	if _, _, _, err := cli.ParseDoctorFlags("unifi-firewall-executor", []string{"--unsafe-direct-writes"}, false); err == nil {
		t.Fatalf("expected executor doctor to reject --unsafe-direct-writes")
	}
	if _, _, _, err := cli.ParseDoctorFlags("unifi-firewall-executor", []string{"extra"}, false); err == nil {
		t.Fatalf("expected positional argument to fail")
	}
}

func TestRunServerDoctor(t *testing.T) {
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }
	validPin := makeCertPEM(t, fixedNow.Add(-24*time.Hour), fixedNow.Add(90*24*time.Hour))
	expiringPin := makeCertPEM(t, fixedNow.Add(-24*time.Hour), fixedNow.Add(15*24*time.Hour))
	expiringSoonPin := makeCertPEM(t, fixedNow.Add(-24*time.Hour), fixedNow.Add(6*time.Hour))
	expiredPin := makeCertPEM(t, fixedNow.Add(-48*time.Hour), fixedNow.Add(-time.Hour))
	futurePin := makeCertPEM(t, fixedNow.Add(24*time.Hour), fixedNow.Add(90*24*time.Hour))

	t.Run("mode 1 all ok human omits scope and broker", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
			LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
				return cli.ServerDoctorTarget{
					BaseURL: "https://controller.example.test/proxy/network/integration",
					ReadAPI: healthyController(),
				}, nil, nil
			},
			Now:    nowFn,
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != 0 {
			t.Fatalf("code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
		text := out.String()
		for _, want := range []string{
			"ok: config:",
			"ok: tls_pin: system trust store",
			"ok: controller_info: controller version 10.0.1",
			"ok: controller_sites: 1 site(s) visible, controller 10.0.1",
			"ok: v11_endpoints: 5/5 endpoints supported",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("missing %q in %q", want, text)
			}
		}
		if strings.Contains(text, "scope_uuids") || strings.Contains(text, "broker_mtls") {
			t.Fatalf("mode 1 output unexpectedly included mode 2 checks: %q", text)
		}
	})

	t.Run("mode 2 all ok deterministic json", func(t *testing.T) {
		var out bytes.Buffer
		code := cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
			LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
				return cli.ServerDoctorTarget{
					BaseURL: "https://controller.example.test/proxy/network/integration",
					CertPEM: validPin,
					ReadAPI: healthyController(),
					Scope:   makeDocScope(),
					Broker:  &fakeServerBroker{},
				}, nil, nil
			},
			Now:    nowFn,
			JSON:   true,
			Stdout: &out,
		})
		if code != 0 {
			t.Fatalf("code=%d out=%q", code, out.String())
		}
		rep := decodeReport(t, out.Bytes())
		if !rep.OK || len(rep.Checks) != 7 {
			t.Fatalf("unexpected report: %+v", rep)
		}
		for _, c := range rep.Checks {
			if c.Status != cli.StatusOK {
				t.Fatalf("expected ok, got %+v", c)
			}
		}
	})

	t.Run("config failure exits 2 and skips dependents", func(t *testing.T) {
		var out bytes.Buffer
		code := cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
			LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
				return cli.ServerDoctorTarget{}, nil, runtime.NewConfigError(unifi.CodeMCPConfig, "UNIFI_FIREWALL_SCOPE_FILE", "file is unreadable")
			},
			HasScopeEnv:  true,
			HasBrokerEnv: true,
			JSON:         true,
			Stdout:       &out,
		})
		if code != 2 {
			t.Fatalf("code=%d, want 2", code)
		}
		rep := decodeReport(t, out.Bytes())
		if rep.OK {
			t.Fatalf("expected ok=false")
		}
		if got := findCheck(t, rep, "config"); got.Status != cli.StatusFail || !strings.Contains(got.Fix, "init-scope") {
			t.Fatalf("unexpected config check: %+v", got)
		}
		for _, name := range []string{"tls_pin", "controller_info", "controller_sites", "v11_endpoints", "scope_uuids", "broker_mtls"} {
			if got := findCheck(t, rep, name); got.Status != cli.StatusNotChecked {
				t.Fatalf("check %s = %+v, want not_checked", name, got)
			}
		}
	})

	t.Run("tls pin expiry states", func(t *testing.T) {
		cases := []struct {
			name       string
			certPEM    string
			wantCode   int
			wantStatus string
			wantSubstr string
		}{
			{"expiring in 15 days warns", expiringPin, 0, cli.StatusWarn, "15 day(s)"},
			{"expiring under 1 day warns", expiringSoonPin, 0, cli.StatusWarn, "less than 1 day"},
			{"expired fails", expiredPin, 1, cli.StatusFail, "expired"},
			{"not yet valid fails", futurePin, 1, cli.StatusFail, "not valid before"},
			{"multi block fails", validPin + validPin, 1, cli.StatusFail, "one CERTIFICATE PEM block"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var out bytes.Buffer
				code := cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
					LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
						return cli.ServerDoctorTarget{
							BaseURL: "https://controller.example.test/proxy/network/integration",
							CertPEM: tc.certPEM,
							ReadAPI: healthyController(),
							Broker:  &fakeServerBroker{},
						}, nil, nil
					},
					Now:    nowFn,
					JSON:   true,
					Stdout: &out,
				})
				if code != tc.wantCode {
					t.Fatalf("code=%d, want %d out=%q", code, tc.wantCode, out.String())
				}
				rep := decodeReport(t, out.Bytes())
				pin := findCheck(t, rep, "tls_pin")
				if pin.Status != tc.wantStatus || !strings.Contains(pin.Detail, tc.wantSubstr) {
					t.Fatalf("pin=%+v, want status=%s substr=%q", pin, tc.wantStatus, tc.wantSubstr)
				}
				if tc.wantStatus == cli.StatusFail {
					if findCheck(t, rep, "controller_info").Status != cli.StatusNotChecked {
						t.Fatalf("expected controller_info not_checked when tls_pin fails")
					}
					if findCheck(t, rep, "broker_mtls").Status != cli.StatusOK {
						t.Fatalf("expected broker_mtls to still run independently")
					}
				}
			})
		}
	})

	t.Run("controller info 404 hints integration URL suffix", func(t *testing.T) {
		fc := &fakeController{
			getFn: func(context.Context, string, url.Values) (map[string]any, error) {
				return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, Detail: "not found", HTTPStatus: http.StatusNotFound}
			},
		}
		var out bytes.Buffer
		code := cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
			LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
				return cli.ServerDoctorTarget{
					BaseURL: "https://controller.example.test",
					ReadAPI: fc,
					Scope:   makeDocScope(),
					Broker:  &fakeServerBroker{},
				}, nil, nil
			},
			Now:    nowFn,
			Stdout: &out,
		})
		if code != 1 {
			t.Fatalf("code=%d, want 1", code)
		}
		text := out.String()
		if !strings.Contains(text, "set UNIFI_NETWORK_URL to https://<controller>/proxy/network/integration") {
			t.Fatalf("missing integration URL fix hint: %q", text)
		}
		if !strings.Contains(text, "not checked: controller_sites: prerequisite controller_info failed") ||
			!strings.Contains(text, "ok: broker_mtls:") {
			t.Fatalf("unexpected dependency handling: %q", text)
		}
	})

	t.Run("controller info auth and tls hints", func(t *testing.T) {
		for _, tc := range []struct {
			code string
			want string
		}{
			{unifi.CodeAuthFailed, "Viewer role API key"},
			{unifi.CodeTLSFailed, "pin-cert"},
		} {
			var out bytes.Buffer
			code := cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
				LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
					return cli.ServerDoctorTarget{
						BaseURL: "https://controller.example.test/proxy/network/integration",
						ReadAPI: &fakeController{getFn: func(context.Context, string, url.Values) (map[string]any, error) {
							return nil, unifi.NewError(tc.code, "failed")
						}},
					}, nil, nil
				},
				Now:    nowFn,
				JSON:   true,
				Stdout: &out,
			})
			if code != 1 {
				t.Fatalf("code=%d, want 1", code)
			}
			rep := decodeReport(t, out.Bytes())
			if got := findCheck(t, rep, "controller_info"); !strings.Contains(got.Fix, tc.want) {
				t.Fatalf("fix=%q, want %q", got.Fix, tc.want)
			}
		}
	})

	t.Run("v11 404 warns without failing", func(t *testing.T) {
		fc := healthyController()
		fc.getFn = func(_ context.Context, path string, _ url.Values) (map[string]any, error) {
			switch path {
			case "/v1/info":
				return map[string]any{"applicationVersion": "9.1\x1b[31m"}, nil
			case "/v1/sites/" + docSite1 + "/wans", "/v1/sites/" + docSite1 + "/acl-rules":
				return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, Detail: "not found", HTTPStatus: http.StatusNotFound}
			default:
				return map[string]any{"data": []any{}}, nil
			}
		}
		var out bytes.Buffer
		code := cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
			LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
				return cli.ServerDoctorTarget{
					BaseURL: "https://controller.example.test/proxy/network/integration",
					ReadAPI: fc,
				}, nil, nil
			},
			Now:    nowFn,
			JSON:   true,
			Stdout: &out,
		})
		if code != 0 {
			t.Fatalf("code=%d, want 0 out=%q", code, out.String())
		}
		rep := decodeReport(t, out.Bytes())
		if !rep.OK {
			t.Fatalf("expected ok=true for warnings")
		}
		if info := findCheck(t, rep, "controller_info"); strings.Contains(info.Detail, "\x1b") {
			t.Fatalf("unsanitized control character in %q", info.Detail)
		}
		v11 := findCheck(t, rep, "v11_endpoints")
		if v11.Status != cli.StatusWarn || !strings.Contains(v11.Detail, "3/5") || !strings.Contains(v11.Detail, "wans") || !strings.Contains(v11.Detail, "acl-rules") {
			t.Fatalf("unexpected v11 check: %+v", v11)
		}
	})

	t.Run("v11 hard error fails", func(t *testing.T) {
		fc := healthyController()
		fc.getFn = func(_ context.Context, path string, _ url.Values) (map[string]any, error) {
			if path == "/v1/sites/"+docSite1+"/dns/policies" {
				return nil, unifi.NewError(unifi.CodeAuthFailed, "forbidden")
			}
			return map[string]any{"data": []any{}}, nil
		}
		var out bytes.Buffer
		code := cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
			LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
				return cli.ServerDoctorTarget{BaseURL: "https://controller.example.test/proxy/network/integration", ReadAPI: fc}, nil, nil
			},
			Now:    nowFn,
			JSON:   true,
			Stdout: &out,
		})
		if code != 1 {
			t.Fatalf("code=%d, want 1", code)
		}
		if got := findCheck(t, decodeReport(t, out.Bytes()), "v11_endpoints"); got.Status != cli.StatusFail || !strings.Contains(got.Detail, "dns/policies") {
			t.Fatalf("unexpected v11 check: %+v", got)
		}
	})

	t.Run("scope uuids missing site and zone fail", func(t *testing.T) {
		fc := healthyController()
		scope := &policy.PolicyScope{
			Targets: []policy.RuleTarget{
				{SiteID: docSite1, SourceZone: docZone1, DestinationZone: docZone3},
			},
			TrafficListSites: []string{docSite2},
		}
		var out bytes.Buffer
		code := cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
			LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
				return cli.ServerDoctorTarget{
					BaseURL: "https://controller.example.test/proxy/network/integration",
					ReadAPI: fc,
					Scope:   scope,
				}, nil, nil
			},
			Now:    nowFn,
			JSON:   true,
			Stdout: &out,
		})
		if code != 1 {
			t.Fatalf("code=%d, want 1", code)
		}
		sc := findCheck(t, decodeReport(t, out.Bytes()), "scope_uuids")
		if sc.Status != cli.StatusFail || !strings.Contains(sc.Detail, docZone3) || !strings.Contains(sc.Detail, docSite2) {
			t.Fatalf("unexpected scope check: %+v", sc)
		}
	})

	t.Run("broker unsupported flags privilege-broker upgrade", func(t *testing.T) {
		var out bytes.Buffer
		code := cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
			LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
				return cli.ServerDoctorTarget{
					BaseURL: "https://controller.example.test/proxy/network/integration",
					ReadAPI: healthyController(),
					Broker: &fakeServerBroker{err: &unifi.APIError{
						Code:       unifi.CodeBrokerUnsupported,
						Detail:     "broker does not support listing requests",
						HTTPStatus: http.StatusNotFound,
					}},
				}, nil, nil
			},
			Now:    nowFn,
			Stdout: &out,
		})
		if code != 1 {
			t.Fatalf("code=%d, want 1", code)
		}
		if !strings.Contains(out.String(), "0.12.0") || !strings.Contains(out.String(), "FAIL: broker_mtls:") {
			t.Fatalf("unexpected output: %q", out.String())
		}
	})

	t.Run("mode 3 write-key-only uses write-key and base URL hints", func(t *testing.T) {
		var out bytes.Buffer
		ctrl401 := &fakeController{
			getFn: func(_ context.Context, _ string, _ url.Values) (map[string]any, error) {
				return nil, &unifi.APIError{Code: unifi.CodeAuthFailed, Detail: "unauthorized", HTTPStatus: http.StatusUnauthorized}
			},
		}
		code := cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
			LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
				return cli.ServerDoctorTarget{
					BaseURL:          "https://controller.example.test/proxy/network/integration",
					ReadAPI:          ctrl401,
					ReadUsesWriteKey: true,
				}, nil, nil
			},
			Now:    nowFn,
			JSON:   true,
			Stdout: &out,
		})
		if code != 1 {
			t.Fatalf("code=%d, want 1", code)
		}
		ic := findCheck(t, decodeReport(t, out.Bytes()), "controller_info")
		if ic.Status != cli.StatusFail || !strings.Contains(ic.Fix, "UNIFI_NETWORK_WRITE_KEY") || strings.Contains(ic.Fix, "UNIFI_NETWORK_API_KEY") {
			t.Fatalf("unexpected controller_info fix: %+v", ic)
		}

		out.Reset()
		ctrlSites404 := &fakeController{
			getFn: func(_ context.Context, path string, _ url.Values) (map[string]any, error) {
				if path == "/v1/info" {
					return map[string]any{"applicationVersion": "10.0.1"}, nil
				}
				return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, Detail: "not found", HTTPStatus: http.StatusNotFound}
			},
			getAllFn: func(_ context.Context, _ string, _ url.Values) (unifi.PageResult, error) {
				return unifi.PageResult{}, &unifi.APIError{Code: unifi.CodeAPIUnsupported, Detail: "not found", HTTPStatus: http.StatusNotFound}
			},
		}
		code = cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
			LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
				return cli.ServerDoctorTarget{
					BaseURL:          "https://controller.example.test/proxy/network/integration",
					ReadAPI:          ctrlSites404,
					ReadUsesWriteKey: true,
				}, nil, nil
			},
			Now:    nowFn,
			JSON:   true,
			Stdout: &out,
		})
		if code != 1 {
			t.Fatalf("code=%d, want 1", code)
		}
		sc := findCheck(t, decodeReport(t, out.Bytes()), "controller_sites")
		if sc.Status != cli.StatusFail || strings.Contains(sc.Fix, "set UNIFI_NETWORK_URL to") {
			t.Fatalf("unexpected controller_sites fix: %+v", sc)
		}
	})

	t.Run("mode 3 distinct write key checks auth and respects pin failure", func(t *testing.T) {
		var out bytes.Buffer
		badWrite := &fakeController{
			getFn: func(_ context.Context, _ string, _ url.Values) (map[string]any, error) {
				return nil, &unifi.APIError{Code: unifi.CodeAuthFailed, Detail: "unauthorized", HTTPStatus: http.StatusUnauthorized}
			},
		}
		code := cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
			LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
				return cli.ServerDoctorTarget{
					BaseURL:  "https://controller.example.test/proxy/network/integration",
					ReadAPI:  healthyController(),
					WriteAPI: badWrite,
				}, nil, nil
			},
			Now:    nowFn,
			JSON:   true,
			Stdout: &out,
		})
		if code != 1 {
			t.Fatalf("code=%d, want 1", code)
		}
		rep := decodeReport(t, out.Bytes())
		if findCheck(t, rep, "controller_info").Status != cli.StatusOK {
			t.Fatalf("expected controller_info ok: %+v", rep.Checks)
		}
		wc := findCheck(t, rep, "controller_write_auth")
		if wc.Status != cli.StatusFail || !strings.Contains(wc.Fix, "UNIFI_NETWORK_WRITE_KEY") {
			t.Fatalf("unexpected controller_write_auth: %+v", wc)
		}

		out.Reset()
		code = cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
			LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
				return cli.ServerDoctorTarget{
					BaseURL:  "https://controller.example.test/proxy/network/integration",
					ReadAPI:  healthyController(),
					WriteAPI: healthyController(),
				}, nil, nil
			},
			Now:    nowFn,
			JSON:   true,
			Stdout: &out,
		})
		if code != 0 || findCheck(t, decodeReport(t, out.Bytes()), "controller_write_auth").Status != cli.StatusOK {
			t.Fatalf("expected ok write auth: code=%d out=%s", code, out.String())
		}

		out.Reset()
		expiredPin := makeCertPEM(t, fixedNow.Add(-48*time.Hour), fixedNow.Add(-time.Hour))
		code = cli.RunServerDoctor(t.Context(), cli.ServerDoctorOptions{
			LoadConfig: func() (cli.ServerDoctorTarget, func(), error) {
				return cli.ServerDoctorTarget{
					BaseURL:  "https://controller.example.test/proxy/network/integration",
					CertPEM:  expiredPin,
					ReadAPI:  healthyController(),
					WriteAPI: healthyController(),
				}, nil, nil
			},
			Now:    nowFn,
			JSON:   true,
			Stdout: &out,
		})
		if code != 1 || findCheck(t, decodeReport(t, out.Bytes()), "controller_write_auth").Status != cli.StatusNotChecked {
			t.Fatalf("expected not_checked on expired pin: code=%d out=%s", code, out.String())
		}
	})
}

func TestRunExecutorDoctor(t *testing.T) {
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	validPin := makeCertPEM(t, fixedNow.Add(-24*time.Hour), fixedNow.Add(90*24*time.Hour))
	expiredPin := makeCertPEM(t, fixedNow.Add(-48*time.Hour), fixedNow.Add(-time.Hour))

	t.Run("all ok json", func(t *testing.T) {
		var out bytes.Buffer
		code := cli.RunExecutorDoctor(t.Context(), cli.ExecutorDoctorOptions{
			LoadConfig: func() (cli.ExecutorDoctorTarget, func(), error) {
				return cli.ExecutorDoctorTarget{
					BaseURL:   "https://controller.example.test/proxy/network/integration",
					CertPEM:   validPin,
					PublicKey: pub,
					API:       healthyController(),
					Scope:     makeDocScope(),
					Broker:    &fakeExecutorBroker{ready: []string{"r1"}},
				}, nil, nil
			},
			Now:    nowFn,
			JSON:   true,
			Stdout: &out,
		})
		if code != 0 {
			t.Fatalf("code=%d out=%q", code, out.String())
		}
		rep := decodeReport(t, out.Bytes())
		if !rep.OK || len(rep.Checks) != 6 {
			t.Fatalf("unexpected report: %+v", rep)
		}
		if sig := findCheck(t, rep, "signing_key"); !strings.Contains(sig.Detail, "SHA256:") {
			t.Fatalf("unexpected signing_key check: %+v", sig)
		}
		if brk := findCheck(t, rep, "broker_mtls"); !strings.Contains(brk.Detail, "1 ready") {
			t.Fatalf("unexpected broker check: %+v", brk)
		}
	})

	t.Run("config failure exits 2", func(t *testing.T) {
		var out bytes.Buffer
		code := cli.RunExecutorDoctor(t.Context(), cli.ExecutorDoctorOptions{
			LoadConfig: func() (cli.ExecutorDoctorTarget, func(), error) {
				return cli.ExecutorDoctorTarget{}, nil, runtime.NewConfigError(unifi.CodeExecutorConfig, "UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE", "file is unreadable")
			},
			JSON:   true,
			Stdout: &out,
		})
		if code != 2 {
			t.Fatalf("code=%d, want 2", code)
		}
		rep := decodeReport(t, out.Bytes())
		for _, name := range []string{"signing_key", "tls_pin", "controller_info", "scope_uuids", "broker_mtls"} {
			if findCheck(t, rep, name).Status != cli.StatusNotChecked {
				t.Fatalf("expected %s not_checked", name)
			}
		}
	})

	t.Run("broker HTTP 400 flags policy_batch rejection", func(t *testing.T) {
		var out bytes.Buffer
		code := cli.RunExecutorDoctor(t.Context(), cli.ExecutorDoctorOptions{
			LoadConfig: func() (cli.ExecutorDoctorTarget, func(), error) {
				return cli.ExecutorDoctorTarget{
					BaseURL:   "https://controller.example.test/proxy/network/integration",
					PublicKey: pub,
					API:       healthyController(),
					Scope:     makeDocScope(),
					Broker: &fakeExecutorBroker{err: &unifi.APIError{
						Code:       unifi.CodeBrokerRefused,
						Detail:     "broker returned HTTP 400",
						HTTPStatus: http.StatusBadRequest,
					}},
				}, nil, nil
			},
			Now:    nowFn,
			Stdout: &out,
		})
		if code != 1 {
			t.Fatalf("code=%d, want 1", code)
		}
		text := out.String()
		if !strings.Contains(text, "privilege-broker < 0.12.0") || !strings.Contains(text, "policy_batch") {
			t.Fatalf("missing policy_batch upgrade diagnostic in %q", text)
		}
	})

	t.Run("expired pin skips controller checks but checks broker", func(t *testing.T) {
		var out bytes.Buffer
		code := cli.RunExecutorDoctor(t.Context(), cli.ExecutorDoctorOptions{
			LoadConfig: func() (cli.ExecutorDoctorTarget, func(), error) {
				return cli.ExecutorDoctorTarget{
					BaseURL:   "https://controller.example.test/proxy/network/integration",
					CertPEM:   expiredPin,
					PublicKey: pub,
					API:       healthyController(),
					Scope:     makeDocScope(),
					Broker:    &fakeExecutorBroker{},
				}, nil, nil
			},
			Now:    nowFn,
			JSON:   true,
			Stdout: &out,
		})
		if code != 1 {
			t.Fatalf("code=%d, want 1", code)
		}
		rep := decodeReport(t, out.Bytes())
		if findCheck(t, rep, "controller_info").Status != cli.StatusNotChecked ||
			findCheck(t, rep, "scope_uuids").Status != cli.StatusNotChecked ||
			findCheck(t, rep, "broker_mtls").Status != cli.StatusOK {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})

	t.Run("controller auth failure hints write key", func(t *testing.T) {
		var out bytes.Buffer
		code := cli.RunExecutorDoctor(t.Context(), cli.ExecutorDoctorOptions{
			LoadConfig: func() (cli.ExecutorDoctorTarget, func(), error) {
				return cli.ExecutorDoctorTarget{
					BaseURL:   "https://controller.example.test/proxy/network/integration",
					PublicKey: pub,
					API: &fakeController{getFn: func(context.Context, string, url.Values) (map[string]any, error) {
						return nil, unifi.NewError(unifi.CodeAuthFailed, "controller returned HTTP 401")
					}},
					Scope:  makeDocScope(),
					Broker: &fakeExecutorBroker{},
				}, nil, nil
			},
			Now:    nowFn,
			JSON:   true,
			Stdout: &out,
		})
		if code != 1 {
			t.Fatalf("code=%d, want 1", code)
		}
		if got := findCheck(t, decodeReport(t, out.Bytes()), "controller_info"); !strings.Contains(got.Fix, "UNIFI_NETWORK_WRITE_KEY") {
			t.Fatalf("unexpected fix: %+v", got)
		}
	})
}
