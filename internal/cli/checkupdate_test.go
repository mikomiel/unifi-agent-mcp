package cli

import (
	"bytes"
	"crypto/tls"
	json "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestDefaultCheckUpdateClientConfig(t *testing.T) {
	c := defaultCheckUpdateClient()
	if c.Timeout != 10*time.Second {
		t.Fatalf("Timeout = %v, want 10s", c.Timeout)
	}
	if c.CheckRedirect == nil || c.CheckRedirect(&http.Request{}, nil) == nil {
		t.Fatal("expected CheckRedirect to refuse redirects")
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("unexpected transport TLS config: %#v", c.Transport)
	}
	if tr == http.DefaultTransport {
		t.Fatal("expected cloned Transport, not http.DefaultTransport")
	}
}

func TestRunCheckUpdateStatusesAndJSON(t *testing.T) {
	const relURL = "https://github.com/mikomiel/unifi-agent-mcp/releases/tag/v1.4.0"
	cases := []struct {
		name       string
		current    string
		args       []string
		body       string
		wantStatus string
		wantUpdate bool
		wantText   string
		wantURL    string
	}{
		{
			name:       "up to date",
			current:    "1.4.0",
			body:       `{"tag_name":"v1.4.0","html_url":"` + relURL + `"}`,
			wantStatus: "up_to_date",
			wantText:   "up to date: 1.4.0 (latest 1.4.0)",
		},
		{
			name:       "update available human",
			current:    "v1.3.9",
			body:       `{"tag_name":"v1.4.0","html_url":"` + relURL + `"}`,
			wantStatus: "update_available",
			wantUpdate: true,
			wantText:   "uv tool upgrade unifi-agent-mcp",
			wantURL:    relURL,
		},
		{
			name:       "update available json empty html_url fallback",
			current:    "1.2.0",
			args:       []string{"--json"},
			body:       `{"tag_name":"v1.4.0","html_url":""}`,
			wantStatus: "update_available",
			wantUpdate: true,
			wantURL:    relURL,
		},
		{
			name:       "dev build",
			current:    "dev",
			args:       []string{"--json"},
			body:       `{"tag_name":"v1.4.0","html_url":"` + relURL + `"}`,
			wantStatus: "dev_build",
			wantURL:    relURL,
		},
		{
			name:       "non-semver treated as dev build",
			current:    "1.4.0-rc1",
			args:       []string{"--json"},
			body:       `{"tag_name":"v1.4.0","html_url":"` + relURL + `"}`,
			wantStatus: "dev_build",
			wantURL:    relURL,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotAccept, gotUA, gotAuth string
			client := &http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					gotAccept = r.Header.Get("Accept")
					gotUA = r.Header.Get("User-Agent")
					gotAuth = r.Header.Get("Authorization")
					return jsonResponse(http.StatusOK, tc.body), nil
				}),
			}
			var stdout, stderr bytes.Buffer
			code := RunCheckUpdate(t.Context(), CheckUpdateOptions{
				Args:           tc.args,
				CurrentVersion: tc.current,
				HTTPClient:     client,
				Stdout:         &stdout,
				Stderr:         &stderr,
			})
			if code != 0 || stderr.Len() != 0 {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
			if gotAccept != "application/vnd.github+json" || !strings.HasPrefix(gotUA, "unifi-agent-mcp/") || gotAuth != "" {
				t.Fatalf("unexpected headers: Accept=%q UA=%q Auth=%q", gotAccept, gotUA, gotAuth)
			}
			if len(tc.args) > 0 && tc.args[0] == "--json" {
				if strings.Count(stdout.String(), "\n") != 1 {
					t.Fatalf("expected single-line json, got %q", stdout.String())
				}
				var res checkUpdateResult
				if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
					t.Fatalf("unmarshal: %v", err)
				}
				if res.Status != tc.wantStatus || res.UpdateAvailable != tc.wantUpdate || res.LatestVersion != "1.4.0" || res.ReleaseURL != tc.wantURL {
					t.Fatalf("unexpected json result: %+v", res)
				}
				return
			}
			if !strings.Contains(stdout.String(), tc.wantText) {
				t.Fatalf("stdout = %q, want substring %q", stdout.String(), tc.wantText)
			}
			if tc.wantURL != "" && !strings.Contains(stdout.String(), tc.wantURL) {
				t.Fatalf("stdout = %q, want release URL %q", stdout.String(), tc.wantURL)
			}
		})
	}
}

func TestRunCheckUpdateErrorsAndFlags(t *testing.T) {
	t.Run("help exits 0", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := RunCheckUpdate(t.Context(), CheckUpdateOptions{Args: []string{"--help"}, Stdout: &stdout, Stderr: &stderr}); code != 0 || !strings.Contains(stdout.String(), "Usage:") || stderr.Len() != 0 {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})

	t.Run("bad flags and extra args exit 2", func(t *testing.T) {
		for _, args := range [][]string{{"--bogus"}, {"extra"}} {
			var stdout, stderr bytes.Buffer
			if code := RunCheckUpdate(t.Context(), CheckUpdateOptions{Args: args, Stdout: &stdout, Stderr: &stderr}); code != 2 || stdout.Len() != 0 {
				t.Fatalf("args=%v code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
			}
		}
	})

	t.Run("non-https and invalid endpoints exit 1", func(t *testing.T) {
		for _, ep := range []string{
			"http://example.test/releases/latest",
			"https:///missing-host",
			"https://user:pass@example.test/releases/latest",
			"https://example.test/releases/latest?foo=bar",
			"https://example.test/releases/latest#frag",
		} {
			var stdout, stderr bytes.Buffer
			code := RunCheckUpdate(t.Context(), CheckUpdateOptions{EndpointURL: ep, Stdout: &stdout, Stderr: &stderr})
			if code != 1 || stdout.Len() != 0 || stderr.Len() == 0 {
				t.Fatalf("endpoint=%q code=%d stdout=%q stderr=%q", ep, code, stdout.String(), stderr.String())
			}
		}
	})

	t.Run("redirect refused with TLS server", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/target", http.StatusFound)
		}))
		defer srv.Close()
		var stdout, stderr bytes.Buffer
		code := RunCheckUpdate(t.Context(), CheckUpdateOptions{
			EndpointURL: srv.URL,
			HTTPClient:  srv.Client(),
			Stdout:      &stdout,
			Stderr:      &stderr,
		})
		if code != 1 || !strings.Contains(stderr.String(), "redirects are refused") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})

	t.Run("transport error does not leak proxy or secret details", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := RunCheckUpdate(t.Context(), CheckUpdateOptions{
			CurrentVersion: "1.0.0",
			HTTPClient: &http.Client{
				Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return nil, errors.New("proxyconnect https://user:MARKER_PROXY_SECRET@proxy.example.test")
				}),
			},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "request failed") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if strings.Contains(stderr.String(), "MARKER_PROXY_SECRET") {
			t.Fatalf("stderr leaked transport error details: %q", stderr.String())
		}
	})

	cases := []struct {
		name string
		resp *http.Response
		want string
	}{
		{"http 500", jsonResponse(http.StatusInternalServerError, `{}`), "HTTP status 500"},
		{"http 404", jsonResponse(http.StatusNotFound, `{}`), "HTTP status 404"},
		{"invalid tag", jsonResponse(http.StatusOK, `{"tag_name":"1.2.3","html_url":""}`), "invalid release tag"},
		{"unexpected html_url host", jsonResponse(http.StatusOK, `{"tag_name":"v1.2.3","html_url":"https://evil.example.test/mikomiel/unifi-agent-mcp/releases/tag/v1.2.3"}`), "unexpected host or prefix"},
		{"oversize response", jsonResponse(http.StatusOK, `{"tag_name":"v1.2.3","pad":"`+strings.Repeat("a", maxCheckUpdateBytes)+`"}`), "1 MiB"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := RunCheckUpdate(t.Context(), CheckUpdateOptions{
				CurrentVersion: "1.0.0",
				HTTPClient: &http.Client{
					Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return tc.resp, nil }),
				},
				Stdout: &stdout,
				Stderr: &stderr,
			})
			if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("code=%d stdout=%q stderr=%q want=%q", code, stdout.String(), stderr.String(), tc.want)
			}
		})
	}
}
