package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	json "encoding/json/v2"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	stdruntime "runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/tools"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

func buildBearerTestServer(t *testing.T, transport string) (loadedConfig, *mcp.Server, *mcp.Server, string) {
	t.Helper()
	fx := buildMCPFixtures(t)
	scopeRaw, err := os.ReadFile(fx.scopeFile)
	if err != nil {
		t.Fatalf("read scope: %v", err)
	}
	scope, err := policy.ParseScope(scopeRaw)
	if err != nil {
		t.Fatalf("parse scope: %v", err)
	}
	apiCfg, err := unifi.NewConfig("https://controller.example.test", testAPIKey, "", unifi.DefaultTimeoutSeconds, "UNIFI_NETWORK_API_KEY")
	if err != nil {
		t.Fatalf("unifi config: %v", err)
	}
	readClient, err := unifi.NewClient(apiCfg)
	if err != nil {
		t.Fatalf("unifi client: %v", err)
	}
	brokerCfg, err := broker.ConfigFromEnv(mapEnv(baseApprovalEnv(fx)))
	if err != nil {
		readClient.CloseIdleConnections()
		t.Fatalf("broker config: %v", err)
	}
	brkClient, err := broker.NewClient(brokerCfg)
	if err != nil {
		readClient.CloseIdleConnections()
		t.Fatalf("broker client: %v", err)
	}

	cfg := loadedConfig{
		mode:             modeApprovalBearer,
		scopeLoaded:      true,
		transport:        transport,
		host:             "127.0.0.1",
		requireLoopback:  true,
		timeout:          10 * time.Second,
		readTokenHash:    sha256.Sum256([]byte(testReadTok)),
		requestTokenHash: sha256.Sum256([]byte(testReqTok)),
		readAPI:          readClient,
		diagAPI:          readClient,
		ctrl:             firewall.NewController(readClient, scope, policy.ScopeOptions{}),
		broker:           brkClient,
	}
	t.Cleanup(cfg.close)

	var stderr bytes.Buffer
	readSrv, fullSrv, err := buildServers(cfg, &stderr)
	if err != nil {
		t.Fatalf("buildServers: %v", err)
	}
	ln, err := listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveHTTP(ctx, cfg, ln, readSrv, fullSrv, &stderr, nil)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serveHTTP cleanup error: %v", err)
		}
	})
	return cfg, readSrv, fullSrv, "http://" + ln.Addr().String()
}

func postJSONRPC(t *testing.T, url, token, body string, extraHeaders map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range extraHeaders {
		if strings.EqualFold(k, "Host") {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, string(raw)
}

func extractSSEJSON(t *testing.T, raw string) []byte {
	t.Helper()
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") {
		return []byte(trimmed)
	}
	for line := range strings.SplitSeq(raw, "\n") {
		if data, ok := strings.CutPrefix(line, "data:"); ok {
			return []byte(strings.TrimSpace(data))
		}
	}
	t.Fatalf("no JSON payload found in response: %q", raw)
	return nil
}

func toolNamesFromListResponse(t *testing.T, payload []byte) []string {
	t.Helper()
	var env struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(payload, &env); err != nil {
		t.Fatalf("unmarshal tools/list: %v (payload=%s)", err, payload)
	}
	if env.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", env.Error)
	}
	names := make([]string, 0, len(env.Result.Tools))
	for _, tool := range env.Result.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	return names
}

func TestHealthEndpointAndGuards(t *testing.T) {
	_, _, _, baseURL := buildBearerTestServer(t, "streamable-http")

	t.Run("unauthenticated GET returns exact json", func(t *testing.T) {
		resp, err := http.Get(baseURL + "/health")
		if err != nil {
			t.Fatalf("GET /health: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%q)", resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("Content-Type = %q, want application/json", ct)
		}
		if string(body) != `{"status":"ok","service":"unifi-agent-mcp"}` {
			t.Fatalf("body = %q", string(body))
		}
	})

	t.Run("HEAD returns 200 with empty body", func(t *testing.T) {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodHead, baseURL+"/health", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("HEAD /health: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || len(body) != 0 {
			t.Fatalf("status=%d body=%q, want 200 empty", resp.StatusCode, body)
		}
	})

	t.Run("POST returns 405 with Allow header", func(t *testing.T) {
		resp, err := http.Post(baseURL+"/health", "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("POST /health: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, want 405", resp.StatusCode)
		}
		if allow := resp.Header.Get("Allow"); allow != "GET, HEAD" {
			t.Fatalf("Allow = %q, want %q", allow, "GET, HEAD")
		}
	})

	t.Run("foreign Host rejected on loopback", func(t *testing.T) {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/health", nil)
		req.Host = "attacker.example.test"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /health foreign host: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", resp.StatusCode)
		}
	})
}

func TestBearerAuthToolIsolationAndProtections(t *testing.T) {
	_, _, _, baseURL := buildBearerTestServer(t, "streamable-http")
	const listReq = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`

	t.Run("missing and invalid tokens return 401", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			header string
		}{
			{"missing", ""},
			{"wrong token", "Bearer " + strings.Repeat("x", 40)},
			{"basic scheme", "Basic dXNlcjpwYXNz"},
			{"empty bearer", "Bearer   "},
		} {
			headers := map[string]string{}
			if tc.header != "" {
				headers["Authorization"] = tc.header
			}
			resp, _ := postJSONRPC(t, baseURL+"/mcp", "", listReq, headers)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s: status = %d, want 401", tc.name, resp.StatusCode)
			}
			if got := resp.Header.Get("WWW-Authenticate"); got != "Bearer" {
				t.Fatalf("%s: WWW-Authenticate = %q, want Bearer", tc.name, got)
			}
		}
	})

	t.Run("unclean path to health requires auth", func(t *testing.T) {
		// Send raw request path without net/http cleaning it client-side.
		conn, err := net.DialTimeout("tcp", strings.TrimPrefix(baseURL, "http://"), 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(conn, "GET /mcp/../health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
		statusLine, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatalf("read status: %v", err)
		}
		if !strings.Contains(statusLine, "401") {
			t.Fatalf("statusLine = %q, want 401", statusLine)
		}
	})

	t.Run("read token sees exact 11 diagnostic tools and cannot call approval tool", func(t *testing.T) {
		resp, body := postJSONRPC(t, baseURL+"/mcp", testReadTok, listReq, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%q)", resp.StatusCode, body)
		}
		got := toolNamesFromListResponse(t, extractSSEJSON(t, body))
		want := tools.DiagnosticToolNames()
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("read tools = %v, want %v", got, want)
		}

		callReq := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"unifi_firewall_request_status","arguments":{"request_id":"00000000-0000-4000-8000-000000000301"}}}`
		callResp, callBody := postJSONRPC(t, baseURL+"/mcp", testReadTok, callReq, nil)
		if callResp.StatusCode != http.StatusOK {
			t.Fatalf("call status = %d, want 200 (body=%q)", callResp.StatusCode, callBody)
		}
		var rpcResp struct {
			Error *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(extractSSEJSON(t, callBody), &rpcResp); err != nil {
			t.Fatalf("unmarshal call resp: %v", err)
		}
		if rpcResp.Error == nil || !strings.Contains(strings.ToLower(rpcResp.Error.Message), "unknown tool") {
			t.Fatalf("expected unknown tool JSON-RPC error, got %q", callBody)
		}
	})

	t.Run("request token sees exact 21 tools", func(t *testing.T) {
		resp, body := postJSONRPC(t, baseURL+"/mcp", testReqTok, listReq, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%q)", resp.StatusCode, body)
		}
		got := toolNamesFromListResponse(t, extractSSEJSON(t, body))
		want := append(tools.DiagnosticToolNames(), tools.ApprovalToolNames()...)
		slices.Sort(want)
		if !slices.Equal(got, want) || len(got) != 21 {
			t.Fatalf("request tools (%d) = %v, want (%d) %v", len(got), got, len(want), want)
		}
	})

	t.Run("cross-origin protection blocks foreign Origin and Sec-Fetch-Site", func(t *testing.T) {
		resp1, _ := postJSONRPC(t, baseURL+"/mcp", testReadTok, listReq, map[string]string{
			"Origin": "https://evil.example.test",
		})
		if resp1.StatusCode != http.StatusForbidden {
			t.Fatalf("cross-origin Origin status = %d, want 403", resp1.StatusCode)
		}
		resp2, _ := postJSONRPC(t, baseURL+"/mcp", testReadTok, listReq, map[string]string{
			"Sec-Fetch-Site": "cross-site",
		})
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("Sec-Fetch-Site cross-site status = %d, want 403", resp2.StatusCode)
		}
	})

	t.Run("foreign Host header rejected on /mcp", func(t *testing.T) {
		resp, _ := postJSONRPC(t, baseURL+"/mcp", testReadTok, listReq, map[string]string{
			"Host": "attacker.example.test",
		})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("foreign Host status = %d, want 403", resp.StatusCode)
		}
	})
}

func TestSSETransport(t *testing.T) {
	_, _, _, baseURL := buildBearerTestServer(t, "sse")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/sse", nil)
	if err != nil {
		t.Fatalf("new GET /sse: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+testReadTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /sse: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /sse status = %d, want 200", resp.StatusCode)
	}

	reader := bufio.NewReader(resp.Body)
	var endpoint string
	for endpoint == "" {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read endpoint event: %v", err)
		}
		if data, ok := strings.CutPrefix(strings.TrimSpace(line), "data:"); ok {
			endpoint = strings.TrimSpace(data)
		}
	}
	if !strings.HasPrefix(endpoint, "/sse?sessionid=") {
		t.Fatalf("endpoint = %q, want prefix /sse?sessionid=", endpoint)
	}

	postResp, _ := postJSONRPC(t, baseURL+endpoint, testReadTok, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`, nil)
	if postResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST initialize status = %d, want 202", postResp.StatusCode)
	}

	postResp2, _ := postJSONRPC(t, baseURL+endpoint, testReadTok, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`, nil)
	if postResp2.StatusCode != http.StatusAccepted {
		t.Fatalf("POST tools/list status = %d, want 202", postResp2.StatusCode)
	}

	var listPayload []byte
	for listPayload == nil {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE message: %v", err)
		}
		if data, ok := strings.CutPrefix(strings.TrimSpace(line), "data:"); ok {
			raw := strings.TrimSpace(data)
			if strings.Contains(raw, `"id":2`) {
				listPayload = []byte(raw)
			}
		}
	}
	got := toolNamesFromListResponse(t, listPayload)
	want := tools.DiagnosticToolNames()
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("SSE read tools = %v, want %v", got, want)
	}

	crossRoleResp, _ := postJSONRPC(t, baseURL+endpoint, testReqTok, `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`, nil)
	if crossRoleResp.StatusCode == http.StatusAccepted || crossRoleResp.StatusCode == http.StatusOK {
		t.Fatalf("cross-role SSE POST status = %d, want rejection", crossRoleResp.StatusCode)
	}
}

func TestSSEShutdownCancelsActiveStream(t *testing.T) {
	fx := buildMCPFixtures(t)
	scopeRaw, err := os.ReadFile(fx.scopeFile)
	if err != nil {
		t.Fatalf("read scope: %v", err)
	}
	scope, err := policy.ParseScope(scopeRaw)
	if err != nil {
		t.Fatalf("parse scope: %v", err)
	}
	apiCfg, err := unifi.NewConfig("https://controller.example.test", testAPIKey, "", unifi.DefaultTimeoutSeconds, "UNIFI_NETWORK_API_KEY")
	if err != nil {
		t.Fatalf("unifi config: %v", err)
	}
	readClient, err := unifi.NewClient(apiCfg)
	if err != nil {
		t.Fatalf("unifi client: %v", err)
	}
	brokerCfg, err := broker.ConfigFromEnv(mapEnv(baseApprovalEnv(fx)))
	if err != nil {
		readClient.CloseIdleConnections()
		t.Fatalf("broker config: %v", err)
	}
	brkClient, err := broker.NewClient(brokerCfg)
	if err != nil {
		readClient.CloseIdleConnections()
		t.Fatalf("broker client: %v", err)
	}
	cfg := loadedConfig{
		mode:             modeApprovalBearer,
		scopeLoaded:      true,
		transport:        "sse",
		host:             "127.0.0.1",
		requireLoopback:  true,
		timeout:          10 * time.Second,
		readTokenHash:    sha256.Sum256([]byte(testReadTok)),
		requestTokenHash: sha256.Sum256([]byte(testReqTok)),
		readAPI:          readClient,
		diagAPI:          readClient,
		ctrl:             firewall.NewController(readClient, scope, policy.ScopeOptions{}),
		broker:           brkClient,
	}
	defer cfg.close()

	var stderr bytes.Buffer
	readSrv, fullSrv, err := buildServers(cfg, &stderr)
	if err != nil {
		t.Fatalf("buildServers: %v", err)
	}
	ln, err := listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveHTTP(ctx, cfg, ln, readSrv, fullSrv, &stderr, nil)
	}()

	reqCtx, reqCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer reqCancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://"+ln.Addr().String()+"/sse", nil)
	if err != nil {
		cancel()
		t.Fatalf("new GET /sse: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+testReadTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("GET /sse: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	reader := bufio.NewReader(resp.Body)
	var endpoint string
	for endpoint == "" {
		line, err := reader.ReadString('\n')
		if err != nil {
			cancel()
			t.Fatalf("read endpoint: %v", err)
		}
		if data, ok := strings.CutPrefix(strings.TrimSpace(line), "data:"); ok {
			endpoint = strings.TrimSpace(data)
		}
	}

	// Cancel server while GET /sse is still open; shutdown must succeed quickly without waiting 30s.
	started := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serveHTTP returned error on SSE shutdown: %v", err)
		}
		if elapsed := time.Since(started); elapsed > 3*time.Second {
			t.Fatalf("SSE shutdown took %v, want < 3s", elapsed)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveHTTP did not shut down promptly with active SSE stream")
	}
}

type fakeListener struct {
	addr   net.Addr
	closed bool
}

func (f *fakeListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (f *fakeListener) Close() error              { f.closed = true; return nil }
func (f *fakeListener) Addr() net.Addr            { return f.addr }

func TestServeHTTPRefusesNonLoopbackPostBind(t *testing.T) {
	fl := &fakeListener{addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 8080}}
	err := serveHTTPHandler(context.Background(), loadedConfig{mode: modeApprovalBearer}, fl, http.NotFoundHandler(), nil, io.Discard, nil)
	if err == nil {
		t.Fatal("expected error for non-loopback resolved listener")
	}
	if !fl.closed {
		t.Fatal("expected non-loopback listener to be closed")
	}
	if !strings.Contains(err.Error(), "UNIFI_MCP_CONFIG: UNIFI_MCP_HOST:") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSDNotifyLifecycle(t *testing.T) {
	if stdruntime.GOOS == "windows" {
		t.Skip("unixgram sockets are unavailable on Windows")
	}
	sockPath := filepath.Join(t.TempDir(), "notify.sock")
	pc, err := net.ListenPacket("unixgram", sockPath)
	if err != nil {
		t.Fatalf("listen unixgram: %v", err)
	}
	defer func() { _ = pc.Close() }()

	ln, err := listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	addr := ln.Addr().String()

	notifier := runtime.NewNotifier(mapEnv(map[string]string{"NOTIFY_SOCKET": sockPath}), os.Getpid())
	notify := func(state string) bool {
		switch state {
		case "READY=1":
			return notifier.Ready()
		case "STOPPING=1":
			return notifier.Stopping()
		default:
			return notifier.Send(state)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveHTTPHandler(ctx, loadedConfig{mode: modeReadOnly, timeout: 10 * time.Second}, ln, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), nil, io.Discard, notify)
	}()

	buf := make([]byte, 128)
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read READY=1: %v", err)
	}
	if got := string(buf[:n]); got != "READY=1" {
		t.Fatalf("first datagram = %q, want READY=1", got)
	}

	// Verify TCP listener is already accepting connections when READY=1 arrives.
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("TCP port not listening at READY=1: %v", err)
	}
	_ = conn.Close()

	cancel()
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err = pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read STOPPING=1: %v", err)
	}
	if got := string(buf[:n]); got != "STOPPING=1" {
		t.Fatalf("second datagram = %q, want STOPPING=1", got)
	}
	if err := <-done; err != nil {
		t.Fatalf("serveHTTP error: %v", err)
	}
}

func TestHelpers(t *testing.T) {
	if got := writeTimeout(10 * time.Second); got != 120*time.Second {
		t.Fatalf("writeTimeout(10s) = %v, want 120s", got)
	}
	if got := writeTimeout(60 * time.Second); got != 210*time.Second {
		t.Fatalf("writeTimeout(60s) = %v, want 210s", got)
	}
	if got := serverWriteTimeout("sse", 10*time.Second); got != 0 {
		t.Fatalf("serverWriteTimeout(sse, 10s) = %v, want 0", got)
	}
	if got := serverWriteTimeout("streamable-http", 10*time.Second); got != 120*time.Second {
		t.Fatalf("serverWriteTimeout(streamable-http, 10s) = %v, want 120s", got)
	}
	sseSrv := newHTTPServer(loadedConfig{transport: "sse", timeout: 10 * time.Second}, http.NotFoundHandler(), io.Discard)
	if sseSrv.WriteTimeout != 0 {
		t.Fatalf("SSE http.Server.WriteTimeout = %v, want 0", sseSrv.WriteTimeout)
	}
	streamSrv := newHTTPServer(loadedConfig{transport: "streamable-http", timeout: 10 * time.Second}, http.NotFoundHandler(), io.Discard)
	if streamSrv.WriteTimeout != 120*time.Second {
		t.Fatalf("streamable-http http.Server.WriteTimeout = %v, want 120s", streamSrv.WriteTimeout)
	}
	for _, host := range []string{"127.0.0.1", "127.0.0.2", "::1", "[::1]", "localhost", "LOCALHOST"} {
		if !isLoopbackHost(host) {
			t.Errorf("isLoopbackHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"", "0.0.0.0", "192.0.2.1", "2001:db8::1", "localhost.example.test", "[127.0.0.1", "[127.0.0.1]"} {
		if isLoopbackHost(host) {
			t.Errorf("isLoopbackHost(%q) = true, want false", host)
		}
	}
}

func TestSubprocessBinaryBoundary(t *testing.T) {
	binName := binaryName
	if stdruntime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(t.TempDir(), binName)
	build := exec.Command("go", "build", "-trimpath", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	verCmd := exec.Command(bin, "--version")
	verCmd.Env = []string{}
	verOut, err := verCmd.Output()
	if err != nil {
		t.Fatalf("--version failed: %v", err)
	}
	if !strings.HasPrefix(string(verOut), "unifi-agent-mcp ") {
		t.Fatalf("--version stdout = %q", verOut)
	}

	badCmd := exec.Command(bin)
	badCmd.Env = []string{}
	var stdout, stderr bytes.Buffer
	badCmd.Stdout = &stdout
	badCmd.Stderr = &stderr
	err = badCmd.Run()
	exitErr, ok := errors.AsType[*exec.ExitError](err)
	if !ok || exitErr.ExitCode() != 2 {
		t.Fatalf("empty env exit = %v, want exit 2 (stderr=%q)", err, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "UNIFI_API_NOT_CONFIGURED") {
		t.Fatalf("stderr = %q, want UNIFI_API_NOT_CONFIGURED", stderr.String())
	}
}
