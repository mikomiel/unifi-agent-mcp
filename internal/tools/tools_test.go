package tools_test

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	json "encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/tools"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	testSite    = "00000000-0000-4000-8000-000000000001"
	testNet1    = "00000000-0000-4000-8000-000000000021"
	testSrcZone = "00000000-0000-4000-8000-000000000010"
	testDstZone = "00000000-0000-4000-8000-000000000011"
	testDev1    = "00000000-0000-4000-8000-000000000031"
	testClient1 = "00000000-0000-4000-8000-000000000041"
	testClient2 = "00000000-0000-4000-8000-000000000042"
	testPol1    = "00000000-0000-4000-8000-000000000101"
	testList1   = "00000000-0000-4000-8000-000000000201"
	testList2   = "00000000-0000-4000-8000-000000000202"
)

type stubDiagAPI struct {
	mu      sync.Mutex
	pages   map[string]unifi.PageResult
	details map[string]map[string]any
	failErr error
	panicV  any
}

func newStubDiagAPI() *stubDiagAPI {
	base := "/v1/sites/" + testSite
	return &stubDiagAPI{
		pages: map[string]unifi.PageResult{
			"/v1/sites": {
				Items: []map[string]any{
					{"id": testSite, "name": "Lab Site", "internalReference": "lab-site"},
				},
				Total: 1,
			},
			base + "/networks": {
				Items: []map[string]any{
					{"id": testNet1, "name": "LabNet"},
				},
				Total: 1,
			},
			base + "/firewall/zones": {
				Items: []map[string]any{
					{"id": testSrcZone, "name": "ClientZone", "networkIds": []any{testNet1}},
					{"id": testDstZone, "name": "ServerZone", "networkIds": []any{}},
				},
				Total: 2,
			},
			base + "/devices": {
				Items: []map[string]any{
					{"id": testDev1, "name": "LabGateway", "model": "UXG", "macAddress": "02:00:00:00:00:01", "ipAddress": "192.0.2.1", "state": "ONLINE"},
				},
				Total: 1,
			},
			base + "/clients": {
				Items: []map[string]any{
					{"id": testClient1, "name": "AlphaHost", "macAddress": "02:00:00:00:00:10", "ipAddress": "192.0.2.10", "uplinkDeviceId": testDev1},
					{"id": testClient2, "name": "BetaHost", "macAddress": "02:00:00:00:00:11", "ipAddress": "192.0.2.11", "uplinkDeviceId": testDev1},
				},
				Total: 2,
			},
			base + "/firewall/policies": {
				Items: []map[string]any{
					{
						"id":             testPol1,
						"name":           "Allow Lab",
						"enabled":        true,
						"index":          int64(10000),
						"metadata":       map[string]any{"origin": "USER_DEFINED", "isConfigurable": true},
						"action":         map[string]any{"type": "ALLOW"},
						"source":         map[string]any{"zoneId": testSrcZone, "trafficFilter": map[string]any{"type": "IP_ADDRESS", "ipAddressFilter": map[string]any{"trafficMatchingListId": testList1}}},
						"destination":    map[string]any{"zoneId": testDstZone},
						"loggingEnabled": true,
					},
				},
				Total: 1,
			},
			base + "/traffic-matching-lists": {
				Items: []map[string]any{
					{"id": testList1, "name": "LabAddrs", "type": "IPV4_ADDRESSES", "items": []any{map[string]any{"type": "SUBNET", "value": "192.0.2.0/24"}}},
					{"id": testList2, "name": "LabPorts", "type": "PORTS", "items": []any{map[string]any{"type": "PORT_NUMBER", "value": int64(443)}}},
				},
				Total: 2,
			},
			base + "/acl-rules": {
				Items: []map[string]any{},
				Total: 0,
			},
			base + "/wans": {
				Items: []map[string]any{
					{"id": "00000000-0000-4000-8000-000000000301", "name": "WAN1", "state": "UP", "ipAddress": "198.51.100.1"},
				},
				Total: 1,
			},
			base + "/vpn/servers": {
				Items: []map[string]any{
					{"id": "00000000-0000-4000-8000-000000000302", "name": "WG1", "type": "WIREGUARD", "enabled": true, "subnet": "203.0.113.0/24"},
				},
				Total: 1,
			},
			base + "/vpn/site-to-site-tunnels": {
				Items: []map[string]any{},
				Total: 0,
			},
			base + "/wifi/broadcasts": {
				Items: []map[string]any{
					{"id": "00000000-0000-4000-8000-000000000401", "name": "LabWifi", "enabled": true, "securityProtocol": "WPA3"},
				},
				Total: 1,
			},
			base + "/dns/policies": {
				Items: []map[string]any{
					{"id": "00000000-0000-4000-8000-000000000402", "type": "A_RECORD", "enabled": true, "domain": "app.example.test", "ipv4Address": "192.0.2.50"},
				},
				Total: 1,
			},
			base + "/radius/profiles": {
				Items: []map[string]any{
					{"id": "00000000-0000-4000-8000-000000000403", "name": "DefaultLab"},
				},
				Total: 1,
			},
		},
		details: map[string]map[string]any{
			"/v1/info":                                           {"applicationVersion": "11.1.0"},
			base + "/networks/" + testNet1:                       {"id": testNet1, "name": "LabNet", "vlanId": int64(10), "zoneId": testSrcZone, "ipv4Configuration": map[string]any{"hostIpAddress": "192.0.2.1", "prefixLength": int64(24)}},
			base + "/devices/" + testDev1:                        {"id": testDev1, "name": "LabGateway", "model": "UXG", "macAddress": "02:00:00:00:00:01", "ipAddress": "192.0.2.1", "state": "ONLINE"},
			base + "/devices/" + testDev1 + "/statistics/latest": {"uptimeSec": int64(3600), "cpuUtilizationPct": 12.5},
			base + "/clients/" + testClient1:                     {"id": testClient1, "name": "AlphaHost", "hostname": "alpha.example.test", "ipv6Addresses": []any{"2001:db8::10"}},
			base + "/clients/" + testClient2:                     {"id": testClient2, "name": "BetaHost", "hostname": "beta.example.test"},
		},
	}
}

func (s *stubDiagAPI) checkFault() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.panicV != nil {
		panic(s.panicV)
	}
	return s.failErr
}

func (s *stubDiagAPI) setFault(err error, panicV any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failErr = err
	s.panicV = panicV
}

func (s *stubDiagAPI) Get(_ context.Context, path string, _ url.Values) (map[string]any, error) {
	if err := s.checkFault(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	det, ok := s.details[path]
	s.mu.Unlock()
	if !ok {
		return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, HTTPStatus: http.StatusNotFound, Detail: "not found"}
	}
	return det, nil
}

func (s *stubDiagAPI) GetAll(_ context.Context, path string, _ url.Values) (unifi.PageResult, error) {
	if err := s.checkFault(); err != nil {
		return unifi.PageResult{}, err
	}
	s.mu.Lock()
	page, ok := s.pages[path]
	s.mu.Unlock()
	if !ok {
		return unifi.PageResult{Items: make([]map[string]any, 0)}, nil
	}
	return page, nil
}

func (s *stubDiagAPI) GetAllFiltered(ctx context.Context, path, _ string) (unifi.PageResult, error) {
	return s.GetAll(ctx, path, nil)
}

func connectReadOnly(t *testing.T, backend tools.Backend) *mcp.ClientSession {
	t.Helper()
	ctx := t.Context()
	server := tools.NewReadOnlyServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}, backend)
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.0-test"}, nil)
	serverTransport, clientTransport := mcp.NewInMemoryTransports()

	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatalf("server.Connect: %v", err)
	}
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(func() {
		_ = clientSession.Close()
		_ = serverSession.Close()
	})
	return clientSession
}

func resultText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) != 1 {
		t.Fatalf("len(res.Content) = %d, want 1", len(res.Content))
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("content type = %T, want *mcp.TextContent", res.Content[0])
	}
	return tc.Text
}

func decodeEnvelope(t *testing.T, res *mcp.CallToolResult) map[string]any {
	t.Helper()
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", resultText(t, res))
	}
	text := resultText(t, res)
	var textMap map[string]any
	if err := json.Unmarshal([]byte(text), &textMap); err != nil {
		t.Fatalf("unmarshal text content: %v", err)
	}
	if res.StructuredContent == nil {
		t.Fatal("StructuredContent is nil")
	}
	structuredRaw, err := stdjson.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal structured content: %v", err)
	}
	if string(bytes.TrimSpace(structuredRaw)) != text {
		var structMap map[string]any
		if err := json.Unmarshal(structuredRaw, &structMap); err != nil {
			t.Fatalf("unmarshal structured content: %v", err)
		}
		if schema, _ := structMap["schema"].(string); schema != unifi.APISchema {
			t.Fatalf("structured schema = %q, want %q", schema, unifi.APISchema)
		}
		if len(structMap) != len(textMap) {
			t.Fatalf("structured content key count %d != text content key count %d", len(structMap), len(textMap))
		}
	}
	if schema, _ := textMap["schema"].(string); schema != unifi.APISchema {
		t.Fatalf("schema = %q, want %q", schema, unifi.APISchema)
	}
	return textMap
}

func TestListToolsAndAnnotations(t *testing.T) {
	session := connectReadOnly(t, tools.Backend{Diagnostics: newStubDiagAPI()})

	initRes := session.InitializeResult()
	if initRes.Instructions != tools.ReadOnlyInstructions {
		t.Fatalf("instructions = %q, want %q", initRes.Instructions, tools.ReadOnlyInstructions)
	}
	if initRes.Capabilities == nil || initRes.Capabilities.Prompts == nil {
		t.Fatalf("capabilities.prompts is nil, want non-nil")
	}

	listed, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	wantNames := tools.DiagnosticToolNames()
	slices.Sort(wantNames)
	gotNames := make([]string, 0, len(listed.Tools))
	for _, tool := range listed.Tools {
		gotNames = append(gotNames, tool.Name)
		if tool.Title == "" {
			t.Errorf("tool %s has empty title", tool.Name)
		}
		if tool.Description == "" {
			t.Errorf("tool %s has empty description", tool.Name)
		}
		if tool.Annotations == nil {
			t.Errorf("tool %s has nil annotations", tool.Name)
			continue
		}
		ann := tool.Annotations
		if !ann.ReadOnlyHint {
			t.Errorf("tool %s ReadOnlyHint = false, want true", tool.Name)
		}
		if ann.DestructiveHint == nil || *ann.DestructiveHint {
			t.Errorf("tool %s DestructiveHint = %v, want false", tool.Name, ann.DestructiveHint)
		}
		if !ann.IdempotentHint {
			t.Errorf("tool %s IdempotentHint = false, want true", tool.Name)
		}
		if ann.OpenWorldHint == nil || !*ann.OpenWorldHint {
			t.Errorf("tool %s OpenWorldHint = %v, want true", tool.Name, ann.OpenWorldHint)
		}
		schema, ok := tool.InputSchema.(map[string]any)
		if !ok {
			t.Errorf("tool %s InputSchema type = %T, want map[string]any", tool.Name, tool.InputSchema)
			continue
		}
		if schema["type"] != "object" {
			t.Errorf("tool %s InputSchema.type = %v, want object", tool.Name, schema["type"])
		}
		if schema["additionalProperties"] != false {
			t.Errorf("tool %s InputSchema.additionalProperties = %v, want false", tool.Name, schema["additionalProperties"])
		}
	}
	slices.Sort(gotNames)
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("tools = %v, want %v", gotNames, wantNames)
	}
}

func TestAllElevenDiagnosticToolsSucceed(t *testing.T) {
	session := connectReadOnly(t, tools.Backend{Diagnostics: newStubDiagAPI()})
	ctx := t.Context()

	cases := []struct {
		name string
		args any
	}{
		{name: "unifi_config_map", args: map[string]any{}},
		{name: "unifi_active_clients", args: map[string]any{"query": "alpha", "network_id": testNet1, "offset": 0, "limit": 1}},
		{name: "unifi_firewall_policies", args: map[string]any{"enabled": true, "source_zone_id": testSrcZone, "destination_zone_id": testDstZone}},
		{name: "unifi_trace_endpoint", args: map[string]any{"identifier": "192.0.2.10"}},
		{name: "unifi_traffic_matching_lists", args: map[string]any{"site_id": testSite, "list_type": "PORTS", "include_references": false}},
		{name: "unifi_device_health", args: map[string]any{"site_id": testSite, "state": "ONLINE"}},
		{name: "unifi_wan_vpn_status", args: map[string]any{"site_id": testSite}},
		{name: "unifi_wifi_and_dns", args: map[string]any{"site_id": testSite}},
		{name: "unifi_audit_firewall", args: map[string]any{"site_id": testSite}},
		{name: "unifi_acl_rules", args: map[string]any{"site_id": testSite, "enabled": true}},
		{name: "unifi_audit_gateway", args: map[string]any{"site_id": testSite}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tc.name, Arguments: tc.args})
			if err != nil {
				t.Fatalf("CallTool(%s): %v", tc.name, err)
			}
			_ = decodeEnvelope(t, res)
		})
	}
}

func TestNullEmptyAndDefaultArguments(t *testing.T) {
	session := connectReadOnly(t, tools.Backend{Diagnostics: newStubDiagAPI()})
	ctx := t.Context()

	for _, tc := range []struct {
		name string
		args any
	}{
		{name: "nil_config_map", args: nil},
		{name: "empty_config_map", args: map[string]any{}},
		{name: "null_config_map", args: stdjson.RawMessage("null")},
		{name: "null_active_clients", args: stdjson.RawMessage("null")},
		{name: "explicit_null_fields_active_clients", args: stdjson.RawMessage(`{"query":null,"network_id":null,"offset":null,"limit":null}`)},
		{name: "null_traffic_lists", args: stdjson.RawMessage("null")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			toolName := "unifi_config_map"
			switch {
			case strings.Contains(tc.name, "active_clients"):
				toolName = "unifi_active_clients"
			case strings.Contains(tc.name, "traffic_lists"):
				toolName = "unifi_traffic_matching_lists"
			}
			res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: toolName, Arguments: tc.args})
			if err != nil {
				t.Fatalf("CallTool(%s): %v", toolName, err)
			}
			env := decodeEnvelope(t, res)
			if toolName == "unifi_active_clients" {
				pag, _ := env["pagination"].(map[string]any)
				if pag["offset"] != float64(0) || pag["limit"] != float64(100) {
					t.Fatalf("pagination = %#v, want offset=0 limit=100", pag)
				}
			}
			if toolName == "unifi_traffic_matching_lists" {
				sites, _ := env["sites"].([]any)
				site0, _ := sites[0].(map[string]any)
				lists, _ := site0["traffic_matching_lists"].([]any)
				list0, _ := lists[0].(map[string]any)
				if _, ok := list0["referencing_policies"]; !ok {
					t.Fatalf("expected include_references default true, got %#v", list0)
				}
			}
		})
	}
}

func TestInvalidArgumentsReturnInputInvalidWithoutEcho(t *testing.T) {
	session := connectReadOnly(t, tools.Backend{Diagnostics: newStubDiagAPI()})
	ctx := t.Context()

	cases := []struct {
		name string
		tool string
		args any
	}{
		{name: "unknown_key_config_map", tool: "unifi_config_map", args: stdjson.RawMessage(`{"unexpected":"secret-canary-input"}`)},
		{name: "unknown_key_active_clients", tool: "unifi_active_clients", args: stdjson.RawMessage(`{"bogus":"secret-canary-input"}`)},
		{name: "wrong_case_key", tool: "unifi_active_clients", args: stdjson.RawMessage(`{"OFFSET":1}`)},
		{name: "array_arguments", tool: "unifi_config_map", args: stdjson.RawMessage(`[1,2]`)},
		{name: "string_arguments", tool: "unifi_config_map", args: stdjson.RawMessage(`"secret-canary-input"`)},
		{name: "float_offset", tool: "unifi_active_clients", args: stdjson.RawMessage(`{"offset":1.5}`)},
		{name: "float_dot_zero_offset", tool: "unifi_active_clients", args: stdjson.RawMessage(`{"offset":1.0}`)},
		{name: "string_offset", tool: "unifi_active_clients", args: stdjson.RawMessage(`{"offset":"1"}`)},
		{name: "bool_limit", tool: "unifi_active_clients", args: stdjson.RawMessage(`{"limit":true}`)},
		{name: "negative_offset", tool: "unifi_active_clients", args: stdjson.RawMessage(`{"offset":-1}`)},
		{name: "zero_limit", tool: "unifi_active_clients", args: stdjson.RawMessage(`{"limit":0}`)},
		{name: "excess_limit", tool: "unifi_active_clients", args: stdjson.RawMessage(`{"limit":201}`)},
		{name: "bad_enabled_type", tool: "unifi_firewall_policies", args: stdjson.RawMessage(`{"enabled":"true"}`)},
		{name: "bad_include_refs_type", tool: "unifi_traffic_matching_lists", args: stdjson.RawMessage(`{"include_references":1}`)},
		{name: "missing_identifier", tool: "unifi_trace_endpoint", args: stdjson.RawMessage(`{}`)},
		{name: "null_identifier", tool: "unifi_trace_endpoint", args: stdjson.RawMessage(`{"identifier":null}`)},
		{name: "empty_identifier", tool: "unifi_trace_endpoint", args: stdjson.RawMessage(`{"identifier":"   "}`)},
		{name: "non_string_identifier", tool: "unifi_trace_endpoint", args: stdjson.RawMessage(`{"identifier":42}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tc.tool, Arguments: tc.args})
			if err != nil {
				t.Fatalf("CallTool(%s): %v", tc.tool, err)
			}
			if !res.IsError {
				t.Fatalf("expected IsError=true, got success: %s", resultText(t, res))
			}
			msg := resultText(t, res)
			if !strings.Contains(msg, unifi.CodeInputInvalid) {
				t.Fatalf("error = %q, want %s", msg, unifi.CodeInputInvalid)
			}
			if strings.Contains(msg, "secret-canary-input") {
				t.Fatalf("error leaked raw input: %q", msg)
			}
		})
	}
}

func TestErrorFormattingAndNilDiagnostics(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		want      string
		forbidden string
	}{
		{name: "api_error", err: unifi.NewError(unifi.CodeAuthFailed, "rejected"), want: unifi.CodeAuthFailed + ": rejected"},
		{name: "target_refused", err: &policy.TargetRefusedError{Detail: "protected"}, want: unifi.CodeTargetRefused + ": protected"},
		{name: "schema_error", err: &policy.SchemaError{Path: "source", Reason: "unsupported"}, want: unifi.CodeRuleUnsupported + ": invalid at source: unsupported"},
		{name: "scope_error", err: &policy.ScopeError{Path: "targets", Reason: "missing"}, want: unifi.CodeTargetRefused + ": invalid at targets: missing"},
		{name: "unknown_error", err: errors.New("internal-secret-boom"), want: unifi.CodeUpstreamUnavailable + ": tool call failed", forbidden: "internal-secret-boom"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := newStubDiagAPI()
			stub.setFault(tc.err, nil)
			session := connectReadOnly(t, tools.Backend{Diagnostics: stub})
			res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "unifi_config_map"})
			if err != nil {
				t.Fatalf("CallTool: %v", err)
			}
			if !res.IsError {
				t.Fatalf("expected IsError=true")
			}
			msg := resultText(t, res)
			if msg != tc.want {
				t.Fatalf("error = %q, want %q", msg, tc.want)
			}
			if tc.forbidden != "" && strings.Contains(msg, tc.forbidden) {
				t.Fatalf("error leaked %q: %q", tc.forbidden, msg)
			}
		})
	}

	t.Run("nil_diagnostics", func(t *testing.T) {
		session := connectReadOnly(t, tools.Backend{})
		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "unifi_config_map"})
		if err != nil {
			t.Fatalf("CallTool: %v", err)
		}
		if !res.IsError {
			t.Fatal("expected IsError=true")
		}
		if msg := resultText(t, res); !strings.Contains(msg, unifi.CodeAPINotConfigured) {
			t.Fatalf("error = %q, want %s", msg, unifi.CodeAPINotConfigured)
		}
	})
}

func TestPanicRecoveryLogsToStderrAndKeepsSessionAlive(t *testing.T) {
	var stderr bytes.Buffer
	stub := newStubDiagAPI()
	stub.setFault(nil, "synthetic-panic-sentinel")
	session := connectReadOnly(t, tools.Backend{Diagnostics: stub, Stderr: &stderr})

	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "unifi_config_map"})
	if err != nil {
		t.Fatalf("CallTool after panic: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected IsError=true on panic")
	}
	msg := resultText(t, res)
	if !strings.Contains(msg, unifi.CodeUpstreamUnavailable) {
		t.Fatalf("error = %q, want %s", msg, unifi.CodeUpstreamUnavailable)
	}
	if strings.Contains(msg, "synthetic-panic-sentinel") {
		t.Fatalf("panic detail leaked to client: %q", msg)
	}
	logOut := stderr.String()
	for _, want := range []string{"tool panic", "unifi_config_map", "synthetic-panic-sentinel", "stack"} {
		if !strings.Contains(logOut, want) {
			t.Errorf("stderr log missing %q: %s", want, logOut)
		}
	}

	stub.setFault(nil, nil)
	res2, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "unifi_config_map"})
	if err != nil {
		t.Fatalf("second CallTool failed: %v", err)
	}
	_ = decodeEnvelope(t, res2)
}

type workerPanicDiagAPI struct {
	*stubDiagAPI
	panicOnDetail bool
}

func (w *workerPanicDiagAPI) Get(ctx context.Context, path string, q url.Values) (map[string]any, error) {
	if w.panicOnDetail && strings.Contains(path, "/devices/"+testDev1) {
		panic("synthetic-worker-panic-sentinel")
	}
	return w.stubDiagAPI.Get(ctx, path, q)
}

func TestWorkerPanicRecoveryLogsToStderrAndKeepsSessionAlive(t *testing.T) {
	var stderr bytes.Buffer
	api := &workerPanicDiagAPI{stubDiagAPI: newStubDiagAPI(), panicOnDetail: true}
	session := connectReadOnly(t, tools.Backend{Diagnostics: api, Stderr: &stderr})

	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "unifi_device_health"})
	if err != nil {
		t.Fatalf("CallTool after worker panic: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected IsError=true on worker panic")
	}
	msg := resultText(t, res)
	if msg != unifi.CodeUpstreamUnavailable+": internal tool error" {
		t.Fatalf("error = %q, want %q", msg, unifi.CodeUpstreamUnavailable+": internal tool error")
	}
	if strings.Contains(msg, "synthetic-worker-panic-sentinel") {
		t.Fatalf("worker panic detail leaked to client: %q", msg)
	}
	logOut := stderr.String()
	for _, want := range []string{"tool worker panic", "unifi_device_health", "synthetic-worker-panic-sentinel", "stack"} {
		if !strings.Contains(logOut, want) {
			t.Errorf("stderr log missing %q: %s", want, logOut)
		}
	}

	api.panicOnDetail = false
	res2, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "unifi_device_health"})
	if err != nil {
		t.Fatalf("second CallTool failed: %v", err)
	}
	_ = decodeEnvelope(t, res2)
}
