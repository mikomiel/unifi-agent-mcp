package tools

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	woSite    = "00000000-0000-4000-8000-000000000001"
	woSrcZone = "00000000-0000-4000-8000-000000000010"
	woDstZone = "00000000-0000-4000-8000-000000000011"
	woNewPol  = "00000000-0000-4000-8000-000000000199"
)

type panicAfterWriteAPI struct {
	panicOnPostWriteGet atomic.Bool
	panicOnGetCall      atomic.Int32
	getCalls            atomic.Int32
	writeSent           atomic.Bool
	writes              atomic.Int32
}

func (a *panicAfterWriteAPI) Get(_ context.Context, path string, _ url.Values) (map[string]any, error) {
	if target := a.panicOnGetCall.Load(); target > 0 && a.getCalls.Add(1) == target {
		panic("boom during recheck")
	}
	if a.writeSent.Load() && a.panicOnPostWriteGet.Load() {
		panic("boom during readback")
	}
	if strings.HasSuffix(path, "/ordering") {
		return map[string]any{
			"orderedFirewallPolicyIds": map[string]any{
				"beforeSystemDefined": []any{},
				"afterSystemDefined":  []any{},
			},
		}, nil
	}
	return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, HTTPStatus: http.StatusNotFound, Detail: "not found"}
}

func (a *panicAfterWriteAPI) Request(_ context.Context, method, path string, _ url.Values, body any) (map[string]any, error) {
	if method == http.MethodPost && strings.HasSuffix(path, "/firewall/policies") {
		a.writes.Add(1)
		a.writeSent.Store(true)
		return map[string]any{"id": woNewPol}, nil
	}
	return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, HTTPStatus: http.StatusNotFound, Detail: "not found"}
}

func connectInProcess(t *testing.T, server *mcp.Server) *mcp.ClientSession {
	t.Helper()
	ctx := t.Context()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.0-test"}, nil)
	st, ct := mcp.NewInMemoryTransports()
	ss, err := server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server.Connect: %v", err)
	}
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(func() {
		_ = cs.Close()
		_ = ss.Close()
	})
	return cs
}

func resultText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) != 1 {
		t.Fatalf("len(Content) = %d, want 1", len(res.Content))
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("Content[0] = %T, want *mcp.TextContent", res.Content[0])
	}
	return tc.Text
}

func parseLogLines(t *testing.T, raw string) []map[string]any {
	t.Helper()
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	var records []map[string]any
	for _, line := range strings.Split(trimmed, "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid stderr JSON line %q: %v", line, err)
		}
		records = append(records, rec)
	}
	return records
}

func newWriteTestServer(backend Backend, kind toolKind, handler toolHandler) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	registerWriteTool(srv, &mcp.Tool{
		Name:        "synthetic_write",
		Description: "Synthetic write tool for outcome tests.",
		InputSchema: objectSchema(nil, nil),
	}, backend, kind, handler)
	return srv
}

func TestWriteToolPanicAndMarshalOutcomes(t *testing.T) {
	cases := []struct {
		name           string
		kind           toolKind
		markAttempted  bool
		panicCall      bool
		wantCode       string
		wantUnknown    bool
		wantAttempted  bool
		wantLogMessage string
	}{
		{
			name:           "approval panic after dispatch",
			kind:           toolApprovalWrite,
			markAttempted:  true,
			panicCall:      true,
			wantCode:       unifi.CodeBrokerUnavailable,
			wantUnknown:    true,
			wantAttempted:  true,
			wantLogMessage: "tool panic",
		},
		{
			name:           "direct panic after dispatch",
			kind:           toolDirectWrite,
			markAttempted:  true,
			panicCall:      true,
			wantCode:       unifi.CodeReadbackUnverified,
			wantUnknown:    true,
			wantAttempted:  true,
			wantLogMessage: "tool panic",
		},
		{
			name:           "approval panic before dispatch",
			kind:           toolApprovalWrite,
			markAttempted:  false,
			panicCall:      true,
			wantCode:       unifi.CodeUpstreamUnavailable,
			wantUnknown:    false,
			wantAttempted:  false,
			wantLogMessage: "tool panic",
		},
		{
			name:           "direct panic before dispatch",
			kind:           toolDirectWrite,
			markAttempted:  false,
			panicCall:      true,
			wantCode:       unifi.CodeUpstreamUnavailable,
			wantUnknown:    false,
			wantAttempted:  false,
			wantLogMessage: "tool panic",
		},
		{
			name:           "approval marshal failure after dispatch",
			kind:           toolApprovalWrite,
			markAttempted:  true,
			panicCall:      false,
			wantCode:       unifi.CodeBrokerUnavailable,
			wantUnknown:    true,
			wantAttempted:  true,
			wantLogMessage: "tool result marshal failed",
		},
		{
			name:           "direct marshal failure after dispatch",
			kind:           toolDirectWrite,
			markAttempted:  true,
			panicCall:      false,
			wantCode:       unifi.CodeReadbackUnverified,
			wantUnknown:    true,
			wantAttempted:  true,
			wantLogMessage: "tool result marshal failed",
		},
		{
			name:           "approval marshal failure before dispatch",
			kind:           toolApprovalWrite,
			markAttempted:  false,
			panicCall:      false,
			wantCode:       unifi.CodeUpstreamUnavailable,
			wantUnknown:    false,
			wantAttempted:  false,
			wantLogMessage: "tool result marshal failed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			var shouldFail atomic.Bool
			shouldFail.Store(true)
			srv := newWriteTestServer(Backend{Stderr: &stderr}, tc.kind, func(ctx context.Context, _ []byte) (any, error) {
				if shouldFail.Load() {
					if tc.markAttempted {
						unifi.MarkWriteAttempted(ctx)
					}
					if tc.panicCall {
						panic("synthetic failure")
					}
					return make(chan int), nil
				}
				return map[string]any{"ok": true}, nil
			})
			session := connectInProcess(t, srv)

			res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "synthetic_write"})
			if err != nil {
				t.Fatalf("CallTool transport error: %v", err)
			}
			if !res.IsError {
				t.Fatal("expected IsError=true")
			}
			text := resultText(t, res)
			if !strings.HasPrefix(text, tc.wantCode+":") {
				t.Fatalf("text = %q, want prefix %q", text, tc.wantCode+":")
			}
			lower := strings.ToLower(text)
			if tc.wantUnknown {
				if !strings.Contains(lower, "outcome is unknown") || !strings.Contains(lower, "do not retry") {
					t.Fatalf("text = %q, want unknown-outcome and do-not-retry guidance", text)
				}
			} else if strings.Contains(lower, "outcome is unknown") {
				t.Fatalf("text = %q must not report unknown outcome before dispatch", text)
			}

			records := parseLogLines(t, stderr.String())
			if len(records) != 1 {
				t.Fatalf("stderr log lines = %d, want 1 (%q)", len(records), stderr.String())
			}
			rec := records[0]
			if rec["msg"] != tc.wantLogMessage {
				t.Fatalf("log msg = %v, want %q", rec["msg"], tc.wantLogMessage)
			}
			if rec["write_attempted"] != tc.wantAttempted {
				t.Fatalf("write_attempted = %v, want %v", rec["write_attempted"], tc.wantAttempted)
			}
			if tc.panicCall {
				stack, _ := rec["stack"].(string)
				if strings.TrimSpace(stack) == "" {
					t.Fatalf("expected non-empty stack in panic log: %v", rec)
				}
			}

			// Verify session remains usable on the next call.
			shouldFail.Store(false)
			next, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "synthetic_write"})
			if err != nil {
				t.Fatalf("follow-up CallTool transport error: %v", err)
			}
			if next.IsError {
				t.Fatalf("follow-up CallTool failed: %s", resultText(t, next))
			}
		})
	}
}

func TestDirectCreatePanicDuringReadBackReportsUnknownOutcome(t *testing.T) {
	var stderr bytes.Buffer
	api := &panicAfterWriteAPI{}
	api.panicOnPostWriteGet.Store(true)
	scope := &policy.PolicyScope{
		Targets: []policy.RuleTarget{
			{SiteID: woSite, SourceZone: woSrcZone, DestinationZone: woDstZone},
		},
		AllowReorder:          true,
		TrafficListSites:      []string{woSite},
		TrafficListExceptions: map[string]map[string]struct{}{},
	}
	ctrl := firewall.NewController(api, scope, policy.ScopeOptions{})
	srv, err := NewDirectServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}, Backend{
		Controller: ctrl,
		Stderr:     &stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	session := connectInProcess(t, srv)

	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "unifi_firewall_create_direct",
		Arguments: map[string]any{
			"site_id": woSite,
			"rule": map[string]any{
				"action":          map[string]any{"allowReturnTraffic": true, "type": "ALLOW"},
				"destination":     map[string]any{"zoneId": woDstZone},
				"ipProtocolScope": map[string]any{"ipVersion": "IPV4"},
				"loggingEnabled":  false,
				"name":            "Allow Test",
				"source":          map[string]any{"zoneId": woSrcZone},
			},
			"reason": "test panic during readback",
		},
	})
	if err != nil {
		t.Fatalf("CallTool transport error: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected IsError=true when readback panics")
	}
	if got := api.writes.Load(); got != 1 {
		t.Fatalf("controller writes = %d, want 1", got)
	}
	text := resultText(t, res)
	if !strings.HasPrefix(text, unifi.CodeReadbackUnverified+":") {
		t.Fatalf("text = %q, want prefix %s:", text, unifi.CodeReadbackUnverified)
	}
	lower := strings.ToLower(text)
	if !strings.Contains(lower, "outcome is unknown") || !strings.Contains(lower, "do not retry") {
		t.Fatalf("text = %q, want unknown-outcome and do-not-retry guidance", text)
	}

	var sawPanic, sawOutcome bool
	for _, rec := range parseLogLines(t, stderr.String()) {
		if rec["event"] == "unifi.direct.outcome" {
			sawOutcome = true
			if rec["operation"] != policy.OpCreate || rec["state"] != "uncertain" ||
				rec["code"] != unifi.CodeReadbackUnverified || rec["observed_policy_id"] != woNewPol ||
				rec["unscoped"] != false {
				t.Fatalf("unexpected direct outcome audit record: %v", rec)
			}
		}
		if rec["msg"] == "tool panic" {
			sawPanic = true
			if rec["write_attempted"] != true {
				t.Fatalf("write_attempted = %v, want true", rec["write_attempted"])
			}
			stack, _ := rec["stack"].(string)
			if strings.TrimSpace(stack) == "" {
				t.Fatalf("expected non-empty stack in panic log: %v", rec)
			}
		}
	}
	if !sawOutcome {
		t.Fatalf("expected unifi.direct.outcome log line in stderr: %q", stderr.String())
	}
	if !sawPanic {
		t.Fatalf("expected tool panic log line in stderr: %q", stderr.String())
	}

	// Verify session remains usable on the next call (a refused direct call needs no extra writes).
	next, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "unifi_firewall_create_direct",
		Arguments: map[string]any{
			"site_id": "not-a-uuid",
			"rule":    map[string]any{},
			"reason":  "verify server stays alive",
		},
	})
	if err != nil {
		t.Fatalf("follow-up CallTool transport error: %v", err)
	}
	if !next.IsError || !strings.HasPrefix(resultText(t, next), unifi.CodeInputInvalid+":") {
		t.Fatalf("follow-up CallTool = %q, want %s", resultText(t, next), unifi.CodeInputInvalid)
	}
}

func TestDirectCreatePanicBeforeSendEmitsRefusedAudit(t *testing.T) {
	var stderr bytes.Buffer
	api := &panicAfterWriteAPI{}
	api.panicOnGetCall.Store(2) // GET #1 is CreatePreview.Order; GET #2 is ExecuteDirect Recheck.Order.
	scope := &policy.PolicyScope{
		Targets: []policy.RuleTarget{
			{SiteID: woSite, SourceZone: woSrcZone, DestinationZone: woDstZone},
		},
		AllowReorder:          true,
		TrafficListSites:      []string{woSite},
		TrafficListExceptions: map[string]map[string]struct{}{},
	}
	ctrl := firewall.NewController(api, scope, policy.ScopeOptions{})
	srv, err := NewDirectServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}, Backend{
		Controller: ctrl,
		Stderr:     &stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	session := connectInProcess(t, srv)

	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "unifi_firewall_create_direct",
		Arguments: map[string]any{
			"site_id": woSite,
			"rule": map[string]any{
				"action":          map[string]any{"allowReturnTraffic": true, "type": "ALLOW"},
				"destination":     map[string]any{"zoneId": woDstZone},
				"ipProtocolScope": map[string]any{"ipVersion": "IPV4"},
				"loggingEnabled":  false,
				"name":            "Allow Test",
				"source":          map[string]any{"zoneId": woSrcZone},
			},
			"reason": "test panic before send",
		},
	})
	if err != nil {
		t.Fatalf("CallTool transport error: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected IsError=true when recheck panics")
	}
	if got := api.writes.Load(); got != 0 {
		t.Fatalf("controller writes = %d, want 0", got)
	}
	if text := resultText(t, res); !strings.HasPrefix(text, unifi.CodeUpstreamUnavailable+":") {
		t.Fatalf("text = %q, want prefix %s:", text, unifi.CodeUpstreamUnavailable)
	}
	var sawOutcome, sawPanic bool
	for _, rec := range parseLogLines(t, stderr.String()) {
		if rec["event"] == "unifi.direct.outcome" {
			sawOutcome = true
			if rec["state"] != "refused" || rec["code"] != unifi.CodeUpstreamUnavailable {
				t.Fatalf("unexpected direct outcome audit record: %v", rec)
			}
		}
		if rec["msg"] == "tool panic" {
			sawPanic = true
			if rec["write_attempted"] != false {
				t.Fatalf("write_attempted = %v, want false", rec["write_attempted"])
			}
		}
	}
	if !sawOutcome || !sawPanic {
		t.Fatalf("expected both unifi.direct.outcome and tool panic in stderr: %q", stderr.String())
	}
}
