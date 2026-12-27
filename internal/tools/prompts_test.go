package tools_test

import (
	json "encoding/json/v2"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/tools"
)

func TestPromptNameHelpersReturnClones(t *testing.T) {
	cases := []struct {
		name string
		get  func() []string
		want int
	}{
		{"readonly", tools.ReadOnlyPromptNames, 9},
		{"approval", tools.ApprovalPromptNames, 10},
		{"direct", tools.DirectPromptNames, 9},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first := tc.get()
			if len(first) != tc.want {
				t.Fatalf("len = %d, want %d", len(first), tc.want)
			}
			first[0] = "mutated"
			if tc.get()[0] == "mutated" {
				t.Fatalf("%s did not return a clone", tc.name)
			}
		})
	}
}

func TestPromptsAndInstructionsAcrossModes(t *testing.T) {
	impl := &mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}
	ctrl := firewall.NewController(newFakeControllerAPI(), newTestScope(true, nil), policy.ScopeOptions{})
	brk := newMTLSBroker(t, http.NotFoundHandler())

	mode2Srv, err := tools.NewApprovalServer(impl, tools.Backend{Diagnostics: newStubDiagAPI(), Controller: ctrl, Broker: brk})
	if err != nil {
		t.Fatal(err)
	}
	mode3Srv, err := tools.NewDirectServer(impl, tools.Backend{Diagnostics: newStubDiagAPI(), Controller: ctrl})
	if err != nil {
		t.Fatal(err)
	}

	modes := []struct {
		name         string
		srv          *mcp.Server
		wantInst     string
		wantPrompts  []string
		wantPlanText string
		hasRecover   bool
	}{
		{
			name:         "mode 1 readonly",
			srv:          tools.NewReadOnlyServer(impl, tools.Backend{Diagnostics: newStubDiagAPI()}),
			wantInst:     tools.ReadOnlyInstructions,
			wantPrompts:  tools.ReadOnlyPromptNames(),
			wantPlanText: "Mode 1 (Read-Only)",
			hasRecover:   false,
		},
		{
			name:         "mode 2 approval",
			srv:          mode2Srv,
			wantInst:     tools.ApprovalInstructions,
			wantPrompts:  tools.ApprovalPromptNames(),
			wantPlanText: "unifi_firewall_batch_request",
			hasRecover:   true,
		},
		{
			name:         "mode 3 direct",
			srv:          mode3Srv,
			wantInst:     tools.DirectInstructions,
			wantPrompts:  tools.DirectPromptNames(),
			wantPlanText: "unifi_firewall_batch_direct",
			hasRecover:   false,
		},
	}

	if tools.ServerInstructions != tools.ReadOnlyInstructions {
		t.Fatalf("ServerInstructions must alias ReadOnlyInstructions")
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			session := connectServer(t, tc.srv)
			ctx := t.Context()

			if got := session.InitializeResult().Instructions; got != tc.wantInst {
				t.Fatalf("instructions mismatch: got %q", got)
			}
			for _, forbidden := range []string{"PRIVATE KEY", "Bearer ", "UNIFI_NETWORK_API_KEY="} {
				if strings.Contains(tc.wantInst, forbidden) {
					t.Errorf("instructions contain forbidden token %q", forbidden)
				}
			}

			listed, err := session.ListPrompts(ctx, nil)
			if err != nil {
				t.Fatalf("ListPrompts: %v", err)
			}
			want := slices.Clone(tc.wantPrompts)
			slices.Sort(want)
			got := make([]string, 0, len(listed.Prompts))
			for _, p := range listed.Prompts {
				got = append(got, p.Name)
				if p.Title == "" {
					t.Errorf("prompt %s has empty title", p.Name)
				}
				if p.Description == "" {
					t.Errorf("prompt %s has empty description", p.Name)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Fatalf("prompts = %v, want %v", got, want)
			}

			sampleArgs := map[string]map[string]string{
				"audit-firewall":            {"site_id": testSite},
				"trace-client":              {"identifier": "192.0.2.42", "destination": "198.51.100.10:443"},
				"device-health-check":       {"site_id": testSite, "state": "OFFLINE"},
				"plan-firewall-change":      {"goal": "Allow 192.0.2.42 to TCP 443", "site_id": testSite},
				"audit-gateway":             {"site_id": testSite},
				"audit-vpn-isolation":       {"site_id": testSite, "tunnel_name": "Branch Tunnel"},
				"audit-wifi-and-physical":   {"site_id": testSite},
				"audit-iot-segmentation":    {"site_id": testSite, "iot_zone": "IoT"},
				"plan-mode2-migration":      {"site_id": testSite},
				"recover-uncertain-request": {"request_id": "00000000-0000-4000-8000-000000000999"},
			}
			for _, name := range want {
				res, err := session.GetPrompt(ctx, &mcp.GetPromptParams{Name: name, Arguments: sampleArgs[name]})
				if err != nil {
					t.Fatalf("GetPrompt(%s): %v", name, err)
				}
				if len(res.Messages) != 1 || res.Messages[0].Role != "user" {
					t.Fatalf("GetPrompt(%s) unexpected messages: %#v", name, res.Messages)
				}
				tcText, ok := res.Messages[0].Content.(*mcp.TextContent)
				if !ok || tcText.Text == "" {
					t.Fatalf("GetPrompt(%s) empty text content", name)
				}
				if name == "plan-firewall-change" && !strings.Contains(tcText.Text, tc.wantPlanText) {
					t.Errorf("plan-firewall-change text missing %q: %s", tc.wantPlanText, tcText.Text)
				}
				if name == "audit-iot-segmentation" && !strings.Contains(tcText.Text, tc.wantPlanText) {
					t.Errorf("audit-iot-segmentation text missing %q: %s", tc.wantPlanText, tcText.Text)
				}
				if name == "recover-uncertain-request" && !strings.Contains(tcText.Text, "result.batch") {
					t.Errorf("recover-uncertain-request missing result.batch guidance")
				}
			}

			if !tc.hasRecover {
				if _, err := session.GetPrompt(ctx, &mcp.GetPromptParams{
					Name:      "recover-uncertain-request",
					Arguments: map[string]string{"request_id": "00000000-0000-4000-8000-000000000999"},
				}); err == nil {
					t.Fatalf("expected recover-uncertain-request to be unavailable in %s", tc.name)
				}
			}

			if _, err := session.GetPrompt(ctx, &mcp.GetPromptParams{
				Name:      "trace-client",
				Arguments: map[string]string{"identifier": "   "},
			}); err == nil {
				t.Fatalf("expected whitespace-only required arg rejection")
			}

			if _, err := session.GetPrompt(ctx, &mcp.GetPromptParams{
				Name:      "plan-firewall-change",
				Arguments: map[string]string{"goal": strings.Repeat("a", 501)},
			}); err == nil {
				t.Fatalf("expected overlong argument rejection")
			}
		})
	}
}

func asMap(t *testing.T, v any, label string) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s type = %T, want map[string]any", label, v)
	}
	return m
}

func stringEnumValues(t *testing.T, v any, label string) []string {
	t.Helper()
	switch arr := v.(type) {
	case []string:
		return arr
	case []any:
		out := make([]string, 0, len(arr))
		for _, item := range arr {
			s, ok := item.(string)
			if !ok {
				t.Fatalf("%s enum element type = %T, want string", label, item)
			}
			out = append(out, s)
		}
		return out
	default:
		t.Fatalf("%s enum type = %T", label, v)
		return nil
	}
}

func TestTypedWriteSchemasAndListToolsSizeBudget(t *testing.T) {
	impl := &mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}
	ctrl := firewall.NewController(newFakeControllerAPI(), newTestScope(true, nil), policy.ScopeOptions{})
	brk := newMTLSBroker(t, http.NotFoundHandler())

	// Mode 1 payload size check.
	roSession := connectServer(t, tools.NewReadOnlyServer(impl, tools.Backend{Diagnostics: newStubDiagAPI()}))
	roListed, err := roSession.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	roBytes, err := json.Marshal(roListed)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("mode 1 tools/list = %d bytes", len(roBytes))
	if len(roBytes) > 6*1024 {
		t.Fatalf("mode 1 tools/list = %d bytes, want <= 6144", len(roBytes))
	}

	// Mode 2 typed schema & size check.
	appSrv, err := tools.NewApprovalServer(impl, tools.Backend{Diagnostics: newStubDiagAPI(), Controller: ctrl, Broker: brk})
	if err != nil {
		t.Fatal(err)
	}
	appSession := connectServer(t, appSrv)
	appListed, err := appSession.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	appBytes, err := json.Marshal(appListed)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("mode 2 tools/list = %d bytes", len(appBytes))
	if len(appBytes) > 32*1024 {
		t.Fatalf("mode 2 tools/list = %d bytes, want <= 32768", len(appBytes))
	}

	// Mode 3 payload size check.
	dirSrv, err := tools.NewDirectServer(impl, tools.Backend{Diagnostics: newStubDiagAPI(), Controller: ctrl})
	if err != nil {
		t.Fatal(err)
	}
	dirSession := connectServer(t, dirSrv)
	dirListed, err := dirSession.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	dirBytes, err := json.Marshal(dirListed)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("mode 3 tools/list = %d bytes", len(dirBytes))
	if len(dirBytes) > 32*1024 {
		t.Fatalf("mode 3 tools/list = %d bytes, want <= 32768", len(dirBytes))
	}

	byName := make(map[string]*mcp.Tool, len(appListed.Tools))
	for _, tool := range appListed.Tools {
		byName[tool.Name] = tool
	}

	// Check create rule schema.
	createProps := asMap(t, asMap(t, byName["unifi_firewall_create_request"].InputSchema, "create")["properties"], "create.properties")
	ruleSchema := asMap(t, createProps["rule"], "rule")
	if ruleSchema["additionalProperties"] != false {
		t.Fatalf("rule.additionalProperties = %v, want false", ruleSchema["additionalProperties"])
	}
	ruleProps := asMap(t, ruleSchema["properties"], "rule.properties")
	if _, hasEnabled := ruleProps["enabled"]; hasEnabled {
		t.Fatalf("rule schema must omit enabled on create")
	}
	srcTF := asMap(t, asMap(t, asMap(t, ruleProps["source"], "source")["properties"], "source.properties")["trafficFilter"], "source.trafficFilter")
	srcTypes := stringEnumValues(t, asMap(t, asMap(t, srcTF["properties"], "srcTF.properties")["type"], "srcTF.type")["enum"], "source types")
	if !slices.Contains(srcTypes, "MAC_ADDRESS") {
		t.Fatalf("source trafficFilter must allow MAC_ADDRESS: %v", srcTypes)
	}
	dstTF := asMap(t, asMap(t, asMap(t, ruleProps["destination"], "destination")["properties"], "destination.properties")["trafficFilter"], "destination.trafficFilter")
	dstTypes := stringEnumValues(t, asMap(t, asMap(t, dstTF["properties"], "dstTF.properties")["type"], "dstTF.type")["enum"], "destination types")
	if slices.Contains(dstTypes, "MAC_ADDRESS") {
		t.Fatalf("destination trafficFilter must exclude MAC_ADDRESS: %v", dstTypes)
	}

	// Check edit schema.
	updateProps := asMap(t, asMap(t, byName["unifi_firewall_update_request"].InputSchema, "update")["properties"], "update.properties")
	editSchema := asMap(t, updateProps["edit"], "edit")
	if editSchema["additionalProperties"] != false {
		t.Fatalf("edit.additionalProperties = %v, want false", editSchema["additionalProperties"])
	}
	editProps := asMap(t, editSchema["properties"], "edit.properties")
	for _, wantKey := range []string{"sourceTrafficFilter", "destinationTrafficFilter", "clear", "enabled", "reportFlowEnabled"} {
		if _, ok := editProps[wantKey]; !ok {
			t.Errorf("edit schema missing %s", wantKey)
		}
	}
	clearEnum := stringEnumValues(t, asMap(t, asMap(t, editProps["clear"], "edit.clear")["items"], "clear.items")["enum"], "clear.enum")
	wantClear := []string{"description", "connectionStateFilter", "ipsecFilter", "schedule", "sourceTrafficFilter", "destinationTrafficFilter", "reportFlowEnabled"}
	if !slices.Equal(clearEnum, wantClear) {
		t.Fatalf("clear enum = %v, want %v", clearEnum, wantClear)
	}

	// Check traffic_list schema.
	listProps := asMap(t, asMap(t, byName["unifi_traffic_list_create_request"].InputSchema, "listCreate")["properties"], "listCreate.properties")
	tlSchema := asMap(t, listProps["traffic_list"], "traffic_list")
	if tlSchema["additionalProperties"] != false {
		t.Fatalf("traffic_list.additionalProperties = %v, want false", tlSchema["additionalProperties"])
	}
	tlProps := asMap(t, tlSchema["properties"], "traffic_list.properties")
	tlTypes := stringEnumValues(t, asMap(t, tlProps["type"], "traffic_list.type")["enum"], "traffic_list.type.enum")
	if !slices.Equal(tlTypes, []string{"PORTS", "IPV4_ADDRESSES", "IPV6_ADDRESSES"}) {
		t.Fatalf("traffic_list types = %v", tlTypes)
	}
	itemTypes := stringEnumValues(t, asMap(t, asMap(t, asMap(t, tlProps["items"], "items")["items"], "items.items")["properties"], "item.properties")["type"].(map[string]any)["enum"], "item.type.enum")
	if !slices.Equal(itemTypes, []string{"PORT_NUMBER", "PORT_NUMBER_RANGE", "IP_ADDRESS", "SUBNET", "IP_ADDRESS_RANGE"}) {
		t.Fatalf("traffic_list item types = %v", itemTypes)
	}

	// Check batch steps embed typed rule and edit schemas.
	batchProps := asMap(t, asMap(t, byName["unifi_firewall_batch_request"].InputSchema, "batch")["properties"], "batch.properties")
	oneOf := asMap(t, asMap(t, batchProps["steps"], "steps")["items"], "steps.items")["oneOf"].([]any)
	createStepProps := asMap(t, asMap(t, oneOf[0], "createStep")["properties"], "createStep.properties")
	if asMap(t, createStepProps["rule"], "batch.rule")["additionalProperties"] != false {
		t.Fatalf("batch create step rule schema is not closed")
	}
	updateStepProps := asMap(t, asMap(t, oneOf[1], "updateStep")["properties"], "updateStep.properties")
	if asMap(t, updateStepProps["edit"], "batch.edit")["additionalProperties"] != false {
		t.Fatalf("batch update step edit schema is not closed")
	}
}
