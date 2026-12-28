package cli_test

import (
	json "encoding/json/v2"
	"net/url"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/cli"
	"github.com/mikomiel/unifi-agent-mcp/internal/tools"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

func TestDemoClientAllReadOnlyTools(t *testing.T) {
	ctx := t.Context()
	demo := cli.NewDemoClient()
	srv := tools.NewReadOnlyServer(&mcp.Implementation{Name: "unifi-agent-mcp", Version: "demo"}, tools.Backend{
		Diagnostics: demo,
	})
	st, ct := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer func() { _ = ss.Close() }()

	mc := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	cs, err := mc.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer func() { _ = cs.Close() }()

	argsByTool := map[string]map[string]any{
		"unifi_config_map":             {},
		"unifi_active_clients":         {},
		"unifi_firewall_policies":      {"source_zone_id": "00000000-0000-4000-8000-000000000202", "destination_zone_id": "00000000-0000-4000-8000-000000000203"},
		"unifi_trace_endpoint":         {"identifier": "Workstation-Demo"},
		"unifi_traffic_matching_lists": {"include_references": true},
		"unifi_device_health":          {},
		"unifi_wan_vpn_status":         {},
		"unifi_wifi_and_dns":           {},
		"unifi_acl_rules":              {},
		"unifi_audit_firewall":         {},
		"unifi_audit_gateway":          {},
	}

	toolNames := tools.DiagnosticToolNames()
	if len(toolNames) != 11 {
		t.Fatalf("expected 11 diagnostic tools, got %d", len(toolNames))
	}
	for _, name := range toolNames {
		t.Run(name, func(t *testing.T) {
			res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: argsByTool[name]})
			if err != nil || res.IsError || len(res.Content) == 0 {
				t.Fatalf("CallTool(%s) err=%v isError=%v content=%v", name, err, res.IsError, res.Content)
			}
			txt, ok := res.Content[0].(*mcp.TextContent)
			if !ok {
				t.Fatalf("unexpected content type %T", res.Content[0])
			}
			var env map[string]any
			if err := json.Unmarshal([]byte(txt.Text), &env); err != nil {
				t.Fatalf("unmarshal %s: %v", name, err)
			}
			if env["schema"] != unifi.APISchema {
				t.Fatalf("%s schema = %v, want %s", name, env["schema"], unifi.APISchema)
			}
			if env["partial"] != false {
				t.Fatalf("%s partial = %v, want false (unavailable=%v truncated=%v)", name, env["partial"], env["unavailable_relations"], env["truncated"])
			}
			if name == "unifi_audit_firewall" || name == "unifi_audit_gateway" {
				findings, _ := env["findings"].([]any)
				if len(findings) == 0 {
					t.Fatalf("%s returned empty findings", name)
				}
			}
		})
	}
}

func TestDemoClientIsolationPaginationAndFilter(t *testing.T) {
	ctx := t.Context()
	demo := cli.NewDemoClient()

	info, err := demo.Get(ctx, "/v1/info", nil)
	if err != nil {
		t.Fatalf("Get /v1/info: %v", err)
	}
	info["applicationVersion"] = "mutated"
	info2, err := demo.Get(ctx, "/v1/info", nil)
	if err != nil || info2["applicationVersion"] != "11.0.24" {
		t.Fatalf("demo state mutated: %v err=%v", info2, err)
	}

	page, err := demo.GetAll(ctx, "/v1/sites/00000000-0000-4000-8000-000000000001/clients", url.Values{"offset": {"1"}, "limit": {"2"}})
	if err != nil || len(page.Items) != 2 || page.Total != 4 || !page.Truncated {
		t.Fatalf("unexpected page: %+v err=%v", page, err)
	}
	page.Items[0]["name"] = "tampered"
	page2, err := demo.GetAll(ctx, "/v1/sites/00000000-0000-4000-8000-000000000001/clients", url.Values{"offset": {"1"}, "limit": {"1"}})
	if err != nil || page2.Items[0]["name"] == "tampered" {
		t.Fatalf("collection state mutated: %+v err=%v", page2, err)
	}

	filtered, err := demo.GetAllFiltered(ctx, "/v1/sites/00000000-0000-4000-8000-000000000001/firewall/policies", "and(source.zoneId.eq('00000000-0000-4000-8000-000000000202'),destination.zoneId.eq('00000000-0000-4000-8000-000000000203'))")
	if err != nil || len(filtered.Items) != 3 {
		t.Fatalf("filtered policies = %d err=%v, want 3", len(filtered.Items), err)
	}

	if _, err := demo.Get(ctx, "/v1/unknown", nil); unifi.CodeOf(err) != unifi.CodeAPIUnsupported {
		t.Fatalf("expected UNIFI_API_UNSUPPORTED, got %v", err)
	}
}
