package tools_test

import (
	"context"
	stdjson "encoding/json"
	json "encoding/json/v2"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/gatewayssh"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/tools"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

type stubGatewaySSH struct {
	lastGroup string
	failErr   error
}

func (s *stubGatewaySSH) Inspect(_ context.Context, group string) (map[string]any, error) {
	s.lastGroup = group
	if s.failErr != nil {
		return nil, s.failErr
	}
	return map[string]any{
		"schema":        gatewayssh.GatewayOSSchema,
		"observed_at":   "2026-06-01T10:20:30Z",
		"command_group": group,
		"output":        "ok:" + group,
		"truncated":     false,
	}, nil
}

func (s *stubGatewaySSH) Probe(_ context.Context) error {
	return s.failErr
}

func TestGatewaySSHToolNamesMatchCommandGroups(t *testing.T) {
	names := tools.GatewaySSHToolNames()
	groups := gatewayssh.CommandGroups()
	if len(names) != 7 || len(groups) != 7 {
		t.Fatalf("len(names)=%d len(groups)=%d, want 7", len(names), len(groups))
	}
	for i, group := range groups {
		want := "unifi_" + group
		if names[i] != want {
			t.Fatalf("names[%d]=%q, want %q", i, names[i], want)
		}
	}
	names[0] = "mutated"
	if tools.GatewaySSHToolNames()[0] != "unifi_device_info" {
		t.Fatal("GatewaySSHToolNames() did not return a clone")
	}
}

func TestGatewaySSHToolsRegistrationAcrossModes(t *testing.T) {
	impl := &mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}
	ctrl := firewall.NewController(newFakeControllerAPI(), newTestScope(true, nil), policy.ScopeOptions{})
	brk := newMTLSBroker(t, http.NotFoundHandler())
	sshStub := &stubGatewaySSH{}

	sshNames := tools.GatewaySSHToolNames()

	cases := []struct {
		name      string
		makeSrv   func(gatewayssh.Inspector) (*mcp.Server, error)
		baseCount int
		baseInst  string
	}{
		{
			name: "mode 1 readonly",
			makeSrv: func(g gatewayssh.Inspector) (*mcp.Server, error) {
				return tools.NewReadOnlyServer(impl, tools.Backend{Diagnostics: newStubDiagAPI(), GatewaySSH: g}), nil
			},
			baseCount: 11,
			baseInst:  tools.ReadOnlyInstructions,
		},
		{
			name: "mode 2 approval",
			makeSrv: func(g gatewayssh.Inspector) (*mcp.Server, error) {
				return tools.NewApprovalServer(impl, tools.Backend{Diagnostics: newStubDiagAPI(), Controller: ctrl, Broker: brk, GatewaySSH: g})
			},
			baseCount: 21,
			baseInst:  tools.ApprovalInstructions,
		},
		{
			name: "mode 3 direct",
			makeSrv: func(g gatewayssh.Inspector) (*mcp.Server, error) {
				return tools.NewDirectServer(impl, tools.Backend{Diagnostics: newStubDiagAPI(), Controller: ctrl, GatewaySSH: g})
			},
			baseCount: 19,
			baseInst:  tools.DirectInstructions,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name+"/disabled", func(t *testing.T) {
			srv, err := tc.makeSrv(nil)
			if err != nil {
				t.Fatal(err)
			}
			session := connectServer(t, srv)
			if got := session.InitializeResult().Instructions; got != tc.baseInst {
				t.Fatalf("instructions mismatch when disabled: got %q", got)
			}
			listed, err := session.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(listed.Tools) != tc.baseCount {
				t.Fatalf("tool count = %d, want %d", len(listed.Tools), tc.baseCount)
			}
			for _, tool := range listed.Tools {
				if slices.Contains(sshNames, tool.Name) {
					t.Fatalf("unexpected SSH tool %q registered when disabled", tool.Name)
				}
			}
		})

		t.Run(tc.name+"/enabled", func(t *testing.T) {
			srv, err := tc.makeSrv(sshStub)
			if err != nil {
				t.Fatal(err)
			}
			session := connectServer(t, srv)
			inst := session.InitializeResult().Instructions
			if !strings.HasPrefix(inst, tc.baseInst) || !strings.Contains(inst, gatewayssh.GatewayOSSchema) {
				t.Fatalf("instructions missing gateway SSH suffix: %q", inst)
			}
			listed, err := session.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(listed.Tools) != tc.baseCount+len(sshNames) {
				t.Fatalf("tool count = %d, want %d", len(listed.Tools), tc.baseCount+len(sshNames))
			}
			byName := make(map[string]*mcp.Tool, len(listed.Tools))
			for _, tool := range listed.Tools {
				byName[tool.Name] = tool
			}
			for _, name := range sshNames {
				tool, ok := byName[name]
				if !ok {
					t.Fatalf("missing SSH tool %q", name)
				}
				if tool.Title == "" || tool.Description == "" {
					t.Errorf("tool %s missing title or description", name)
				}
				if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint || !tool.Annotations.IdempotentHint {
					t.Errorf("tool %s unexpected annotations: %#v", name, tool.Annotations)
				}
				if tool.Annotations.DestructiveHint == nil || *tool.Annotations.DestructiveHint {
					t.Errorf("tool %s DestructiveHint must be false", name)
				}
				if tool.Annotations.OpenWorldHint == nil || !*tool.Annotations.OpenWorldHint {
					t.Errorf("tool %s OpenWorldHint must be true", name)
				}
				schema := asMap(t, tool.InputSchema, name+".InputSchema")
				if schema["type"] != "object" || schema["additionalProperties"] != false {
					t.Errorf("tool %s unexpected schema: %#v", name, schema)
				}
				props := asMap(t, schema["properties"], name+".properties")
				if len(props) != 0 {
					t.Errorf("tool %s expected zero properties, got %#v", name, props)
				}
			}
		})
	}
}

func TestGatewaySSHToolCallsValidationAndErrors(t *testing.T) {
	stub := &stubGatewaySSH{}
	session := connectReadOnly(t, tools.Backend{Diagnostics: newStubDiagAPI(), GatewaySSH: stub})
	ctx := t.Context()

	for _, name := range tools.GatewaySSHToolNames() {
		t.Run("call/"+name, func(t *testing.T) {
			res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{}})
			if err != nil {
				t.Fatalf("CallTool(%s): %v", name, err)
			}
			if res.IsError {
				t.Fatalf("unexpected error: %s", resultText(t, res))
			}
			if res.StructuredContent == nil {
				t.Fatalf("StructuredContent is nil")
			}
			raw, err := stdjson.Marshal(res.StructuredContent)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			wantGroup := strings.TrimPrefix(name, "unifi_")
			if got["schema"] != gatewayssh.GatewayOSSchema || got["command_group"] != wantGroup || got["output"] != "ok:"+wantGroup {
				t.Fatalf("unexpected envelope: %#v", got)
			}
			if stub.lastGroup != wantGroup {
				t.Fatalf("lastGroup = %q, want %q", stub.lastGroup, wantGroup)
			}
		})
	}

	t.Run("null args accepted", func(t *testing.T) {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "unifi_uptime", Arguments: stdjson.RawMessage("null")})
		if err != nil || res.IsError {
			t.Fatalf("expected success for null args: res=%v err=%v", res, err)
		}
	})

	t.Run("unknown arg rejected without echo", func(t *testing.T) {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "unifi_uptime", Arguments: stdjson.RawMessage(`{"host":"secret-host-canary"}`)})
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Fatal("expected IsError=true for unknown argument")
		}
		msg := resultText(t, res)
		if !strings.Contains(msg, unifi.CodeInputInvalid) || strings.Contains(msg, "secret-host-canary") {
			t.Fatalf("unexpected error message: %q", msg)
		}
	})

	t.Run("inspector error propagated", func(t *testing.T) {
		stub.failErr = unifi.NewError(unifi.CodeResponseInvalid, "gateway SSH output refused: sensitive material marker detected")
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "unifi_routes"})
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError || !strings.Contains(resultText(t, res), unifi.CodeResponseInvalid) {
			t.Fatalf("unexpected result: isError=%v text=%q", res.IsError, resultText(t, res))
		}
	})
}
