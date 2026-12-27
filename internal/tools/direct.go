package tools

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

var directToolNames = []string{
	"unifi_firewall_create_direct",
	"unifi_firewall_update_direct",
	"unifi_firewall_delete_direct",
	"unifi_firewall_reorder_direct",
	"unifi_firewall_batch_direct",
	"unifi_traffic_list_create_direct",
	"unifi_traffic_list_update_direct",
	"unifi_traffic_list_delete_direct",
}

// DirectToolNames returns the Mode 3 direct mutation tool names.
func DirectToolNames() []string {
	return slices.Clone(directToolNames)
}

// NewDirectServer returns an MCP server exposing the 11 read-only diagnostic tools
// plus the 8 explicitly enabled Mode 3 direct firewall and traffic-list mutation tools (19 total).
func NewDirectServer(impl *mcp.Implementation, backend Backend) (*mcp.Server, error) {
	if backend.Controller == nil || backend.Broker != nil {
		return nil, unifi.NewError(unifi.CodeMCPConfig, "direct mode requires a controller and forbids a broker client")
	}
	server := mcp.NewServer(impl, &mcp.ServerOptions{
		Instructions: instructionsWithGatewaySSH(DirectInstructions, backend),
		Capabilities: &mcp.ServerCapabilities{
			Tools:   &mcp.ToolCapabilities{},
			Prompts: &mcp.PromptCapabilities{},
		},
	})
	registerDiagnosticTools(server, backend)
	registerGatewaySSHTools(server, backend)
	registerDirectTools(server, backend)
	registerPrompts(server, promptModeDirect)
	return server, nil
}

func runDirect(ctx context.Context, backend Backend, op, targetID, reason string, buildPreview func() (*policy.Proposal, error)) (any, error) {
	proposal, err := buildPreview()
	if err != nil {
		emitDirectRefusal(backend, op, targetID, reason, err)
		return nil, err
	}
	out := firewall.ExecuteDirect(ctx, backend.Controller, proposal, backend.Stderr, backend.now)
	if out.State == "refused" {
		return nil, unifi.NewError(out.Code, "direct operation refused")
	}
	return out, nil
}

func runDirectBatch(ctx context.Context, backend Backend, reason string, buildPreview func() (*policy.Proposal, error)) (any, error) {
	proposal, err := buildPreview()
	if err != nil {
		emitDirectRefusal(backend, policy.OpPolicyBatch, "", reason, err)
		return nil, err
	}
	out := firewall.ExecuteBatchDirect(ctx, backend.Controller, proposal, backend.Stderr, backend.now)
	if out.State == "refused" {
		return nil, unifi.NewError(out.Code, "direct operation refused")
	}
	return out, nil
}

func directArgRefusal(backend Backend, op string, rawTarget, rawReason jsontext.Value, err error) (any, error) {
	targetID, _ := decodeOptionalStringArg(rawTarget)
	reason, _ := decodeOptionalStringArg(rawReason)
	emitDirectRefusal(backend, op, targetID, reason, err)
	return nil, err
}

func emitDirectRefusal(backend Backend, op, targetID, reason string, err error) {
	if backend.Stderr == nil {
		return
	}
	record := map[string]any{
		"event":     "unifi.direct.outcome",
		"level":     "warning",
		"timestamp": backend.now().UTC().Format(time.RFC3339),
		"operation": op,
		"state":     "refused",
		"code":      directErrorCode(err),
		"unscoped":  backend.Controller.Unscoped(),
	}
	if safeReason := sanitizeDirectReason(reason); safeReason != "" {
		record["reason"] = safeReason
	}
	if normTarget, perr := policy.ParseUUID(targetID); perr == nil {
		record["target_id"] = normTarget
	}
	// Best-effort audit write on stderr; do not alter refusal error reporting.
	_ = runtime.WriteJSONLine(backend.Stderr, record)
}

func sanitizeDirectReason(reason string) string {
	trimmed := strings.TrimSpace(reason)
	n := utf8.RuneCountInString(trimmed)
	if n < 1 || n > 500 {
		return ""
	}
	return trimmed
}

func directErrorCode(err error) string {
	if code := unifi.CodeOf(err); code != "" {
		return code
	}
	if _, ok := errors.AsType[*policy.TargetRefusedError](err); ok {
		return unifi.CodeTargetRefused
	}
	if _, ok := errors.AsType[*policy.SchemaError](err); ok {
		return unifi.CodeRuleUnsupported
	}
	if _, ok := errors.AsType[*policy.ScopeError](err); ok {
		return unifi.CodeTargetRefused
	}
	return unifi.CodeInputInvalid
}

func registerDirectTools(server *mcp.Server, backend Backend) {
	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_firewall_create_direct",
		Title:       "Create Firewall Policy (Direct)",
		Description: "Directly create a disabled user-defined firewall policy with read-back verification.",
		InputSchema: createInputSchema(),
		Annotations: directAnnotations(),
	}, backend, toolDirectWrite, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID jsontext.Value `json:"site_id"`
			Rule   jsontext.Value `json:"rule"`
			Reason jsontext.Value `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			emitDirectRefusal(backend, policy.OpCreate, "", "", err)
			return nil, err
		}
		siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
		if err != nil {
			return directArgRefusal(backend, policy.OpCreate, nil, args.Reason, err)
		}
		rule, err := decodeObjectArg(args.Rule, "rule")
		if err != nil {
			return directArgRefusal(backend, policy.OpCreate, nil, args.Reason, err)
		}
		reason, err := decodeRequiredStringArg(args.Reason, "reason")
		if err != nil {
			return directArgRefusal(backend, policy.OpCreate, nil, args.Reason, err)
		}
		return runDirect(ctx, backend, policy.OpCreate, "", reason, func() (*policy.Proposal, error) {
			return backend.Controller.CreatePreview(ctx, siteID, rule, reason)
		})
	})

	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_firewall_update_direct",
		Title:       "Update Firewall Policy (Direct)",
		Description: "Directly update an existing user-defined firewall policy with read-back verification.",
		InputSchema: updateInputSchema(),
		Annotations: directAnnotations(),
	}, backend, toolDirectWrite, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID   jsontext.Value `json:"site_id"`
			PolicyID jsontext.Value `json:"policy_id"`
			Edit     jsontext.Value `json:"edit"`
			Reason   jsontext.Value `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			emitDirectRefusal(backend, policy.OpUpdate, "", "", err)
			return nil, err
		}
		siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
		if err != nil {
			return directArgRefusal(backend, policy.OpUpdate, args.PolicyID, args.Reason, err)
		}
		policyID, err := decodeRequiredStringArg(args.PolicyID, "policy_id")
		if err != nil {
			return directArgRefusal(backend, policy.OpUpdate, args.PolicyID, args.Reason, err)
		}
		edit, err := decodeObjectArg(args.Edit, "edit")
		if err != nil {
			return directArgRefusal(backend, policy.OpUpdate, args.PolicyID, args.Reason, err)
		}
		reason, err := decodeRequiredStringArg(args.Reason, "reason")
		if err != nil {
			return directArgRefusal(backend, policy.OpUpdate, args.PolicyID, args.Reason, err)
		}
		return runDirect(ctx, backend, policy.OpUpdate, policyID, reason, func() (*policy.Proposal, error) {
			return backend.Controller.ChangePreview(ctx, siteID, policyID, reason, edit)
		})
	})

	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_firewall_delete_direct",
		Title:       "Delete Firewall Policy (Direct)",
		Description: "Directly delete an existing user-defined firewall policy with read-back verification.",
		InputSchema: deleteInputSchema(),
		Annotations: directAnnotations(),
	}, backend, toolDirectWrite, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID   jsontext.Value `json:"site_id"`
			PolicyID jsontext.Value `json:"policy_id"`
			Reason   jsontext.Value `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			emitDirectRefusal(backend, policy.OpDelete, "", "", err)
			return nil, err
		}
		siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
		if err != nil {
			return directArgRefusal(backend, policy.OpDelete, args.PolicyID, args.Reason, err)
		}
		policyID, err := decodeRequiredStringArg(args.PolicyID, "policy_id")
		if err != nil {
			return directArgRefusal(backend, policy.OpDelete, args.PolicyID, args.Reason, err)
		}
		reason, err := decodeRequiredStringArg(args.Reason, "reason")
		if err != nil {
			return directArgRefusal(backend, policy.OpDelete, args.PolicyID, args.Reason, err)
		}
		return runDirect(ctx, backend, policy.OpDelete, policyID, reason, func() (*policy.Proposal, error) {
			return backend.Controller.ChangePreview(ctx, siteID, policyID, reason, nil)
		})
	})

	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_firewall_reorder_direct",
		Title:       "Reorder Firewall Policies (Direct)",
		Description: "Directly reorder user-defined firewall policies within a zone pair with read-back verification.",
		InputSchema: reorderInputSchema(),
		Annotations: directAnnotations(),
	}, backend, toolDirectWrite, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID          jsontext.Value `json:"site_id"`
			SourceZone      jsontext.Value `json:"source_zone"`
			DestinationZone jsontext.Value `json:"destination_zone"`
			Order           jsontext.Value `json:"order"`
			Reason          jsontext.Value `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			emitDirectRefusal(backend, policy.OpReorder, "", "", err)
			return nil, err
		}
		siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
		if err != nil {
			return directArgRefusal(backend, policy.OpReorder, nil, args.Reason, err)
		}
		srcZone, err := decodeRequiredStringArg(args.SourceZone, "source_zone")
		if err != nil {
			return directArgRefusal(backend, policy.OpReorder, nil, args.Reason, err)
		}
		dstZone, err := decodeRequiredStringArg(args.DestinationZone, "destination_zone")
		if err != nil {
			return directArgRefusal(backend, policy.OpReorder, nil, args.Reason, err)
		}
		order, err := decodeRuleOrderArg(args.Order)
		if err != nil {
			return directArgRefusal(backend, policy.OpReorder, nil, args.Reason, err)
		}
		reason, err := decodeRequiredStringArg(args.Reason, "reason")
		if err != nil {
			return directArgRefusal(backend, policy.OpReorder, nil, args.Reason, err)
		}
		return runDirect(ctx, backend, policy.OpReorder, "", reason, func() (*policy.Proposal, error) {
			return backend.Controller.ReorderPreview(ctx, siteID, srcZone, dstZone, order, reason)
		})
	})

	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_firewall_batch_direct",
		Title:       "Apply Firewall Policy Batch (Direct)",
		Description: "Directly apply a single-zone-pair batch of user-defined firewall policy mutations and optional final ordering with per-step read-back verification.",
		InputSchema: batchInputSchema(),
		Annotations: directAnnotations(),
	}, backend, toolDirectWrite, func(ctx context.Context, raw []byte) (any, error) {
		args, rawReason, err := decodeBatchCallArgs(raw)
		if err != nil {
			return directArgRefusal(backend, policy.OpPolicyBatch, nil, rawReason, err)
		}
		return runDirectBatch(ctx, backend, args.reason, func() (*policy.Proposal, error) {
			return backend.Controller.BatchPreview(ctx, args.siteID, args.srcZone, args.dstZone, args.steps, args.afterOrder, args.reason)
		})
	})

	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_traffic_list_create_direct",
		Title:       "Create Traffic List (Direct)",
		Description: "Directly create a traffic matching list with read-back verification.",
		InputSchema: listCreateInputSchema(),
		Annotations: directAnnotations(),
	}, backend, toolDirectWrite, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID      jsontext.Value `json:"site_id"`
			TrafficList jsontext.Value `json:"traffic_list"`
			Reason      jsontext.Value `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			emitDirectRefusal(backend, policy.OpTrafficListCreate, "", "", err)
			return nil, err
		}
		siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
		if err != nil {
			return directArgRefusal(backend, policy.OpTrafficListCreate, nil, args.Reason, err)
		}
		body, err := decodeObjectArg(args.TrafficList, "traffic_list")
		if err != nil {
			return directArgRefusal(backend, policy.OpTrafficListCreate, nil, args.Reason, err)
		}
		reason, err := decodeRequiredStringArg(args.Reason, "reason")
		if err != nil {
			return directArgRefusal(backend, policy.OpTrafficListCreate, nil, args.Reason, err)
		}
		return runDirect(ctx, backend, policy.OpTrafficListCreate, "", reason, func() (*policy.Proposal, error) {
			return backend.Controller.ListCreatePreview(ctx, siteID, body, reason)
		})
	})

	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_traffic_list_update_direct",
		Title:       "Update Traffic List (Direct)",
		Description: "Directly update a traffic matching list with read-back verification.",
		InputSchema: listUpdateInputSchema(),
		Annotations: directAnnotations(),
	}, backend, toolDirectWrite, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID      jsontext.Value `json:"site_id"`
			ListID      jsontext.Value `json:"list_id"`
			TrafficList jsontext.Value `json:"traffic_list"`
			Reason      jsontext.Value `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			emitDirectRefusal(backend, policy.OpTrafficListUpdate, "", "", err)
			return nil, err
		}
		siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
		if err != nil {
			return directArgRefusal(backend, policy.OpTrafficListUpdate, args.ListID, args.Reason, err)
		}
		listID, err := decodeRequiredStringArg(args.ListID, "list_id")
		if err != nil {
			return directArgRefusal(backend, policy.OpTrafficListUpdate, args.ListID, args.Reason, err)
		}
		body, err := decodeObjectArg(args.TrafficList, "traffic_list")
		if err != nil {
			return directArgRefusal(backend, policy.OpTrafficListUpdate, args.ListID, args.Reason, err)
		}
		reason, err := decodeRequiredStringArg(args.Reason, "reason")
		if err != nil {
			return directArgRefusal(backend, policy.OpTrafficListUpdate, args.ListID, args.Reason, err)
		}
		return runDirect(ctx, backend, policy.OpTrafficListUpdate, listID, reason, func() (*policy.Proposal, error) {
			return backend.Controller.ListUpdatePreview(ctx, siteID, listID, body, reason)
		})
	})

	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_traffic_list_delete_direct",
		Title:       "Delete Traffic List (Direct)",
		Description: "Directly delete an unreferenced traffic matching list with read-back verification.",
		InputSchema: listDeleteInputSchema(),
		Annotations: directAnnotations(),
	}, backend, toolDirectWrite, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID jsontext.Value `json:"site_id"`
			ListID jsontext.Value `json:"list_id"`
			Reason jsontext.Value `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			emitDirectRefusal(backend, policy.OpTrafficListDelete, "", "", err)
			return nil, err
		}
		siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
		if err != nil {
			return directArgRefusal(backend, policy.OpTrafficListDelete, args.ListID, args.Reason, err)
		}
		listID, err := decodeRequiredStringArg(args.ListID, "list_id")
		if err != nil {
			return directArgRefusal(backend, policy.OpTrafficListDelete, args.ListID, args.Reason, err)
		}
		reason, err := decodeRequiredStringArg(args.Reason, "reason")
		if err != nil {
			return directArgRefusal(backend, policy.OpTrafficListDelete, args.ListID, args.Reason, err)
		}
		return runDirect(ctx, backend, policy.OpTrafficListDelete, listID, reason, func() (*policy.Proposal, error) {
			return backend.Controller.ListDeletePreview(ctx, siteID, listID, reason)
		})
	})
}
