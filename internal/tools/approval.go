package tools

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

var approvalToolNames = []string{
	"unifi_firewall_create_request",
	"unifi_firewall_update_request",
	"unifi_firewall_delete_request",
	"unifi_firewall_reorder_request",
	"unifi_traffic_list_create_request",
	"unifi_traffic_list_update_request",
	"unifi_traffic_list_delete_request",
	"unifi_firewall_request_status",
	"unifi_firewall_list_requests",
}

// ApprovalToolNames returns the Mode 2 approval, status, and listing tool names.
func ApprovalToolNames() []string {
	return slices.Clone(approvalToolNames)
}

// NewApprovalServer returns an MCP server exposing the 9 read-only diagnostic tools
// plus the 9 Mode 2 approval proposal, status, and request listing tools.
func NewApprovalServer(impl *mcp.Implementation, backend Backend) (*mcp.Server, error) {
	if backend.Controller == nil || backend.Broker == nil {
		return nil, unifi.NewError(unifi.CodeMCPConfig, "approval mode requires controller and broker clients")
	}
	server := mcp.NewServer(impl, &mcp.ServerOptions{
		Instructions: ServerInstructions,
		Capabilities: &mcp.ServerCapabilities{
			Tools: &mcp.ToolCapabilities{},
		},
	})
	registerDiagnosticTools(server, backend)
	registerApprovalTools(server, backend)
	return server, nil
}

func stringIDProp(description string) map[string]any {
	return map[string]any{
		"type":        "string",
		"minLength":   1,
		"description": description,
	}
}

func reasonProp() map[string]any {
	return map[string]any{
		"type":        "string",
		"minLength":   1,
		"maxLength":   500,
		"description": "Human-readable reason for the proposed change (1-500 characters).",
	}
}

func freeformObjectProp(description string) map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": true,
		"description":          description,
	}
}

func createInputSchema() map[string]any {
	return objectSchema(map[string]any{
		"site_id": stringIDProp("Target UniFi site UUID."),
		"rule":    freeformObjectProp("Firewall policy fields for a new user-defined rule (created disabled)."),
		"reason":  reasonProp(),
	}, []string{"site_id", "rule", "reason"})
}

func updateInputSchema() map[string]any {
	return objectSchema(map[string]any{
		"site_id":   stringIDProp("Target UniFi site UUID."),
		"policy_id": stringIDProp("Target user-defined firewall policy UUID."),
		"edit":      freeformObjectProp("Partial firewall policy edit object."),
		"reason":    reasonProp(),
	}, []string{"site_id", "policy_id", "edit", "reason"})
}

func deleteInputSchema() map[string]any {
	return objectSchema(map[string]any{
		"site_id":   stringIDProp("Target UniFi site UUID."),
		"policy_id": stringIDProp("Target user-defined firewall policy UUID."),
		"reason":    reasonProp(),
	}, []string{"site_id", "policy_id", "reason"})
}

func reorderInputSchema() map[string]any {
	stringList := map[string]any{
		"type":  "array",
		"items": map[string]any{"type": "string", "minLength": 1},
	}
	return objectSchema(map[string]any{
		"site_id":          stringIDProp("Target UniFi site UUID."),
		"source_zone":      stringIDProp("Source firewall zone UUID."),
		"destination_zone": stringIDProp("Destination firewall zone UUID."),
		"order": objectSchema(map[string]any{
			"beforeSystemDefined": stringList,
			"afterSystemDefined":  stringList,
		}, []string{"beforeSystemDefined", "afterSystemDefined"}),
		"reason": reasonProp(),
	}, []string{"site_id", "source_zone", "destination_zone", "order", "reason"})
}

func listCreateInputSchema() map[string]any {
	return objectSchema(map[string]any{
		"site_id":      stringIDProp("Target UniFi site UUID."),
		"traffic_list": freeformObjectProp("Traffic matching list body with name, type, and items."),
		"reason":       reasonProp(),
	}, []string{"site_id", "traffic_list", "reason"})
}

func listUpdateInputSchema() map[string]any {
	return objectSchema(map[string]any{
		"site_id":      stringIDProp("Target UniFi site UUID."),
		"list_id":      stringIDProp("Target traffic matching list UUID."),
		"traffic_list": freeformObjectProp("Replacement traffic matching list body with name, type, and items."),
		"reason":       reasonProp(),
	}, []string{"site_id", "list_id", "traffic_list", "reason"})
}

func listDeleteInputSchema() map[string]any {
	return objectSchema(map[string]any{
		"site_id": stringIDProp("Target UniFi site UUID."),
		"list_id": stringIDProp("Target unreferenced traffic matching list UUID."),
		"reason":  reasonProp(),
	}, []string{"site_id", "list_id", "reason"})
}

func decodeObjectArg(raw jsontext.Value, field string) (map[string]any, error) {
	if isOmittedOrNull(raw) {
		return nil, unifi.NewError(unifi.CodeInputInvalid, field+" must be an object")
	}
	obj, err := policy.DecodeStrictObject(bytes.TrimSpace(raw))
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, field+" must be a valid JSON object")
	}
	return obj, nil
}

func decodeRuleOrderArg(raw jsontext.Value) (policy.RuleOrder, error) {
	if isOmittedOrNull(raw) {
		return policy.RuleOrder{}, unifi.NewError(unifi.CodeInputInvalid, "order must be an object")
	}
	trimmed := bytes.TrimSpace(raw)
	dec := jsontext.NewDecoder(bytes.NewReader(trimmed))
	if dec.PeekKind() != '{' {
		return policy.RuleOrder{}, unifi.NewError(unifi.CodeInputInvalid, "order must be an object")
	}
	var rawOrder struct {
		Before jsontext.Value `json:"beforeSystemDefined"`
		After  jsontext.Value `json:"afterSystemDefined"`
	}
	if err := json.Unmarshal(trimmed, &rawOrder, json.RejectUnknownMembers(true)); err != nil {
		return policy.RuleOrder{}, unifi.NewError(unifi.CodeInputInvalid, "order must be a valid object")
	}
	before, err := decodeStringArrayArg(rawOrder.Before, "order.beforeSystemDefined")
	if err != nil {
		return policy.RuleOrder{}, err
	}
	after, err := decodeStringArrayArg(rawOrder.After, "order.afterSystemDefined")
	if err != nil {
		return policy.RuleOrder{}, err
	}
	return policy.RuleOrder{
		BeforeSystemDefined: before,
		AfterSystemDefined:  after,
	}, nil
}

func decodeStringArrayArg(raw jsontext.Value, field string) ([]string, error) {
	if isOmittedOrNull(raw) {
		return nil, unifi.NewError(unifi.CodeInputInvalid, field+" must be an array of strings")
	}
	trimmed := bytes.TrimSpace(raw)
	dec := jsontext.NewDecoder(bytes.NewReader(trimmed))
	if dec.PeekKind() != '[' {
		return nil, unifi.NewError(unifi.CodeInputInvalid, field+" must be an array of strings")
	}
	var rawItems []jsontext.Value
	if err := json.Unmarshal(trimmed, &rawItems); err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, field+" must be an array of strings")
	}
	out := make([]string, 0, len(rawItems))
	for _, item := range rawItems {
		itemTrimmed := bytes.TrimSpace(item)
		itemDec := jsontext.NewDecoder(bytes.NewReader(itemTrimmed))
		if itemDec.PeekKind() != '"' {
			return nil, unifi.NewError(unifi.CodeInputInvalid, field+" must be an array of strings")
		}
		var s string
		if err := json.Unmarshal(itemTrimmed, &s); err != nil {
			return nil, unifi.NewError(unifi.CodeInputInvalid, field+" must be an array of strings")
		}
		out = append(out, s)
	}
	return out, nil
}

func submitProposal(ctx context.Context, backend Backend, proposal *policy.Proposal, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	return backend.Broker.Submit(ctx, proposal.ToMap())
}

func registerApprovalTools(server *mcp.Server, backend Backend) {
	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_firewall_create_request",
		Description: "Queue an approval request to create a disabled user-defined firewall policy.",
		InputSchema: createInputSchema(),
		Annotations: proposalAnnotations(),
	}, backend, toolApprovalWrite, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID jsontext.Value `json:"site_id"`
			Rule   jsontext.Value `json:"rule"`
			Reason jsontext.Value `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
		if err != nil {
			return nil, err
		}
		rule, err := decodeObjectArg(args.Rule, "rule")
		if err != nil {
			return nil, err
		}
		reason, err := decodeRequiredStringArg(args.Reason, "reason")
		if err != nil {
			return nil, err
		}
		proposal, err := backend.Controller.CreatePreview(ctx, siteID, rule, reason)
		return submitProposal(ctx, backend, proposal, err)
	})

	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_firewall_update_request",
		Description: "Queue an approval request to update an existing user-defined firewall policy.",
		InputSchema: updateInputSchema(),
		Annotations: proposalAnnotations(),
	}, backend, toolApprovalWrite, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID   jsontext.Value `json:"site_id"`
			PolicyID jsontext.Value `json:"policy_id"`
			Edit     jsontext.Value `json:"edit"`
			Reason   jsontext.Value `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
		if err != nil {
			return nil, err
		}
		policyID, err := decodeRequiredStringArg(args.PolicyID, "policy_id")
		if err != nil {
			return nil, err
		}
		edit, err := decodeObjectArg(args.Edit, "edit")
		if err != nil {
			return nil, err
		}
		reason, err := decodeRequiredStringArg(args.Reason, "reason")
		if err != nil {
			return nil, err
		}
		proposal, err := backend.Controller.ChangePreview(ctx, siteID, policyID, reason, edit)
		return submitProposal(ctx, backend, proposal, err)
	})

	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_firewall_delete_request",
		Description: "Queue an approval request to delete an existing user-defined firewall policy.",
		InputSchema: deleteInputSchema(),
		Annotations: proposalAnnotations(),
	}, backend, toolApprovalWrite, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID   jsontext.Value `json:"site_id"`
			PolicyID jsontext.Value `json:"policy_id"`
			Reason   jsontext.Value `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
		if err != nil {
			return nil, err
		}
		policyID, err := decodeRequiredStringArg(args.PolicyID, "policy_id")
		if err != nil {
			return nil, err
		}
		reason, err := decodeRequiredStringArg(args.Reason, "reason")
		if err != nil {
			return nil, err
		}
		proposal, err := backend.Controller.ChangePreview(ctx, siteID, policyID, reason, nil)
		return submitProposal(ctx, backend, proposal, err)
	})

	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_firewall_reorder_request",
		Description: "Queue an approval request to reorder user-defined firewall policies within a zone pair.",
		InputSchema: reorderInputSchema(),
		Annotations: proposalAnnotations(),
	}, backend, toolApprovalWrite, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID          jsontext.Value `json:"site_id"`
			SourceZone      jsontext.Value `json:"source_zone"`
			DestinationZone jsontext.Value `json:"destination_zone"`
			Order           jsontext.Value `json:"order"`
			Reason          jsontext.Value `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
		if err != nil {
			return nil, err
		}
		srcZone, err := decodeRequiredStringArg(args.SourceZone, "source_zone")
		if err != nil {
			return nil, err
		}
		dstZone, err := decodeRequiredStringArg(args.DestinationZone, "destination_zone")
		if err != nil {
			return nil, err
		}
		order, err := decodeRuleOrderArg(args.Order)
		if err != nil {
			return nil, err
		}
		reason, err := decodeRequiredStringArg(args.Reason, "reason")
		if err != nil {
			return nil, err
		}
		proposal, err := backend.Controller.ReorderPreview(ctx, siteID, srcZone, dstZone, order, reason)
		return submitProposal(ctx, backend, proposal, err)
	})

	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_traffic_list_create_request",
		Description: "Queue an approval request to create a traffic matching list.",
		InputSchema: listCreateInputSchema(),
		Annotations: proposalAnnotations(),
	}, backend, toolApprovalWrite, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID      jsontext.Value `json:"site_id"`
			TrafficList jsontext.Value `json:"traffic_list"`
			Reason      jsontext.Value `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
		if err != nil {
			return nil, err
		}
		body, err := decodeObjectArg(args.TrafficList, "traffic_list")
		if err != nil {
			return nil, err
		}
		reason, err := decodeRequiredStringArg(args.Reason, "reason")
		if err != nil {
			return nil, err
		}
		proposal, err := backend.Controller.ListCreatePreview(ctx, siteID, body, reason)
		return submitProposal(ctx, backend, proposal, err)
	})

	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_traffic_list_update_request",
		Description: "Queue an approval request to update a traffic matching list.",
		InputSchema: listUpdateInputSchema(),
		Annotations: proposalAnnotations(),
	}, backend, toolApprovalWrite, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID      jsontext.Value `json:"site_id"`
			ListID      jsontext.Value `json:"list_id"`
			TrafficList jsontext.Value `json:"traffic_list"`
			Reason      jsontext.Value `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
		if err != nil {
			return nil, err
		}
		listID, err := decodeRequiredStringArg(args.ListID, "list_id")
		if err != nil {
			return nil, err
		}
		body, err := decodeObjectArg(args.TrafficList, "traffic_list")
		if err != nil {
			return nil, err
		}
		reason, err := decodeRequiredStringArg(args.Reason, "reason")
		if err != nil {
			return nil, err
		}
		proposal, err := backend.Controller.ListUpdatePreview(ctx, siteID, listID, body, reason)
		return submitProposal(ctx, backend, proposal, err)
	})

	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_traffic_list_delete_request",
		Description: "Queue an approval request to delete an unreferenced traffic matching list.",
		InputSchema: listDeleteInputSchema(),
		Annotations: proposalAnnotations(),
	}, backend, toolApprovalWrite, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID jsontext.Value `json:"site_id"`
			ListID jsontext.Value `json:"list_id"`
			Reason jsontext.Value `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
		if err != nil {
			return nil, err
		}
		listID, err := decodeRequiredStringArg(args.ListID, "list_id")
		if err != nil {
			return nil, err
		}
		reason, err := decodeRequiredStringArg(args.Reason, "reason")
		if err != nil {
			return nil, err
		}
		proposal, err := backend.Controller.ListDeletePreview(ctx, siteID, listID, reason)
		return submitProposal(ctx, backend, proposal, err)
	})

	registerTool(server, &mcp.Tool{
		Name:        "unifi_firewall_request_status",
		Description: "Read the status and allowlisted execution outcome of one approval request.",
		InputSchema: objectSchema(map[string]any{
			"request_id": stringIDProp("Approval request UUID."),
		}, []string{"request_id"}),
		Annotations: readOnlyAnnotations(),
	}, backend, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			RequestID jsontext.Value `json:"request_id"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		requestID, err := decodeRequiredStringArg(args.RequestID, "request_id")
		if err != nil {
			return nil, err
		}
		return backend.Broker.Status(ctx, requestID)
	})

	registerTool(server, &mcp.Tool{
		Name:        "unifi_firewall_list_requests",
		Description: "List bounded non-secret summaries of approval requests.",
		InputSchema: objectSchema(map[string]any{
			"status": map[string]any{
				"type":        []string{"string", "null"},
				"enum":        []any{"pending", "approved", "denied", "expired", nil},
				"description": "Optional request status filter.",
			},
			"limit": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     broker.MaxListLimit,
				"default":     broker.DefaultListLimit,
				"description": "Maximum number of request summaries to return (1-100).",
			},
		}, nil),
		Annotations: readOnlyAnnotations(),
	}, backend, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			Status jsontext.Value `json:"status"`
			Limit  jsontext.Value `json:"limit"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		status, err := decodeOptionalStringArg(args.Status)
		if err != nil {
			return nil, err
		}
		limit, err := decodeStrictIntArg(args.Limit, broker.DefaultListLimit)
		if err != nil {
			return nil, err
		}
		if limit < 1 || limit > broker.MaxListLimit {
			return nil, unifi.NewError(unifi.CodeInputInvalid, "limit must be between 1 and 100")
		}
		items, err := backend.Broker.ListRequests(ctx, status, limit)
		if err != nil {
			return nil, err
		}
		if items == nil {
			items = make([]broker.RequestSummary, 0)
		}
		return map[string]any{"requests": items}, nil
	})
}
