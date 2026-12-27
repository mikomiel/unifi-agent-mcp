package tools

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

var approvalToolNames = []string{
	"unifi_firewall_create_request",
	"unifi_firewall_update_request",
	"unifi_firewall_delete_request",
	"unifi_firewall_reorder_request",
	"unifi_firewall_batch_request",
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
// plus the 10 Mode 2 approval proposal, status, and request listing tools (19 total).
func NewApprovalServer(impl *mcp.Implementation, backend Backend) (*mcp.Server, error) {
	if backend.Controller == nil || backend.Broker == nil {
		return nil, unifi.NewError(unifi.CodeMCPConfig, "approval mode requires controller and broker clients")
	}
	server := mcp.NewServer(impl, &mcp.ServerOptions{
		Instructions: instructionsWithGatewaySSH(ApprovalInstructions, backend),
		Capabilities: &mcp.ServerCapabilities{
			Tools:   &mcp.ToolCapabilities{},
			Prompts: &mcp.PromptCapabilities{},
		},
	})
	registerDiagnosticTools(server, backend)
	registerGatewaySSHTools(server, backend)
	registerApprovalTools(server, backend)
	registerPrompts(server, promptModeApproval)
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

func createInputSchema() map[string]any {
	return objectSchema(map[string]any{
		"site_id": stringIDProp("Target UniFi site UUID."),
		"rule":    policyCreateRuleSchema("Firewall policy fields for a new user-defined rule (omit enabled; created disabled)."),
		"reason":  reasonProp(),
	}, []string{"site_id", "rule", "reason"})
}

func updateInputSchema() map[string]any {
	return objectSchema(map[string]any{
		"site_id":   stringIDProp("Target UniFi site UUID."),
		"policy_id": stringIDProp("Target user-defined firewall policy UUID."),
		"edit":      policyEditSchema("Partial firewall policy edit object; fields listed in clear cannot be replaced."),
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

func batchInputSchema() map[string]any {
	stringList := map[string]any{
		"type":  "array",
		"items": map[string]any{"type": "string", "minLength": 1},
	}
	createStep := objectSchema(map[string]any{
		"op": map[string]any{"type": "string", "const": policy.OpCreate},
		"client_ref": map[string]any{
			"type":        []string{"string", "null"},
			"pattern":     `^ref:[a-z0-9][a-z0-9_-]{0,59}$`,
			"description": "Optional symbolic placeholder (required when after_order is provided).",
		},
		"rule": policyCreateRuleSchema("Firewall policy fields for a new disabled user-defined rule (omit enabled)."),
	}, []string{"op", "rule"})
	updateStep := objectSchema(map[string]any{
		"op":        map[string]any{"type": "string", "const": policy.OpUpdate},
		"policy_id": stringIDProp("Target user-defined firewall policy UUID."),
		"edit":      policyEditSchema("Partial firewall policy edit object."),
	}, []string{"op", "policy_id", "edit"})
	deleteStep := objectSchema(map[string]any{
		"op":        map[string]any{"type": "string", "const": policy.OpDelete},
		"policy_id": stringIDProp("Target user-defined firewall policy UUID."),
	}, []string{"op", "policy_id"})
	return objectSchema(map[string]any{
		"site_id":          stringIDProp("Target UniFi site UUID."),
		"source_zone":      stringIDProp("Source firewall zone UUID."),
		"destination_zone": stringIDProp("Destination firewall zone UUID."),
		"steps": map[string]any{
			"type":     "array",
			"minItems": 1,
			"maxItems": policy.MaxBatchSteps,
			"items": map[string]any{
				"oneOf": []any{createStep, updateStep, deleteStep},
			},
			"description": "Ordered policy mutation steps (1-20) within the target zone pair.",
		},
		"after_order": map[string]any{
			"type":                 []string{"object", "null"},
			"additionalProperties": false,
			"required":             []string{"beforeSystemDefined", "afterSystemDefined"},
			"properties": map[string]any{
				"beforeSystemDefined": stringList,
				"afterSystemDefined":  stringList,
			},
			"description": "Optional final policy ordering referencing surviving UUIDs and ref: placeholders.",
		},
		"reason": reasonProp(),
	}, []string{"site_id", "source_zone", "destination_zone", "steps", "reason"})
}

func listCreateInputSchema() map[string]any {
	return objectSchema(map[string]any{
		"site_id":      stringIDProp("Target UniFi site UUID."),
		"traffic_list": trafficListBodySchema("Traffic matching list body with name, type, and items."),
		"reason":       reasonProp(),
	}, []string{"site_id", "traffic_list", "reason"})
}

func listUpdateInputSchema() map[string]any {
	return objectSchema(map[string]any{
		"site_id":      stringIDProp("Target UniFi site UUID."),
		"list_id":      stringIDProp("Target traffic matching list UUID."),
		"traffic_list": trafficListBodySchema("Replacement traffic matching list body (type cannot change)."),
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
	return decodeRuleOrderField(raw, "order")
}

func decodeRuleOrderField(raw jsontext.Value, field string) (policy.RuleOrder, error) {
	if isOmittedOrNull(raw) {
		return policy.RuleOrder{}, unifi.NewError(unifi.CodeInputInvalid, field+" must be an object")
	}
	trimmed := bytes.TrimSpace(raw)
	dec := jsontext.NewDecoder(bytes.NewReader(trimmed))
	if dec.PeekKind() != '{' {
		return policy.RuleOrder{}, unifi.NewError(unifi.CodeInputInvalid, field+" must be an object")
	}
	var rawOrder struct {
		Before jsontext.Value `json:"beforeSystemDefined"`
		After  jsontext.Value `json:"afterSystemDefined"`
	}
	if err := json.Unmarshal(trimmed, &rawOrder, json.RejectUnknownMembers(true)); err != nil {
		return policy.RuleOrder{}, unifi.NewError(unifi.CodeInputInvalid, field+" must be a valid object")
	}
	before, err := decodeStringArrayArg(rawOrder.Before, field+".beforeSystemDefined")
	if err != nil {
		return policy.RuleOrder{}, err
	}
	after, err := decodeStringArrayArg(rawOrder.After, field+".afterSystemDefined")
	if err != nil {
		return policy.RuleOrder{}, err
	}
	return policy.RuleOrder{
		BeforeSystemDefined: before,
		AfterSystemDefined:  after,
	}, nil
}

func decodeOptionalRuleOrderField(raw jsontext.Value, field string) (*policy.RuleOrder, error) {
	if isOmittedOrNull(raw) {
		return nil, nil
	}
	order, err := decodeRuleOrderField(raw, field)
	if err != nil {
		return nil, err
	}
	return &order, nil
}

type batchCallArgs struct {
	siteID     string
	srcZone    string
	dstZone    string
	steps      []firewall.BatchStepInput
	afterOrder *policy.RuleOrder
	reason     string
}

func decodeBatchCallArgs(raw []byte) (batchCallArgs, jsontext.Value, error) {
	var args struct {
		SiteID          jsontext.Value `json:"site_id"`
		SourceZone      jsontext.Value `json:"source_zone"`
		DestinationZone jsontext.Value `json:"destination_zone"`
		Steps           jsontext.Value `json:"steps"`
		AfterOrder      jsontext.Value `json:"after_order"`
		Reason          jsontext.Value `json:"reason"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return batchCallArgs{}, nil, err
	}
	siteID, err := decodeRequiredStringArg(args.SiteID, "site_id")
	if err != nil {
		return batchCallArgs{}, args.Reason, err
	}
	srcZone, err := decodeRequiredStringArg(args.SourceZone, "source_zone")
	if err != nil {
		return batchCallArgs{}, args.Reason, err
	}
	dstZone, err := decodeRequiredStringArg(args.DestinationZone, "destination_zone")
	if err != nil {
		return batchCallArgs{}, args.Reason, err
	}
	steps, err := decodeBatchStepsArg(args.Steps)
	if err != nil {
		return batchCallArgs{}, args.Reason, err
	}
	afterOrder, err := decodeOptionalRuleOrderField(args.AfterOrder, "after_order")
	if err != nil {
		return batchCallArgs{}, args.Reason, err
	}
	reason, err := decodeRequiredStringArg(args.Reason, "reason")
	if err != nil {
		return batchCallArgs{}, args.Reason, err
	}
	return batchCallArgs{
		siteID:     siteID,
		srcZone:    srcZone,
		dstZone:    dstZone,
		steps:      steps,
		afterOrder: afterOrder,
		reason:     reason,
	}, args.Reason, nil
}

func decodeBatchStepsArg(raw jsontext.Value) ([]firewall.BatchStepInput, error) {
	if isOmittedOrNull(raw) {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "steps must be an array")
	}
	trimmed := bytes.TrimSpace(raw)
	dec := jsontext.NewDecoder(bytes.NewReader(trimmed))
	if dec.PeekKind() != '[' {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "steps must be an array")
	}
	var rawItems []jsontext.Value
	if err := json.Unmarshal(trimmed, &rawItems); err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "steps must be an array")
	}
	if len(rawItems) < 1 || len(rawItems) > policy.MaxBatchSteps {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "steps must contain between 1 and 20 items")
	}
	out := make([]firewall.BatchStepInput, 0, len(rawItems))
	for _, item := range rawItems {
		itemTrimmed := bytes.TrimSpace(item)
		itemDec := jsontext.NewDecoder(bytes.NewReader(itemTrimmed))
		if itemDec.PeekKind() != '{' {
			return nil, unifi.NewError(unifi.CodeInputInvalid, "each batch step must be an object")
		}
		var step struct {
			Op        jsontext.Value `json:"op"`
			ClientRef jsontext.Value `json:"client_ref"`
			Rule      jsontext.Value `json:"rule"`
			PolicyID  jsontext.Value `json:"policy_id"`
			Edit      jsontext.Value `json:"edit"`
		}
		if err := json.Unmarshal(itemTrimmed, &step, json.RejectUnknownMembers(true)); err != nil {
			return nil, unifi.NewError(unifi.CodeInputInvalid, "invalid batch step")
		}
		op, err := decodeRequiredStringArg(step.Op, "op")
		if err != nil {
			return nil, err
		}
		switch op {
		case policy.OpCreate:
			if len(step.PolicyID) > 0 || len(step.Edit) > 0 {
				return nil, unifi.NewError(unifi.CodeInputInvalid, "invalid create step fields")
			}
			var clientRef string
			if !isOmittedOrNull(step.ClientRef) {
				var s string
				if err := json.Unmarshal(bytes.TrimSpace(step.ClientRef), &s); err != nil {
					return nil, unifi.NewError(unifi.CodeInputInvalid, "client_ref must be a string")
				}
				clientRef, err = policy.ParseClientRef(s)
				if err != nil {
					return nil, unifi.NewError(unifi.CodeInputInvalid, "client_ref must match ref:[a-z0-9][a-z0-9_-]{0,59}")
				}
			}
			rule, err := decodeObjectArg(step.Rule, "rule")
			if err != nil {
				return nil, err
			}
			out = append(out, firewall.BatchStepInput{
				Op:        op,
				ClientRef: clientRef,
				Rule:      rule,
			})
		case policy.OpUpdate:
			if len(step.ClientRef) > 0 || len(step.Rule) > 0 {
				return nil, unifi.NewError(unifi.CodeInputInvalid, "invalid update step fields")
			}
			polID, err := decodeRequiredStringArg(step.PolicyID, "policy_id")
			if err != nil {
				return nil, err
			}
			edit, err := decodeObjectArg(step.Edit, "edit")
			if err != nil {
				return nil, err
			}
			out = append(out, firewall.BatchStepInput{
				Op:       op,
				PolicyID: polID,
				Edit:     edit,
			})
		case policy.OpDelete:
			if len(step.ClientRef) > 0 || len(step.Rule) > 0 || len(step.Edit) > 0 {
				return nil, unifi.NewError(unifi.CodeInputInvalid, "invalid delete step fields")
			}
			polID, err := decodeRequiredStringArg(step.PolicyID, "policy_id")
			if err != nil {
				return nil, err
			}
			out = append(out, firewall.BatchStepInput{
				Op:       op,
				PolicyID: polID,
			})
		default:
			return nil, unifi.NewError(unifi.CodeInputInvalid, "unsupported batch step operation")
		}
	}
	return out, nil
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
		Title:       "Request Firewall Policy Creation",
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
		Title:       "Request Firewall Policy Update",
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
		Title:       "Request Firewall Policy Deletion",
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
		Title:       "Request Firewall Policy Reorder",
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
		Name:        "unifi_firewall_batch_request",
		Title:       "Request Firewall Policy Batch",
		Description: "Queue a single-approval batch of user-defined firewall policy mutations and optional final ordering within one zone pair.",
		InputSchema: batchInputSchema(),
		Annotations: proposalAnnotations(),
	}, backend, toolApprovalWrite, func(ctx context.Context, raw []byte) (any, error) {
		args, _, err := decodeBatchCallArgs(raw)
		if err != nil {
			return nil, err
		}
		proposal, err := backend.Controller.BatchPreview(ctx, args.siteID, args.srcZone, args.dstZone, args.steps, args.afterOrder, args.reason)
		return submitProposal(ctx, backend, proposal, err)
	})

	registerWriteTool(server, &mcp.Tool{
		Name:        "unifi_traffic_list_create_request",
		Title:       "Request Traffic List Creation",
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
		Title:       "Request Traffic List Update",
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
		Title:       "Request Traffic List Deletion",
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
		Title:       "UniFi Approval Request Status",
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
		Title:       "List UniFi Approval Requests",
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
