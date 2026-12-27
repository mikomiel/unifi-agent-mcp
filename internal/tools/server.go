// Package tools registers the curated MCP tools for UniFi Network diagnostics,
// approval requests, and explicitly enabled direct firewall mutations.
package tools

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/diagnostics"
	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/gatewayssh"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

// ServerInstructions describes the default read-only server's capabilities to connected MCP clients.
const ServerInstructions = ReadOnlyInstructions

// ReadOnlyInstructions guides MCP clients connected to Mode 1 (read-only).
const ReadOnlyInstructions = "Mode 1 (Read-Only): inspect UniFi Network via 11 read-only tools returning allowlisted unifi-read.v1 envelopes (no write tools registered). Start with unifi_config_map or unifi_audit_gateway, then use unifi_trace_endpoint, unifi_firewall_policies (pass both source_zone_id and destination_zone_id to inspect site.ordering), unifi_audit_firewall, unifi_acl_rules, unifi_traffic_matching_lists, unifi_device_health, unifi_wan_vpn_status, or unifi_wifi_and_dns. Always state explicitly when partial, truncated, or unavailable_relations limit conclusions. Present any recommended changes as manual proposals for the operator."

// ApprovalInstructions guides MCP clients connected to Mode 2 (passkey 2FA via privilege-broker).
const ApprovalInstructions = "Mode 2 (Passkey Approval via privilege-broker): inspect live state read-first and report any partial, truncated, or unavailable_relations before proposing changes. Proposal tools (*_request) never write directly to the controller; they queue a WebAuthn passkey approval request and return request_id and approval_url. Omit enabled on rule creation (new rules always start disabled), remember reportFlowEnabled defaults to true when omitted/cleared, and submit only one in-flight change per zone pair (or use unifi_firewall_batch_request with privilege-broker 0.12.0+). Present a concise summary with approval_url and remind the operator nothing was written yet. Track outcomes via unifi_firewall_request_status or unifi_firewall_list_requests. Never blindly resubmit after UNIFI_READBACK_UNVERIFIED, UNIFI_BATCH_PARTIAL_UNCERTAIN, or unknown broker outcomes."

// DirectInstructions guides MCP clients connected to Mode 3 (opt-in unsafe direct writes).
const DirectInstructions = "Mode 3 (Unsafe Direct — not recommended for production): inspect live state read-first and report any partial, truncated, or unavailable_relations before mutating. Direct tools (*_direct) write immediately to the UniFi controller with unifi.direct.outcome audit logs on stderr. Omit enabled on rule creation (new rules always start disabled), remember reportFlowEnabled defaults to true when omitted/cleared, and execute sequentially per zone pair (or use unifi_firewall_batch_direct). Hard blocks remain enforced in every mode (no SYSTEM_DEFINED or index 2147483647 rule mutations, no VLAN/zone deletion, no device unadoption). Never blindly retry after UNIFI_READBACK_UNVERIFIED or UNIFI_BATCH_PARTIAL_UNCERTAIN; inspect live state read-only first."

// Backend supplies the dependencies used by registered MCP tool handlers.
type Backend struct {
	Diagnostics diagnostics.API
	Controller  *firewall.Controller
	Broker      *broker.Client
	GatewaySSH  gatewayssh.Inspector
	Stderr      io.Writer
	Log         *slog.Logger
	Now         func() time.Time
}

func (b Backend) logger() *slog.Logger {
	if b.Log != nil {
		return b.Log
	}
	out := b.Stderr
	if out == nil {
		out = io.Discard
	}
	return slog.New(slog.NewJSONHandler(out, nil))
}

func (b Backend) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now().UTC()
}

// NewReadOnlyServer returns an MCP server exposing only the 11 read-only diagnostic tools.
func NewReadOnlyServer(impl *mcp.Implementation, backend Backend) *mcp.Server {
	server := mcp.NewServer(impl, &mcp.ServerOptions{
		Instructions: instructionsWithGatewaySSH(ReadOnlyInstructions, backend),
		Capabilities: &mcp.ServerCapabilities{
			Tools:   &mcp.ToolCapabilities{},
			Prompts: &mcp.PromptCapabilities{},
		},
	})
	registerDiagnosticTools(server, backend)
	registerGatewaySSHTools(server, backend)
	registerPrompts(server, promptModeReadOnly)
	return server
}

//go:fix inline
func boolPtr(v bool) *bool {
	return new(v)
}

func readOnlyAnnotations() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: new(false),
		IdempotentHint:  true,
		OpenWorldHint:   new(true),
	}
}

// proposalAnnotations is used by Mode 2 approval tool registration.
func proposalAnnotations() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		ReadOnlyHint:    false,
		DestructiveHint: new(false),
		IdempotentHint:  false,
		OpenWorldHint:   new(true),
	}
}

// directAnnotations is used by Mode 3 direct tool registration.
func directAnnotations() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		ReadOnlyHint:    false,
		DestructiveHint: new(true),
		IdempotentHint:  false,
		OpenWorldHint:   new(true),
	}
}

type toolKind int

const (
	toolReadOnly toolKind = iota
	toolApprovalWrite
	toolDirectWrite
)

type toolHandler func(ctx context.Context, raw []byte) (any, error)

func registerTool(server *mcp.Server, def *mcp.Tool, backend Backend, handler toolHandler) {
	addTool(server, def, backend, toolReadOnly, handler)
}

func registerWriteTool(server *mcp.Server, def *mcp.Tool, backend Backend, kind toolKind, handler toolHandler) {
	addTool(server, def, backend, kind, handler)
}

func unknownWriteOutcomeResult(kind toolKind) *mcp.CallToolResult {
	if kind == toolDirectWrite {
		return errorResult(unifi.CodeReadbackUnverified + ": direct write outcome is unknown after internal error; inspect controller state before retrying and do not retry blindly")
	}
	return errorResult(unifi.CodeBrokerUnavailable + ": approval request outcome is unknown after internal error; check pending requests before retrying and do not retry blindly")
}

func addTool(server *mcp.Server, def *mcp.Tool, backend Backend, kind toolKind, handler toolHandler) {
	server.AddTool(def, func(ctx context.Context, req *mcp.CallToolRequest) (res *mcp.CallToolResult, err error) {
		log := backend.logger()
		var tracker *unifi.WriteTracker
		if kind != toolReadOnly {
			ctx, tracker = unifi.WithWriteTracker(ctx)
		}
		defer func() {
			if cause := recover(); cause != nil {
				attempted := tracker.Attempted()
				log.Error("tool panic",
					"tool", def.Name,
					"cause", fmt.Sprint(cause),
					"stack", string(debug.Stack()),
					"write_attempted", attempted,
				)
				if attempted {
					res = unknownWriteOutcomeResult(kind)
				} else {
					res = errorResult(unifi.CodeUpstreamUnavailable + ": internal tool error")
				}
				err = nil
			}
		}()

		var raw []byte
		if req != nil && req.Params != nil {
			raw = req.Params.Arguments
		}
		raw = normalizeArgsObject(raw)

		val, callErr := handler(ctx, raw)
		if callErr != nil {
			if panicErr, ok := errors.AsType[*unifi.WorkerPanicError](callErr); ok {
				log.Error("tool worker panic",
					"tool", def.Name,
					"cause", fmt.Sprint(panicErr.Cause),
					"stack", string(panicErr.Stack),
				)
				return errorResult(unifi.CodeUpstreamUnavailable + ": internal tool error"), nil
			}
			return errorResult(formatToolError(callErr)), nil
		}

		encoded, marshalErr := json.Marshal(val, json.Deterministic(true))
		if marshalErr != nil {
			attempted := tracker.Attempted()
			log.Error("tool result marshal failed",
				"tool", def.Name,
				"error", marshalErr.Error(),
				"write_attempted", attempted,
			)
			if attempted {
				return unknownWriteOutcomeResult(kind), nil
			}
			return errorResult(unifi.CodeUpstreamUnavailable + ": internal tool error"), nil
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: string(encoded)},
			},
			StructuredContent: jsontext.Value(encoded),
		}, nil
	})
}

func errorResult(message string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: message},
		},
		IsError: true,
	}
}

func formatToolError(err error) string {
	if apiErr, ok := errors.AsType[*unifi.APIError](err); ok {
		return apiErr.Error()
	}
	if refusedErr, ok := errors.AsType[*policy.TargetRefusedError](err); ok {
		return refusedErr.Error()
	}
	if schemaErr, ok := errors.AsType[*policy.SchemaError](err); ok {
		return unifi.CodeRuleUnsupported + ": " + schemaErr.Error()
	}
	if scopeErr, ok := errors.AsType[*policy.ScopeError](err); ok {
		return unifi.CodeTargetRefused + ": " + scopeErr.Error()
	}
	return unifi.CodeUpstreamUnavailable + ": tool call failed"
}

func normalizeArgsObject(raw []byte) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return []byte("{}")
	}
	return trimmed
}

func decodeArgs(raw []byte, dst any) error {
	normalized := normalizeArgsObject(raw)
	dec := jsontext.NewDecoder(bytes.NewReader(normalized))
	if dec.PeekKind() != '{' {
		return unifi.NewError(unifi.CodeInputInvalid, "invalid tool arguments")
	}
	if err := json.Unmarshal(normalized, dst, json.RejectUnknownMembers(true)); err != nil {
		return unifi.NewError(unifi.CodeInputInvalid, "invalid tool arguments")
	}
	return nil
}

func isOmittedOrNull(raw jsontext.Value) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

func decodeStrictIntArg(raw jsontext.Value, defaultVal int) (int, error) {
	if isOmittedOrNull(raw) {
		return defaultVal, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if !isStrictJSONIntToken(trimmed) {
		return 0, unifi.NewError(unifi.CodeInputInvalid, "invalid tool arguments")
	}
	n, err := strconv.Atoi(string(trimmed))
	if err != nil {
		return 0, unifi.NewError(unifi.CodeInputInvalid, "invalid tool arguments")
	}
	return n, nil
}

func isStrictJSONIntToken(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	start := 0
	if b[0] == '-' {
		if len(b) == 1 {
			return false
		}
		start = 1
	}
	if b[start] == '0' && len(b) > start+1 {
		return false
	}
	for _, c := range b[start:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func decodeOptionalStringArg(raw jsontext.Value) (string, error) {
	if isOmittedOrNull(raw) {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(bytes.TrimSpace(raw), &s); err != nil {
		return "", unifi.NewError(unifi.CodeInputInvalid, "invalid tool arguments")
	}
	return s, nil
}

func decodeRequiredStringArg(raw jsontext.Value, field string) (string, error) {
	if isOmittedOrNull(raw) {
		return "", unifi.NewError(unifi.CodeInputInvalid, field+" must be a string")
	}
	var s string
	if err := json.Unmarshal(bytes.TrimSpace(raw), &s); err != nil {
		return "", unifi.NewError(unifi.CodeInputInvalid, field+" must be a string")
	}
	if strings.TrimSpace(s) == "" {
		return "", unifi.NewError(unifi.CodeInputInvalid, field+" must not be empty")
	}
	return s, nil
}

func decodeOptionalBoolArg(raw jsontext.Value) (*bool, error) {
	if isOmittedOrNull(raw) {
		return nil, nil
	}
	var b bool
	if err := json.Unmarshal(bytes.TrimSpace(raw), &b); err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "invalid tool arguments")
	}
	return &b, nil
}

func decodeBoolDefaultArg(raw jsontext.Value, defaultVal bool) (bool, error) {
	ptr, err := decodeOptionalBoolArg(raw)
	if err != nil {
		return false, err
	}
	if ptr == nil {
		return defaultVal, nil
	}
	return *ptr, nil
}

func objectSchema(properties map[string]any, required []string) map[string]any {
	if properties == nil {
		properties = map[string]any{}
	}
	schema := map[string]any{
		"type":                 "object",
		"properties":           properties,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}
