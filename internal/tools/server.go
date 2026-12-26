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
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

// ServerInstructions describes the server's capabilities to connected MCP clients.
const ServerInstructions = "Inspect UniFi Network and, when configured, request approval for firewall policy, policy ordering, and traffic matching list changes (or apply direct changes only when explicitly enabled)."

// Backend supplies the dependencies used by registered MCP tool handlers.
type Backend struct {
	Diagnostics diagnostics.API
	Controller  *firewall.Controller
	Broker      *broker.Client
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

// NewReadOnlyServer returns an MCP server exposing only the 9 read-only diagnostic tools.
func NewReadOnlyServer(impl *mcp.Implementation, backend Backend) *mcp.Server {
	server := mcp.NewServer(impl, &mcp.ServerOptions{
		Instructions: ServerInstructions,
		Capabilities: &mcp.ServerCapabilities{
			Tools: &mcp.ToolCapabilities{},
		},
	})
	registerDiagnosticTools(server, backend)
	return server
}

func boolPtr(v bool) *bool {
	return &v
}

func readOnlyAnnotations() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: boolPtr(false),
		IdempotentHint:  true,
		OpenWorldHint:   boolPtr(true),
	}
}

// proposalAnnotations is used by Mode 2 approval tool registration.
func proposalAnnotations() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		ReadOnlyHint:    false,
		DestructiveHint: boolPtr(false),
		IdempotentHint:  false,
		OpenWorldHint:   boolPtr(true),
	}
}

// directAnnotations is used by Mode 3 direct tool registration.
func directAnnotations() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		ReadOnlyHint:    false,
		DestructiveHint: boolPtr(true),
		IdempotentHint:  false,
		OpenWorldHint:   boolPtr(true),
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
