package tools

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type promptMode int

const (
	promptModeReadOnly promptMode = iota
	promptModeApproval
	promptModeDirect
)

const maxPromptArgRunes = 500

var readOnlyPromptNames = []string{
	"audit-firewall",
	"trace-client",
	"device-health-check",
	"plan-firewall-change",
}

var approvalPromptNames = []string{
	"audit-firewall",
	"trace-client",
	"device-health-check",
	"plan-firewall-change",
	"recover-uncertain-request",
}

var directPromptNames = []string{
	"audit-firewall",
	"trace-client",
	"device-health-check",
	"plan-firewall-change",
}

// ReadOnlyPromptNames returns the Mode 1 prompt names.
func ReadOnlyPromptNames() []string {
	return slices.Clone(readOnlyPromptNames)
}

// ApprovalPromptNames returns the Mode 2 prompt names.
func ApprovalPromptNames() []string {
	return slices.Clone(approvalPromptNames)
}

// DirectPromptNames returns the Mode 3 prompt names.
func DirectPromptNames() []string {
	return slices.Clone(directPromptNames)
}

func promptArg(req *mcp.GetPromptRequest, name string, required bool) (string, error) {
	var raw string
	if req != nil && req.Params != nil && req.Params.Arguments != nil {
		raw = req.Params.Arguments[name]
	}
	trimmed := strings.TrimSpace(raw)
	if required && trimmed == "" {
		return "", fmt.Errorf("prompt argument %s must not be empty", name)
	}
	if utf8.RuneCountInString(trimmed) > maxPromptArgRunes {
		return "", fmt.Errorf("prompt argument %s exceeds %d characters", name, maxPromptArgRunes)
	}
	return trimmed, nil
}

func userPromptResult(description, text string) *mcp.GetPromptResult {
	return &mcp.GetPromptResult{
		Description: description,
		Messages: []*mcp.PromptMessage{
			{
				Role:    "user",
				Content: &mcp.TextContent{Text: text},
			},
		},
	}
}

func registerPrompts(server *mcp.Server, mode promptMode) {
	server.AddPrompt(&mcp.Prompt{
		Name:        "audit-firewall",
		Title:       "Audit UniFi Firewall",
		Description: "Run a read-only firewall hygiene audit and report any partial or truncated bounds.",
		Arguments: []*mcp.PromptArgument{
			{
				Name:        "site_id",
				Title:       "Site ID",
				Description: "Optional UniFi site UUID to audit.",
				Required:    false,
			},
		},
	}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		siteID, err := promptArg(req, "site_id", false)
		if err != nil {
			return nil, err
		}
		scope := "all sites"
		if siteID != "" {
			scope = "site " + siteID
		}
		text := fmt.Sprintf(
			"Audit UniFi firewall posture for %s:\n"+
				"1. Call unifi_config_map() and unifi_audit_firewall(%s).\n"+
				"2. Group findings by severity (high, warning, info) and verify rule order via unifi_firewall_policies(source_zone_id=..., destination_zone_id=...) for relevant zone pairs.\n"+
				"3. Report unreferenced or dangling traffic matching lists using unifi_traffic_matching_lists.\n"+
				"4. State explicitly if partial, truncated, or unavailable_relations limit your conclusions.",
			scope,
			siteArgHint(siteID),
		)
		return userPromptResult("Read-only firewall hygiene audit workflow.", text), nil
	})

	server.AddPrompt(&mcp.Prompt{
		Name:        "trace-client",
		Title:       "Trace UniFi Client Connectivity",
		Description: "Trace an active client across devices, networks, firewall policies, and ACL rule presence.",
		Arguments: []*mcp.PromptArgument{
			{
				Name:        "identifier",
				Title:       "Client Identifier",
				Description: "Client UUID, name, MAC address, or IP address to trace.",
				Required:    true,
			},
			{
				Name:        "destination",
				Title:       "Destination",
				Description: "Optional destination IP, hostname, port, or VLAN being reached.",
				Required:    false,
			},
		},
	}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		identifier, err := promptArg(req, "identifier", true)
		if err != nil {
			return nil, err
		}
		destination, err := promptArg(req, "destination", false)
		if err != nil {
			return nil, err
		}
		destLine := ""
		if destination != "" {
			destLine = fmt.Sprintf(" Focus on connectivity to %s.", destination)
		}
		text := fmt.Sprintf(
			"Trace UniFi endpoint %s.%s\n"+
				"1. Call unifi_trace_endpoint(identifier=%q).\n"+
				"2. Check attachment device, inferred network/zone, and policy_references.\n"+
				"3. When rule precedence matters, call unifi_firewall_policies with both source_zone_id and destination_zone_id to inspect site.ordering.\n"+
				"4. State explicitly if partial, truncated, or unavailable_relations affected the trace. Note that per-rule switch ACL inspection is outside the shipped toolset.",
			identifier,
			destLine,
			identifier,
		)
		return userPromptResult("Read-first client connectivity trace.", text), nil
	})

	server.AddPrompt(&mcp.Prompt{
		Name:        "device-health-check",
		Title:       "UniFi Device Health Check",
		Description: "Summarize UniFi device state, CPU/memory/load, uplink rates, and PoE port telemetry.",
		Arguments: []*mcp.PromptArgument{
			{
				Name:        "site_id",
				Title:       "Site ID",
				Description: "Optional UniFi site UUID filter.",
				Required:    false,
			},
			{
				Name:        "state",
				Title:       "Device State",
				Description: "Optional case-insensitive device state filter (for example OFFLINE or ONLINE).",
				Required:    false,
			},
		},
	}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		siteID, err := promptArg(req, "site_id", false)
		if err != nil {
			return nil, err
		}
		state, err := promptArg(req, "state", false)
		if err != nil {
			return nil, err
		}
		var filters []string
		if siteID != "" {
			filters = append(filters, fmt.Sprintf("site_id=%q", siteID))
		}
		if state != "" {
			filters = append(filters, fmt.Sprintf("state=%q", state))
		}
		text := fmt.Sprintf(
			"Inspect UniFi device health:\n"+
				"1. Call unifi_device_health(%s).\n"+
				"2. Summarize state, uptime_seconds, CPU/memory/load, last_heartbeat_at, uplink rates, and PoE port draw.\n"+
				"3. Flag anomalies and call unifi_wan_vpn_status(%s) if WAN or VPN links look degraded.\n"+
				"4. State explicitly if partial, truncated, or unavailable_relations limit the report.",
			strings.Join(filters, ", "),
			siteArgHint(siteID),
		)
		return userPromptResult("Device health and PoE telemetry summary.", text), nil
	})

	server.AddPrompt(&mcp.Prompt{
		Name:        "plan-firewall-change",
		Title:       "Plan UniFi Firewall Change",
		Description: "Plan a safe firewall or traffic matching list change tailored to the server's active mode.",
		Arguments: []*mcp.PromptArgument{
			{
				Name:        "goal",
				Title:       "Change Goal",
				Description: "Desired connectivity or policy change.",
				Required:    true,
			},
			{
				Name:        "site_id",
				Title:       "Site ID",
				Description: "Optional UniFi site UUID.",
				Required:    false,
			},
		},
	}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		goal, err := promptArg(req, "goal", true)
		if err != nil {
			return nil, err
		}
		siteID, err := promptArg(req, "site_id", false)
		if err != nil {
			return nil, err
		}
		text := buildPlanChangePrompt(mode, goal, siteID)
		return userPromptResult("Mode-aware firewall change plan.", text), nil
	})

	if mode == promptModeApproval {
		server.AddPrompt(&mcp.Prompt{
			Name:        "recover-uncertain-request",
			Title:       "Recover Uncertain Approval Request",
			Description: "Inspect an uncertain Mode 2 approval request without blindly resubmitting it.",
			Arguments: []*mcp.PromptArgument{
				{
					Name:        "request_id",
					Title:       "Request ID",
					Description: "Approval request UUID to investigate.",
					Required:    true,
				},
			},
		}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
			requestID, err := promptArg(req, "request_id", true)
			if err != nil {
				return nil, err
			}
			text := fmt.Sprintf(
				"Recover uncertain approval request %s:\n"+
					"1. Call unifi_firewall_request_status(request_id=%q).\n"+
					"2. NEVER blindly resubmit the original request or batch; the write may already have landed.\n"+
					"3. Inspect execution_state, code, observed_policy_id / observed_list_id, and (for policy_batch) result.batch verified-only IDs and per-step statuses.\n"+
					"4. Verify live controller state read-only via unifi_firewall_policies (both zone IDs) or unifi_traffic_matching_lists.\n"+
					"5. Summarize what actually applied and ask the operator before submitting one minimal follow-up request for only unapplied steps.",
				requestID,
				requestID,
			)
			return userPromptResult("Safe recovery steps for uncertain approval outcomes.", text), nil
		})
	}
}

func siteArgHint(siteID string) string {
	if siteID == "" {
		return ""
	}
	return fmt.Sprintf("site_id=%q", siteID)
}

func buildPlanChangePrompt(mode promptMode, goal, siteID string) string {
	inspect := fmt.Sprintf(
		"Plan the UniFi firewall change for: %s\n"+
			"1. Read live state first: call unifi_config_map(), unifi_firewall_policies(source_zone_id=..., destination_zone_id=...), and unifi_traffic_matching_lists(%s).\n"+
			"2. Check partial, truncated, and unavailable_relations before proposing any mutation.\n"+
			"3. Remember reportFlowEnabled defaults to true when omitted or cleared, created rules must omit enabled (start disabled), and hard blocks refuse SYSTEM_DEFINED or default-index (2147483647) rules.\n",
		goal,
		siteArgHint(siteID),
	)
	switch mode {
	case promptModeApproval:
		return inspect +
			"4. Mode 2 (Passkey Approval): submit one sequential change per zone pair at a time (or use unifi_firewall_batch_request with privilege-broker 0.12.0+ for coordinated steps).\n" +
			"5. Present a compact summary with the approval_url, remind the operator nothing has been written yet, and track execution with unifi_firewall_request_status.\n" +
			"6. Never blindly resubmit after UNIFI_READBACK_UNVERIFIED, UNIFI_BATCH_PARTIAL_UNCERTAIN, or unknown broker outcomes."
	case promptModeDirect:
		return inspect +
			"4. Mode 3 (Unsafe Direct — not recommended for production): mutations execute immediately via *_direct tools with unifi.direct.outcome audit logs.\n" +
			"5. Confirm the exact minimal change, keep created rules disabled until ordered and verified, apply sequentially per zone pair (or via unifi_firewall_batch_direct), and inspect read-back results.\n" +
			"6. Never blindly retry after UNIFI_READBACK_UNVERIFIED or UNIFI_BATCH_PARTIAL_UNCERTAIN."
	default:
		return inspect +
			"4. Mode 1 (Read-Only): no write tools are enabled. Output the exact recommended rule, ordering, or traffic matching list changes for the operator to apply manually."
	}
}
