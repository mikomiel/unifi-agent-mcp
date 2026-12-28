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
	"audit-gateway",
	"audit-vpn-isolation",
	"audit-wifi-and-physical",
	"audit-iot-segmentation",
	"plan-mode2-migration",
}

var approvalPromptNames = []string{
	"audit-firewall",
	"trace-client",
	"device-health-check",
	"plan-firewall-change",
	"audit-gateway",
	"audit-vpn-isolation",
	"audit-wifi-and-physical",
	"audit-iot-segmentation",
	"plan-mode2-migration",
	"recover-uncertain-request",
}

var directPromptNames = []string{
	"audit-firewall",
	"trace-client",
	"device-health-check",
	"plan-firewall-change",
	"audit-gateway",
	"audit-vpn-isolation",
	"audit-wifi-and-physical",
	"audit-iot-segmentation",
	"plan-mode2-migration",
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
				"4. State explicitly if partial, truncated, or unavailable_relations affected the trace. Call unifi_acl_rules(site_id=...) if acl_references need full rule details.",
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

	server.AddPrompt(&mcp.Prompt{
		Name:        "audit-gateway",
		Title:       "Audit UniFi Gateway",
		Description: "Run a five-category read-only UniFi Gateway security and health audit.",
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
		arg := siteArgHint(siteID)
		scope := "all sites"
		if siteID != "" {
			scope = "site " + siteID
		}
		text := fmt.Sprintf(
			"Run a five-category UniFi Gateway audit for %s:\n"+
				"1. Call unifi_audit_gateway(%s) and unifi_config_map().\n"+
				"2. Call unifi_firewall_policies(source_zone_id=..., destination_zone_id=...) for key zone pairs to inspect site.ordering.\n"+
				"3. Call unifi_wan_vpn_status(%s), unifi_wifi_and_dns(%s), unifi_device_health(%s), and unifi_acl_rules(%s).\n"+
				"4. If Gateway OS SSH tools are registered (unifi_device_info, unifi_uptime, unifi_memory_storage, unifi_network_interfaces, unifi_routes, unifi_wireguard_tunnels, unifi_key_processes), call them too and cross-check runtime state against controller state.\n"+
				"5. Summarize findings by category and severity, and state explicitly where partial, truncated, or unavailable_relations limit conclusions.",
			scope, arg, arg, arg, arg, arg,
		)
		return userPromptResult("Five-category UniFi Gateway security and health audit.", text), nil
	})

	server.AddPrompt(&mcp.Prompt{
		Name:        "audit-vpn-isolation",
		Title:       "Audit VPN Isolation",
		Description: "Audit VPN servers, site-to-site tunnels, and VPN zone firewall ordering and logging.",
		Arguments: []*mcp.PromptArgument{
			{
				Name:        "site_id",
				Title:       "Site ID",
				Description: "Optional UniFi site UUID to inspect.",
				Required:    false,
			},
			{
				Name:        "tunnel_name",
				Title:       "Tunnel Name",
				Description: "Optional VPN server or site-to-site tunnel name to focus on.",
				Required:    false,
			},
		},
	}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		siteID, err := promptArg(req, "site_id", false)
		if err != nil {
			return nil, err
		}
		tunnelName, err := promptArg(req, "tunnel_name", false)
		if err != nil {
			return nil, err
		}
		arg := siteArgHint(siteID)
		focus := ""
		if tunnelName != "" {
			focus = fmt.Sprintf(" Focus on tunnel %q.", tunnelName)
		}
		text := fmt.Sprintf(
			"Audit UniFi VPN isolation.%s\n"+
				"1. Call unifi_wan_vpn_status(%s) and unifi_config_map() to list VPN servers, site-to-site tunnels, and VPN zone UUIDs.\n"+
				"2. Call unifi_firewall_policies with both source_zone_id and destination_zone_id for VPN -> Internal, VPN -> Gateway, and VPN -> VPN to inspect rule ordering, allowReturnTraffic, and logging.\n"+
				"3. If registered, call unifi_wireguard_tunnels and unifi_routes to verify live peer and route state.\n"+
				"4. State explicitly if partial, truncated, or unavailable_relations limit conclusions.",
			focus, arg,
		)
		return userPromptResult("Read-only VPN server, tunnel, and zone isolation audit.", text), nil
	})

	server.AddPrompt(&mcp.Prompt{
		Name:        "audit-wifi-and-physical",
		Title:       "Audit Wi-Fi & Physical Health",
		Description: "Review degraded copper links, PoE draw, CPU/memory/load, AP client distribution, and SSID security.",
		Arguments: []*mcp.PromptArgument{
			{
				Name:        "site_id",
				Title:       "Site ID",
				Description: "Optional UniFi site UUID to inspect.",
				Required:    false,
			},
		},
	}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		siteID, err := promptArg(req, "site_id", false)
		if err != nil {
			return nil, err
		}
		arg := siteArgHint(siteID)
		text := fmt.Sprintf(
			"Audit UniFi Wi-Fi and physical device health:\n"+
				"1. Call unifi_device_health(%s), unifi_wifi_and_dns(%s), unifi_active_clients(), and unifi_audit_gateway(%s).\n"+
				"2. Review degraded copper links (gigabit-or-faster ports UP below 1000 Mbps), PoE power draw, CPU/memory/load, and offline devices.\n"+
				"3. Summarize client distribution per AP and review SSID security_protocol, client_isolation, and broadcasting_frequencies.\n"+
				"4. State explicitly if partial, truncated, or unavailable_relations limit the report.",
			arg, arg, arg,
		)
		return userPromptResult("Wi-Fi posture and physical infrastructure health audit.", text), nil
	})

	server.AddPrompt(&mcp.Prompt{
		Name:        "audit-iot-segmentation",
		Title:       "Audit IoT Segmentation",
		Description: "Evaluate IoT and Guest zone isolation, return traffic, and DNS posture with a mode-aware remediation plan.",
		Arguments: []*mcp.PromptArgument{
			{
				Name:        "site_id",
				Title:       "Site ID",
				Description: "Optional UniFi site UUID to inspect.",
				Required:    false,
			},
			{
				Name:        "iot_zone",
				Title:       "IoT Zone",
				Description: "Optional IoT or Guest zone name or UUID to focus on.",
				Required:    false,
			},
		},
	}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		siteID, err := promptArg(req, "site_id", false)
		if err != nil {
			return nil, err
		}
		iotZone, err := promptArg(req, "iot_zone", false)
		if err != nil {
			return nil, err
		}
		arg := siteArgHint(siteID)
		focus := ""
		if iotZone != "" {
			focus = fmt.Sprintf(" Focus on zone %q.", iotZone)
		}
		remediation := "Mode 1 (Read-Only): no write tools are enabled; output exact manual rule and ordering proposals for the operator."
		switch mode {
		case promptModeApproval:
			remediation = "Mode 2 (Passkey Approval): propose changes via unifi_firewall_batch_request (or single *_request tools) one zone pair at a time, omitting enabled on creates, and track with unifi_firewall_request_status."
		case promptModeDirect:
			remediation = "Mode 3 (Unsafe Direct): apply minimal verified changes via *_direct tools (such as unifi_firewall_batch_direct), keeping new rules disabled until ordered and verified."
		}
		text := fmt.Sprintf(
			"Audit IoT and Guest segmentation.%s\n"+
				"1. Call unifi_config_map(), unifi_audit_gateway(%s), and unifi_wifi_and_dns(%s).\n"+
				"2. Call unifi_firewall_policies with both source_zone_id and destination_zone_id for IoT/Guest -> Internal, IoT/Guest -> Gateway, and Internal -> IoT/Guest.\n"+
				"3. Check allowReturnTraffic, DNS policy exposure, client_isolation on guest/hotspot SSIDs, and rule shadowing.\n"+
				"4. State explicitly if partial, truncated, or unavailable_relations limit conclusions.\n"+
				"5. Remediation: %s",
			focus, arg, arg, remediation,
		)
		return userPromptResult("IoT/Guest zone segmentation audit and mode-aware plan.", text), nil
	})

	server.AddPrompt(&mcp.Prompt{
		Name:        "plan-mode2-migration",
		Title:       "Plan Mode 2 Scope",
		Description: "Discover live site, zone, and policy UUIDs for setting up or tightening Mode 2 (privilege-broker) scope.",
		Arguments: []*mcp.PromptArgument{
			{
				Name:        "site_id",
				Title:       "Site ID",
				Description: "Optional UniFi site UUID to scope discovery.",
				Required:    false,
			},
		},
	}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		siteID, err := promptArg(req, "site_id", false)
		if err != nil {
			return nil, err
		}
		arg := siteArgHint(siteID)
		goal := "Plan a read-only migration from Mode 1 to Mode 2 (privilege-broker)"
		switch mode {
		case promptModeApproval:
			goal = "Review and tighten the active Mode 2 (privilege-broker) scope"
		case promptModeDirect:
			goal = "Plan a read-only migration from Mode 3 (direct) to Mode 2 (privilege-broker)"
		}
		text := fmt.Sprintf(
			"%s:\n"+
				"1. Call unifi_config_map(), unifi_firewall_policies(), unifi_audit_gateway(%s), and unifi_traffic_matching_lists(%s) to discover live site, zone, and policy UUIDs.\n"+
				"2. Propose a minimal scope configuration listing only approved site IDs and zone pairs.\n"+
				"3. Exclude Gateway and management zone pairs from mutable scope unless explicitly required and approved by the operator.\n"+
				"4. Identify critical user-defined policies as candidates for protected_policy_ids (remember SYSTEM_DEFINED and index 2147483647 rules are already hard-blocked).\n"+
				"5. State explicitly if partial, truncated, or unavailable_relations prevented complete UUID discovery.",
			goal, arg, arg,
		)
		return userPromptResult("Read-only discovery plan for Mode 2 (privilege-broker) scope.", text), nil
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
