package tools

import (
	"context"
	"encoding/json/jsontext"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/diagnostics"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

var diagnosticToolNames = []string{
	"unifi_config_map",
	"unifi_active_clients",
	"unifi_firewall_policies",
	"unifi_trace_endpoint",
	"unifi_traffic_matching_lists",
	"unifi_device_health",
	"unifi_wan_vpn_status",
	"unifi_wifi_and_dns",
	"unifi_audit_firewall",
	"unifi_acl_rules",
	"unifi_audit_gateway",
}

// DiagnosticToolNames returns the curated read-only diagnostic tool names.
func DiagnosticToolNames() []string {
	return slices.Clone(diagnosticToolNames)
}

func requireDiagnostics(backend Backend) (diagnostics.API, error) {
	if backend.Diagnostics == nil {
		return nil, unifi.NewError(unifi.CodeAPINotConfigured, "UniFi API is not configured")
	}
	return backend.Diagnostics, nil
}

func nullableStringProp(description string) map[string]any {
	return map[string]any{
		"type":        []string{"string", "null"},
		"description": description,
	}
}

func nullableBoolProp(description string) map[string]any {
	return map[string]any{
		"type":        []string{"boolean", "null"},
		"description": description,
	}
}

func registerDiagnosticTools(server *mcp.Server, backend Backend) {
	registerTool(server, &mcp.Tool{
		Name:        "unifi_config_map",
		Title:       "UniFi Config Map",
		Description: "Map UniFi sites, networks, zones, devices, uplinks, and port state.",
		InputSchema: objectSchema(nil, nil),
		Annotations: readOnlyAnnotations(),
	}, backend, func(ctx context.Context, raw []byte) (any, error) {
		var args struct{}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		api, err := requireDiagnostics(backend)
		if err != nil {
			return nil, err
		}
		return diagnostics.BuildConfigMap(ctx, api)
	})

	registerTool(server, &mcp.Tool{
		Name:        "unifi_active_clients",
		Title:       "UniFi Active Clients",
		Description: "List active clients with attachment and network information.",
		InputSchema: objectSchema(map[string]any{
			"query":      nullableStringProp("Optional case-insensitive substring matching client id, name, MAC, or IP address."),
			"network_id": nullableStringProp("Optional network UUID filter."),
			"offset": map[string]any{
				"type":        "integer",
				"minimum":     0,
				"default":     0,
				"description": "Zero-based pagination offset.",
			},
			"limit": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     unifi.PageLimit,
				"default":     100,
				"description": "Maximum number of clients to return (1-200).",
			},
		}, nil),
		Annotations: readOnlyAnnotations(),
	}, backend, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			Query     jsontext.Value `json:"query"`
			NetworkID jsontext.Value `json:"network_id"`
			Offset    jsontext.Value `json:"offset"`
			Limit     jsontext.Value `json:"limit"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		query, err := decodeOptionalStringArg(args.Query)
		if err != nil {
			return nil, err
		}
		networkID, err := decodeOptionalStringArg(args.NetworkID)
		if err != nil {
			return nil, err
		}
		offset, err := decodeStrictIntArg(args.Offset, 0)
		if err != nil {
			return nil, err
		}
		limit, err := decodeStrictIntArg(args.Limit, 100)
		if err != nil {
			return nil, err
		}
		api, err := requireDiagnostics(backend)
		if err != nil {
			return nil, err
		}
		return diagnostics.BuildActiveClients(ctx, api, query, networkID, offset, limit)
	})

	registerTool(server, &mcp.Tool{
		Name:        "unifi_firewall_policies",
		Title:       "UniFi Firewall Policies",
		Description: "List firewall policies, zones, ordering, and resolved selectors.",
		InputSchema: objectSchema(map[string]any{
			"enabled":             nullableBoolProp("Optional filter for enabled or disabled firewall policies."),
			"source_zone_id":      nullableStringProp("Optional source firewall zone UUID filter."),
			"destination_zone_id": nullableStringProp("Optional destination firewall zone UUID filter."),
		}, nil),
		Annotations: readOnlyAnnotations(),
	}, backend, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			Enabled           jsontext.Value `json:"enabled"`
			SourceZoneID      jsontext.Value `json:"source_zone_id"`
			DestinationZoneID jsontext.Value `json:"destination_zone_id"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		enabled, err := decodeOptionalBoolArg(args.Enabled)
		if err != nil {
			return nil, err
		}
		srcZoneID, err := decodeOptionalStringArg(args.SourceZoneID)
		if err != nil {
			return nil, err
		}
		dstZoneID, err := decodeOptionalStringArg(args.DestinationZoneID)
		if err != nil {
			return nil, err
		}
		api, err := requireDiagnostics(backend)
		if err != nil {
			return nil, err
		}
		return diagnostics.BuildFirewallPolicies(ctx, api, enabled, srcZoneID, dstZoneID)
	})

	registerTool(server, &mcp.Tool{
		Name:        "unifi_trace_endpoint",
		Title:       "Trace UniFi Endpoint",
		Description: "Trace active endpoints across devices, networks, firewall policies, and ACL rules.",
		InputSchema: objectSchema(map[string]any{
			"identifier": map[string]any{
				"type":        "string",
				"minLength":   1,
				"description": "Client identifier, name, MAC address, or IP address to trace.",
			},
		}, []string{"identifier"}),
		Annotations: readOnlyAnnotations(),
	}, backend, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			Identifier jsontext.Value `json:"identifier"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		identifier, err := decodeRequiredStringArg(args.Identifier, "identifier")
		if err != nil {
			return nil, err
		}
		api, err := requireDiagnostics(backend)
		if err != nil {
			return nil, err
		}
		return diagnostics.BuildEndpointTrace(ctx, api, identifier)
	})

	registerTool(server, &mcp.Tool{
		Name:        "unifi_traffic_matching_lists",
		Title:       "UniFi Traffic Matching Lists",
		Description: "List site traffic matching lists and optional firewall policy references.",
		InputSchema: objectSchema(map[string]any{
			"site_id": nullableStringProp("Optional site UUID filter."),
			"list_type": map[string]any{
				"type":        []string{"string", "null"},
				"enum":        []any{"PORTS", "IPV4_ADDRESSES", "IPV6_ADDRESSES", nil},
				"description": "Optional list type filter.",
			},
			"include_references": map[string]any{
				"type":        "boolean",
				"default":     true,
				"description": "Include reverse references from firewall policies.",
			},
		}, nil),
		Annotations: readOnlyAnnotations(),
	}, backend, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID            jsontext.Value `json:"site_id"`
			ListType          jsontext.Value `json:"list_type"`
			IncludeReferences jsontext.Value `json:"include_references"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		siteID, err := decodeOptionalStringArg(args.SiteID)
		if err != nil {
			return nil, err
		}
		listType, err := decodeOptionalStringArg(args.ListType)
		if err != nil {
			return nil, err
		}
		includeRefs, err := decodeBoolDefaultArg(args.IncludeReferences, true)
		if err != nil {
			return nil, err
		}
		api, err := requireDiagnostics(backend)
		if err != nil {
			return nil, err
		}
		return diagnostics.BuildTrafficMatchingLists(ctx, api, siteID, listType, includeRefs)
	})

	registerTool(server, &mcp.Tool{
		Name:        "unifi_device_health",
		Title:       "UniFi Device Health",
		Description: "Inspect device health, PoE port state, and latest controller statistics.",
		InputSchema: objectSchema(map[string]any{
			"site_id": nullableStringProp("Optional site UUID filter."),
			"state":   nullableStringProp("Optional case-insensitive device state filter."),
		}, nil),
		Annotations: readOnlyAnnotations(),
	}, backend, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID jsontext.Value `json:"site_id"`
			State  jsontext.Value `json:"state"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		siteID, err := decodeOptionalStringArg(args.SiteID)
		if err != nil {
			return nil, err
		}
		state, err := decodeOptionalStringArg(args.State)
		if err != nil {
			return nil, err
		}
		api, err := requireDiagnostics(backend)
		if err != nil {
			return nil, err
		}
		return diagnostics.BuildDeviceHealth(ctx, api, siteID, state)
	})

	registerTool(server, &mcp.Tool{
		Name:        "unifi_wan_vpn_status",
		Title:       "UniFi WAN & VPN Status",
		Description: "Summarize WAN links, VPN servers, and site-to-site VPN tunnels without secrets.",
		InputSchema: objectSchema(map[string]any{
			"site_id": nullableStringProp("Optional site UUID filter."),
		}, nil),
		Annotations: readOnlyAnnotations(),
	}, backend, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID jsontext.Value `json:"site_id"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		siteID, err := decodeOptionalStringArg(args.SiteID)
		if err != nil {
			return nil, err
		}
		api, err := requireDiagnostics(backend)
		if err != nil {
			return nil, err
		}
		return diagnostics.BuildWanVpnStatus(ctx, api, siteID)
	})

	registerTool(server, &mcp.Tool{
		Name:        "unifi_wifi_and_dns",
		Title:       "UniFi Wi-Fi & DNS",
		Description: "Inspect Wi-Fi broadcasts, DNS policies, and RADIUS profile metadata without secrets.",
		InputSchema: objectSchema(map[string]any{
			"site_id": nullableStringProp("Optional site UUID filter."),
		}, nil),
		Annotations: readOnlyAnnotations(),
	}, backend, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID jsontext.Value `json:"site_id"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		siteID, err := decodeOptionalStringArg(args.SiteID)
		if err != nil {
			return nil, err
		}
		api, err := requireDiagnostics(backend)
		if err != nil {
			return nil, err
		}
		return diagnostics.BuildWifiAndDNS(ctx, api, siteID)
	})

	registerTool(server, &mcp.Tool{
		Name:        "unifi_audit_firewall",
		Title:       "Audit UniFi Firewall",
		Description: "Run a read-only static audit of firewall policies, zones, traffic matching lists, and ACL rule presence.",
		InputSchema: objectSchema(map[string]any{
			"site_id": nullableStringProp("Optional site UUID filter."),
		}, nil),
		Annotations: readOnlyAnnotations(),
	}, backend, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID jsontext.Value `json:"site_id"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		siteID, err := decodeOptionalStringArg(args.SiteID)
		if err != nil {
			return nil, err
		}
		api, err := requireDiagnostics(backend)
		if err != nil {
			return nil, err
		}
		return diagnostics.BuildAuditFirewall(ctx, api, siteID)
	})

	registerTool(server, &mcp.Tool{
		Name:        "unifi_acl_rules",
		Title:       "UniFi Switch ACL Rules",
		Description: "List secret-free switch ACL rules with optional site and enabled filters.",
		InputSchema: objectSchema(map[string]any{
			"site_id": nullableStringProp("Optional site UUID filter."),
			"enabled": nullableBoolProp("Optional enabled filter."),
		}, nil),
		Annotations: readOnlyAnnotations(),
	}, backend, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID  jsontext.Value `json:"site_id"`
			Enabled jsontext.Value `json:"enabled"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		siteID, err := decodeOptionalStringArg(args.SiteID)
		if err != nil {
			return nil, err
		}
		enabled, err := decodeOptionalBoolArg(args.Enabled)
		if err != nil {
			return nil, err
		}
		api, err := requireDiagnostics(backend)
		if err != nil {
			return nil, err
		}
		return diagnostics.BuildACLRules(ctx, api, siteID, enabled)
	})

	registerTool(server, &mcp.Tool{
		Name:        "unifi_audit_gateway",
		Title:       "Audit UniFi Gateway",
		Description: "Run a composite read-only UniFi Gateway security and health audit.",
		InputSchema: objectSchema(map[string]any{
			"site_id": nullableStringProp("Optional site UUID filter."),
		}, nil),
		Annotations: readOnlyAnnotations(),
	}, backend, func(ctx context.Context, raw []byte) (any, error) {
		var args struct {
			SiteID jsontext.Value `json:"site_id"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		siteID, err := decodeOptionalStringArg(args.SiteID)
		if err != nil {
			return nil, err
		}
		api, err := requireDiagnostics(backend)
		if err != nil {
			return nil, err
		}
		return diagnostics.BuildGatewayAudit(ctx, api, siteID)
	})
}
