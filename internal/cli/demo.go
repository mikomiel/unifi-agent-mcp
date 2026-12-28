package cli

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	demoSiteID          = "00000000-0000-4000-8000-000000000001"
	demoNetMgmtID       = "00000000-0000-4000-8000-000000000101"
	demoNetInternalID   = "00000000-0000-4000-8000-000000000102"
	demoNetIoTID        = "00000000-0000-4000-8000-000000000103"
	demoZoneGatewayID   = "00000000-0000-4000-8000-000000000201"
	demoZoneInternalID  = "00000000-0000-4000-8000-000000000202"
	demoZoneIoTID       = "00000000-0000-4000-8000-000000000203"
	demoZoneExternalID  = "00000000-0000-4000-8000-000000000204"
	demoDevGatewayID    = "00000000-0000-4000-8000-000000000301"
	demoDevSwitchID     = "00000000-0000-4000-8000-000000000302"
	demoDevAPID         = "00000000-0000-4000-8000-000000000303"
	demoClientWorkID    = "00000000-0000-4000-8000-000000000401"
	demoClientNASID     = "00000000-0000-4000-8000-000000000402"
	demoClientSensorID  = "00000000-0000-4000-8000-000000000403"
	demoClientLaptopID  = "00000000-0000-4000-8000-000000000404"
	demoListWebPortsID  = "00000000-0000-4000-8000-000000000501"
	demoListUnusedID    = "00000000-0000-4000-8000-000000000502"
	demoPolSysID        = "00000000-0000-4000-8000-000000000601"
	demoPolBroadID      = "00000000-0000-4000-8000-000000000602"
	demoPolDisabledID   = "00000000-0000-4000-8000-000000000603"
	demoPolListRefID    = "00000000-0000-4000-8000-000000000604"
	demoPolBlockExtID   = "00000000-0000-4000-8000-000000000605"
	demoACLAllowID      = "00000000-0000-4000-8000-000000000701"
	demoACLBlockID      = "00000000-0000-4000-8000-000000000702"
	demoWANPrimaryID    = "00000000-0000-4000-8000-000000000801"
	demoWANBackupID     = "00000000-0000-4000-8000-000000000802"
	demoVPNServerID     = "00000000-0000-4000-8000-000000000803"
	demoTunnelID        = "00000000-0000-4000-8000-000000000804"
	demoWiFiMainID      = "00000000-0000-4000-8000-000000000901"
	demoWiFiGuestID     = "00000000-0000-4000-8000-000000000902"
	demoDNSARecordID    = "00000000-0000-4000-8000-000000000903"
	demoDNSCNameID      = "00000000-0000-4000-8000-000000000904"
	demoRADIUSProfileID = "00000000-0000-4000-8000-000000000905"
	demoSitePrefix      = "/v1/sites/" + demoSiteID + "/"
)

// DemoClient serves a compact, synthetic, secret-free UniFi Network 11 dataset
// implementing diagnostics.API. Every read returns deep-copied maps and slices.
type DemoClient struct {
	objects     map[string]map[string]any
	collections map[string][]map[string]any
}

// NewDemoClient constructs an isolated in-memory synthetic UniFi Network 11 client.
func NewDemoClient() *DemoClient {
	sysMeta := map[string]any{"origin": "SYSTEM_DEFINED", "configurable": false}
	usrMeta := map[string]any{"origin": "USER_DEFINED", "configurable": true}

	networks := []map[string]any{
		{
			"id":                demoNetMgmtID,
			"name":              "Management",
			"vlanId":            1,
			"enabled":           true,
			"default":           true,
			"management":        "GATEWAY",
			"zoneId":            demoZoneInternalID,
			"deviceId":          demoDevGatewayID,
			"ipv4Configuration": map[string]any{"hostIpAddress": "192.0.2.1", "prefixLength": 24},
			"metadata":          sysMeta,
		},
		{
			"id":                demoNetInternalID,
			"name":              "Internal",
			"vlanId":            10,
			"enabled":           true,
			"default":           false,
			"management":        "GATEWAY",
			"zoneId":            demoZoneInternalID,
			"deviceId":          demoDevGatewayID,
			"ipv4Configuration": map[string]any{"hostIpAddress": "198.51.100.1", "prefixLength": 24},
			"metadata":          usrMeta,
		},
		{
			"id":                demoNetIoTID,
			"name":              "IoT",
			"vlanId":            20,
			"enabled":           true,
			"default":           false,
			"management":        "GATEWAY",
			"zoneId":            demoZoneIoTID,
			"deviceId":          demoDevGatewayID,
			"ipv4Configuration": map[string]any{"hostIpAddress": "203.0.113.1", "prefixLength": 24},
			"metadata":          usrMeta,
		},
	}

	zones := []map[string]any{
		{"id": demoZoneGatewayID, "name": "Gateway", "networkIds": []any{}, "metadata": sysMeta},
		{"id": demoZoneInternalID, "name": "Internal", "networkIds": []any{demoNetMgmtID, demoNetInternalID}, "metadata": sysMeta},
		{"id": demoZoneIoTID, "name": "IoT", "networkIds": []any{demoNetIoTID}, "metadata": usrMeta},
		{"id": demoZoneExternalID, "name": "External", "networkIds": []any{}, "metadata": sysMeta},
	}

	devices := []map[string]any{
		{
			"id":              demoDevGatewayID,
			"name":            "UDM-Pro-Demo",
			"model":           "UDM-Pro",
			"macAddress":      "02:00:00:00:00:01",
			"ipAddress":       "192.0.2.1",
			"state":           "ONLINE",
			"supported":       true,
			"firmwareVersion": "4.2.12",
			"features":        []any{"routing", "switching"},
			"interfaces": map[string]any{
				"ports": []any{
					map[string]any{"idx": 1, "state": "UP", "connector": "RJ45", "speedMbps": 1000, "maxSpeedMbps": 1000},
					map[string]any{"idx": 9, "state": "UP", "connector": "RJ45", "speedMbps": 1000, "maxSpeedMbps": 1000},
				},
			},
		},
		{
			"id":              demoDevSwitchID,
			"name":            "USW-Pro-24-PoE-Demo",
			"model":           "USW-Pro-24-PoE",
			"macAddress":      "02:00:00:00:00:02",
			"ipAddress":       "192.0.2.2",
			"state":           "ONLINE",
			"supported":       true,
			"firmwareVersion": "7.1.26",
			"uplink":          map[string]any{"deviceId": demoDevGatewayID},
			"features":        []any{"switching", "poe"},
			"interfaces": map[string]any{
				"ports": []any{
					map[string]any{"idx": 1, "state": "UP", "connector": "RJ45", "speedMbps": 1000, "maxSpeedMbps": 1000, "poeEnabled": false, "poeState": "OFF", "poePowerWatts": 0.0},
					map[string]any{"idx": 2, "state": "UP", "connector": "RJ45", "speedMbps": 100, "maxSpeedMbps": 1000, "poeEnabled": false, "poeState": "OFF", "poePowerWatts": 0.0},
					map[string]any{"idx": 3, "state": "UP", "connector": "RJ45", "speedMbps": 1000, "maxSpeedMbps": 1000, "poeEnabled": true, "poeState": "UP", "poePowerWatts": 9.4},
				},
			},
		},
		{
			"id":              demoDevAPID,
			"name":            "U6-Pro-Demo",
			"model":           "U6-Pro",
			"macAddress":      "02:00:00:00:00:03",
			"ipAddress":       "192.0.2.3",
			"state":           "ONLINE",
			"supported":       true,
			"firmwareVersion": "6.6.78",
			"uplink":          map[string]any{"deviceId": demoDevSwitchID},
			"features":        []any{"wifi"},
			"interfaces": map[string]any{
				"ports": []any{
					map[string]any{"idx": 1, "state": "UP", "connector": "RJ45", "speedMbps": 1000, "maxSpeedMbps": 1000},
				},
			},
		},
	}

	deviceStats := map[string]map[string]any{
		demoDevGatewayID: {
			"uptimeSec": 864000, "cpuUtilizationPct": 18.5, "memoryUtilizationPct": 44.2,
			"loadAverage1Min": 0.42, "loadAverage5Min": 0.38, "loadAverage15Min": 0.35,
			"lastHeartbeatAt": "2026-01-01T00:00:00Z", "uplink": map[string]any{"txRateBps": 2400000, "rxRateBps": 18500000},
		},
		demoDevSwitchID: {
			"uptimeSec": 864000, "cpuUtilizationPct": 12.0, "memoryUtilizationPct": 36.0,
			"loadAverage1Min": 0.21, "loadAverage5Min": 0.19, "loadAverage15Min": 0.18,
			"lastHeartbeatAt": "2026-01-01T00:00:00Z", "uplink": map[string]any{"txRateBps": 4200000, "rxRateBps": 6100000},
		},
		demoDevAPID: {
			"uptimeSec": 432000, "cpuUtilizationPct": 9.5, "memoryUtilizationPct": 41.0,
			"loadAverage1Min": 0.15, "loadAverage5Min": 0.14, "loadAverage15Min": 0.12,
			"lastHeartbeatAt": "2026-01-01T00:00:00Z", "uplink": map[string]any{"txRateBps": 1200000, "rxRateBps": 3100000},
		},
	}

	clients := []map[string]any{
		{
			"id": demoClientWorkID, "name": "Workstation-Demo", "type": "WIRED", "macAddress": "02:00:00:00:01:01",
			"ipAddress": "198.51.100.10", "connectedAt": "2026-01-01T00:00:00Z", "lastSeenAt": "2026-01-01T01:00:00Z",
			"uplinkDeviceId": demoDevSwitchID, "access": map[string]any{"type": "DEFAULT", "authorized": true},
			"hostname": "workstation.example.test", "manufacturer": "Example Corp", "osName": "Linux",
		},
		{
			"id": demoClientNASID, "name": "NAS-Demo", "type": "WIRED", "macAddress": "02:00:00:00:01:02",
			"ipAddress": "198.51.100.20", "connectedAt": "2026-01-01T00:00:00Z", "lastSeenAt": "2026-01-01T01:00:00Z",
			"uplinkDeviceId": demoDevSwitchID, "access": map[string]any{"type": "DEFAULT", "authorized": true},
			"hostname": "nas.example.test", "manufacturer": "Example Storage", "osName": "Linux",
		},
		{
			"id": demoClientSensorID, "name": "Sensor-Demo", "type": "WIRELESS", "macAddress": "02:00:00:00:02:01",
			"ipAddress": "203.0.113.50", "connectedAt": "2026-01-01T00:00:00Z", "lastSeenAt": "2026-01-01T01:00:00Z",
			"uplinkDeviceId": demoDevAPID, "access": map[string]any{"type": "DEFAULT", "authorized": true},
			"hostname": "sensor.example.test", "manufacturer": "Example IoT", "osName": "RTOS",
		},
		{
			"id": demoClientLaptopID, "name": "Laptop-Demo", "type": "WIRELESS", "macAddress": "02:00:00:00:01:03",
			"ipAddress": "198.51.100.30", "connectedAt": "2026-01-01T00:00:00Z", "lastSeenAt": "2026-01-01T01:00:00Z",
			"uplinkDeviceId": demoDevAPID, "access": map[string]any{"type": "DEFAULT", "authorized": true},
			"hostname": "laptop.example.test", "manufacturer": "Example Mobile", "osName": "macOS",
		},
	}

	lists := []map[string]any{
		{
			"id": demoListWebPortsID, "name": "Web-Ports-Demo", "type": "PORTS",
			"items": []any{map[string]any{"type": "PORT_NUMBER", "value": 443}, map[string]any{"type": "PORT_NUMBER", "value": 8443}},
		},
		{
			"id": demoListUnusedID, "name": "Legacy-Hosts-Demo", "type": "IPV4_ADDRESSES",
			"items": []any{map[string]any{"type": "IP_ADDRESS", "value": "203.0.113.99"}},
		},
	}

	policies := []map[string]any{
		{
			"id": demoPolSysID, "name": "Allow Return Traffic", "enabled": true, "index": int64(2147483647),
			"action":                map[string]any{"type": "ALLOW"},
			"source":                map[string]any{"zoneId": demoZoneInternalID},
			"destination":           map[string]any{"zoneId": demoZoneIoTID},
			"connectionStateFilter": []any{"ESTABLISHED", "RELATED"},
			"loggingEnabled":        false, "reportFlowEnabled": false, "metadata": sysMeta,
		},
		{
			"id": demoPolBroadID, "name": "Allow IoT to Internal", "enabled": true, "index": int64(10000),
			"action":         map[string]any{"type": "ALLOW"},
			"source":         map[string]any{"zoneId": demoZoneIoTID},
			"destination":    map[string]any{"zoneId": demoZoneInternalID},
			"loggingEnabled": false, "reportFlowEnabled": true, "metadata": usrMeta,
		},
		{
			"id": demoPolDisabledID, "name": "Temp Debug Rule", "enabled": false, "index": int64(10010),
			"action":         map[string]any{"type": "ALLOW"},
			"source":         map[string]any{"zoneId": demoZoneInternalID},
			"destination":    map[string]any{"zoneId": demoZoneIoTID},
			"loggingEnabled": true, "reportFlowEnabled": true, "metadata": usrMeta,
		},
		{
			"id": demoPolListRefID, "name": "Allow Internal Web to IoT", "enabled": true, "index": int64(10020),
			"action": map[string]any{"type": "ALLOW"},
			"source": map[string]any{"zoneId": demoZoneInternalID},
			"destination": map[string]any{
				"zoneId": demoZoneIoTID,
				"trafficFilter": map[string]any{
					"portFilter": map[string]any{"type": "TRAFFIC_MATCHING_LIST", "trafficMatchingListId": demoListWebPortsID},
				},
			},
			"loggingEnabled": true, "reportFlowEnabled": true, "metadata": usrMeta,
		},
		{
			"id": demoPolBlockExtID, "name": "Block IoT to External", "enabled": true, "index": int64(10030),
			"action":         map[string]any{"type": "BLOCK"},
			"source":         map[string]any{"zoneId": demoZoneIoTID},
			"destination":    map[string]any{"zoneId": demoZoneExternalID},
			"loggingEnabled": true, "reportFlowEnabled": false, "metadata": usrMeta,
		},
	}

	aclRules := []map[string]any{
		{
			"id": demoACLAllowID, "name": "Allow Workstation to NAS", "enabled": true, "index": int64(100),
			"type": "IPV4", "action": "ALLOW", "networkIdFilter": demoNetInternalID,
			"sourceFilter":      map[string]any{"ipAddressesOrSubnets": []any{"198.51.100.10"}},
			"destinationFilter": map[string]any{"ipAddressesOrSubnets": []any{"198.51.100.20"}},
			"metadata":          usrMeta,
		},
		{
			"id": demoACLBlockID, "name": "Block IoT Management", "enabled": true, "index": int64(200),
			"type": "IPV4", "action": "BLOCK", "networkIdFilter": demoNetIoTID,
			"sourceFilter":      map[string]any{"networkIds": []any{demoNetIoTID}},
			"destinationFilter": map[string]any{"ipAddressesOrSubnets": []any{"192.0.2.0/24"}},
			"metadata":          usrMeta,
		},
	}

	objects := map[string]map[string]any{
		"/v1/info": {"applicationVersion": "11.0.24"},
	}
	for _, n := range networks {
		objects[demoSitePrefix+"networks/"+n["id"].(string)] = n
	}
	for _, d := range devices {
		id := d["id"].(string)
		objects[demoSitePrefix+"devices/"+id] = d
		objects[demoSitePrefix+"devices/"+id+"/statistics/latest"] = deviceStats[id]
	}
	for _, c := range clients {
		objects[demoSitePrefix+"clients/"+c["id"].(string)] = c
	}

	collections := map[string][]map[string]any{
		"/v1/sites": {
			{"id": demoSiteID, "name": "Home Lab Demo", "internalReference": "default"},
		},
		demoSitePrefix + "networks":               networks,
		demoSitePrefix + "firewall/zones":         zones,
		demoSitePrefix + "devices":                devices,
		demoSitePrefix + "clients":                clients,
		demoSitePrefix + "traffic-matching-lists": lists,
		demoSitePrefix + "firewall/policies":      policies,
		demoSitePrefix + "acl-rules":              aclRules,
		demoSitePrefix + "wans": {
			{
				"id": demoWANPrimaryID, "name": "WAN1 Primary", "type": "ETHERNET", "enabled": true,
				"state": "UP", "role": "PRIMARY", "interface": "eth8",
				"ipAddress": "192.0.2.254", "gateway": "192.0.2.253", "subnet": "192.0.2.252/30",
				"dnsServers": []any{"192.0.2.53"}, "failoverPriority": 1, "metadata": usrMeta,
			},
			{
				"id": demoWANBackupID, "name": "WAN2 Backup", "type": "ETHERNET", "enabled": true,
				"state": "UP", "role": "SECONDARY", "interface": "eth9",
				"ipAddress": "198.51.100.254", "gateway": "198.51.100.253", "subnet": "198.51.100.252/30",
				"dnsServers": []any{"198.51.100.53"}, "failoverPriority": 2, "metadata": usrMeta,
			},
		},
		demoSitePrefix + "vpn/servers": {
			{
				"id": demoVPNServerID, "name": "HomeLab-WG-Demo", "type": "WIREGUARD", "enabled": true,
				"state": "UP", "port": 51820, "subnet": "203.0.113.224/28", "interface": "wg0", "metadata": usrMeta,
			},
		},
		demoSitePrefix + "vpn/site-to-site-tunnels": {
			{
				"id": demoTunnelID, "name": "Branch-Tunnel-Demo", "type": "IPSEC", "enabled": true,
				"state": "UP", "localIp": "192.0.2.254", "remoteIp": "203.0.113.254",
				"remoteEndpoint": "branch.example.test", "localSubnets": []any{"198.51.100.0/24"},
				"remoteSubnets": []any{"203.0.113.128/25"}, "interface": "vti0", "metadata": usrMeta,
			},
		},
		demoSitePrefix + "wifi/broadcasts": {
			{
				"id": demoWiFiMainID, "name": "HomeLab-Main-Demo", "enabled": true, "type": "STANDARD",
				"securityProtocol": "WPA3", "networkId": demoNetInternalID,
				"broadcastingFrequencies": []any{"5GHz", "6GHz"}, "hideName": false, "clientIsolationEnabled": false,
				"metadata": usrMeta,
			},
			{
				"id": demoWiFiGuestID, "name": "HomeLab-Guest-Demo", "enabled": true, "type": "GUEST",
				"securityProtocol": "WPA2_PSK", "networkId": demoNetIoTID,
				"broadcastingFrequencies": []any{"2.4GHz", "5GHz"}, "hideName": false, "clientIsolationEnabled": false,
				"metadata": usrMeta,
			},
		},
		demoSitePrefix + "dns/policies": {
			{"id": demoDNSARecordID, "type": "A_RECORD", "enabled": true, "domain": "nas.example.test", "ipAddress": "198.51.100.20", "ttlSeconds": 300, "metadata": usrMeta},
			{"id": demoDNSCNameID, "type": "CNAME_RECORD", "enabled": true, "domain": "portal.example.test", "targetDomain": "nas.example.test", "ttlSeconds": 300, "metadata": usrMeta},
		},
		demoSitePrefix + "radius/profiles": {
			{"id": demoRADIUSProfileID, "name": "HomeLab-RADIUS-Demo", "metadata": usrMeta},
		},
	}

	return &DemoClient{objects: objects, collections: collections}
}

// Get returns a deep-copied synthetic object for path.
func (d *DemoClient) Get(ctx context.Context, path string, query url.Values) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if path == demoSitePrefix+"firewall/policies/ordering" {
		srcZone := strings.TrimSpace(query.Get("sourceFirewallZoneId"))
		dstZone := strings.TrimSpace(query.Get("destinationFirewallZoneId"))
		return d.policyOrdering(srcZone, dstZone), nil
	}
	obj, ok := d.objects[path]
	if !ok {
		return nil, unifi.NewError(unifi.CodeAPIUnsupported, "demo endpoint not found")
	}
	return deepCopyMap(obj), nil
}

// GetAll returns a deep-copied page from a synthetic collection, honoring offset and limit.
func (d *DemoClient) GetAll(ctx context.Context, path string, extraQuery url.Values) (unifi.PageResult, error) {
	if err := ctx.Err(); err != nil {
		return unifi.PageResult{}, err
	}
	items, ok := d.collections[path]
	if !ok {
		return unifi.PageResult{}, unifi.NewError(unifi.CodeAPIUnsupported, "demo collection not found")
	}
	return sliceDemoPage(items, extraQuery)
}

// GetAllFiltered returns deep-copied items matching a simple eq/and filter expression.
func (d *DemoClient) GetAllFiltered(ctx context.Context, path, filterExpr string) (unifi.PageResult, error) {
	if err := ctx.Err(); err != nil {
		return unifi.PageResult{}, err
	}
	items, ok := d.collections[path]
	if !ok {
		return unifi.PageResult{}, unifi.NewError(unifi.CodeAPIUnsupported, "demo collection not found")
	}
	expr := strings.TrimSpace(filterExpr)
	if expr == "" {
		return sliceDemoPage(items, nil)
	}
	matched := make([]map[string]any, 0, len(items))
	for _, item := range items {
		if matchesDemoFilter(item, expr) {
			matched = append(matched, item)
		}
	}
	return sliceDemoPage(matched, nil)
}

func (d *DemoClient) policyOrdering(srcZone, dstZone string) map[string]any {
	before := make([]any, 0)
	after := make([]any, 0)
	for _, pol := range d.collections[demoSitePrefix+"firewall/policies"] {
		src, _ := pol["source"].(map[string]any)
		dst, _ := pol["destination"].(map[string]any)
		sz, _ := src["zoneId"].(string)
		dz, _ := dst["zoneId"].(string)
		if srcZone != "" && !strings.EqualFold(sz, srcZone) {
			continue
		}
		if dstZone != "" && !strings.EqualFold(dz, dstZone) {
			continue
		}
		meta, _ := pol["metadata"].(map[string]any)
		origin, _ := meta["origin"].(string)
		if origin == "SYSTEM_DEFINED" {
			continue
		}
		id, _ := pol["id"].(string)
		if idx, ok := pol["index"].(int64); ok && idx >= 2147483647 {
			after = append(after, id)
		} else {
			before = append(before, id)
		}
	}
	return map[string]any{
		"orderedFirewallPolicyIds": map[string]any{
			"beforeSystemDefined": before,
			"afterSystemDefined":  after,
		},
	}
}

func sliceDemoPage(items []map[string]any, query url.Values) (unifi.PageResult, error) {
	offset := 0
	limit := len(items)
	if query != nil {
		if rawOff := strings.TrimSpace(query.Get("offset")); rawOff != "" {
			n, err := strconv.Atoi(rawOff)
			if err != nil || n < 0 {
				return unifi.PageResult{}, unifi.NewError(unifi.CodeInputInvalid, "offset must be a non-negative integer")
			}
			offset = n
		}
		if rawLim := strings.TrimSpace(query.Get("limit")); rawLim != "" {
			n, err := strconv.Atoi(rawLim)
			if err != nil || n < 1 {
				return unifi.PageResult{}, unifi.NewError(unifi.CodeInputInvalid, "limit must be a positive integer")
			}
			limit = n
		}
	}
	if offset >= len(items) {
		return unifi.PageResult{Items: make([]map[string]any, 0), Total: len(items), Truncated: false}, nil
	}
	end := min(offset+limit, len(items))
	out := make([]map[string]any, 0, end-offset)
	for _, item := range items[offset:end] {
		out = append(out, deepCopyMap(item))
	}
	return unifi.PageResult{
		Items:     out,
		Total:     len(items),
		Truncated: end < len(items),
	}, nil
}

func matchesDemoFilter(item map[string]any, expr string) bool {
	if strings.HasPrefix(expr, "and(") && strings.HasSuffix(expr, ")") {
		inner := expr[len("and(") : len(expr)-1]
		for part := range strings.SplitSeq(inner, ",") {
			if !matchesDemoFilter(item, strings.TrimSpace(part)) {
				return false
			}
		}
		return true
	}
	fieldPath, rest, ok := strings.Cut(expr, ".eq('")
	if !ok || !strings.HasSuffix(rest, "')") {
		return false
	}
	want := rest[:len(rest)-2]
	var cur any = item
	for seg := range strings.SplitSeq(fieldPath, ".") {
		m, ok := cur.(map[string]any)
		if !ok || m == nil {
			return false
		}
		cur, ok = m[seg]
		if !ok {
			return false
		}
	}
	got, ok := cur.(string)
	return ok && strings.EqualFold(got, want)
}

func deepCopyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = deepCopyValue(v)
	}
	return dst
}

func deepCopyValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return deepCopyMap(tv)
	case []any:
		if tv == nil {
			return nil
		}
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = deepCopyValue(item)
		}
		return out
	default:
		return v
	}
}
