package diagnostics

import (
	"slices"
	"strings"
	"testing"

	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	gwZoneSrc = "00000000-0000-4000-8000-000000000010"
	gwZoneDst = "00000000-0000-4000-8000-000000000011"
	gwZoneAlt = "00000000-0000-4000-8000-000000000012"
	gwPol1    = "00000000-0000-4000-8000-000000000101"
	gwPol2    = "00000000-0000-4000-8000-000000000102"
	gwPol3    = "00000000-0000-4000-8000-000000000103"
	gwPolSys  = "00000000-0000-4000-8000-000000000199"
	gwDev2    = "00000000-0000-4000-8000-000000000032"
	gwWAN1    = "00000000-0000-4000-8000-000000000401"
	gwWAN2    = "00000000-0000-4000-8000-000000000402"
	gwWiFi1   = "00000000-0000-4000-8000-000000000501"
	gwWiFi2   = "00000000-0000-4000-8000-000000000502"
	gwWiFi3   = "00000000-0000-4000-8000-000000000503"
)

func newCleanGatewayAPI() *fakeACLAPI {
	base := "/v1/sites/" + aclTestSite
	api := newFakeACLAPI()
	api.details[base+"/devices/"+aclTestDev1] = map[string]any{
		"id":    aclTestDev1,
		"name":  "CoreGateway",
		"state": "ONLINE",
		"interfaces": map[string]any{
			"ports": []any{
				map[string]any{"idx": int64(1), "state": "UP", "connector": "RJ45", "speedMbps": int64(1000), "maxSpeedMbps": int64(1000)},
			},
		},
	}
	api.details[base+"/devices/"+aclTestDev1+"/statistics/latest"] = map[string]any{
		"cpuUtilizationPct":    18.0,
		"memoryUtilizationPct": 42.0,
	}
	api.pages[base+"/wans"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": gwWAN1, "name": "WAN1", "enabled": true, "state": "UP"},
		},
		Total: 1,
	}
	api.pages[base+"/wifi/broadcasts"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": gwWiFi1, "name": "CorpWiFi", "enabled": true, "securityProtocol": "WPA3", "clientIsolationEnabled": false},
		},
		Total: 1,
	}
	return api
}

func findingsByCode(t *testing.T, out map[string]any, code string) []map[string]any {
	t.Helper()
	all, ok := out["findings"].([]map[string]any)
	if !ok {
		t.Fatalf("findings type = %T, want []map[string]any", out["findings"])
	}
	var matched []map[string]any
	for _, f := range all {
		if f["code"] == code {
			matched = append(matched, f)
		}
	}
	return matched
}

func mkPolicy(id, name string, index int64, origin string, enabled bool, action, srcZone, dstZone, ipVer string, srcFilter map[string]any, sched map[string]any) map[string]any {
	src := map[string]any{"zoneId": srcZone}
	if srcFilter != nil {
		src["trafficFilter"] = srcFilter
	}
	p := map[string]any{
		"id":              id,
		"name":            name,
		"index":           index,
		"enabled":         enabled,
		"loggingEnabled":  true,
		"metadata":        map[string]any{"origin": origin, "configurable": origin == "USER_DEFINED"},
		"action":          map[string]any{"type": action},
		"source":          src,
		"destination":     map[string]any{"zoneId": dstZone},
		"ipProtocolScope": map[string]any{"ipVersion": ipVer},
	}
	if sched != nil {
		p["schedule"] = sched
	}
	return p
}

func TestBuildGatewayAuditCleanAndSinglePass(t *testing.T) {
	api := newCleanGatewayAPI()
	out, err := BuildGatewayAudit(t.Context(), api, aclTestSite)
	if err != nil {
		t.Fatalf("BuildGatewayAudit: %v", err)
	}
	if out["schema"] != unifi.APISchema || out["partial"] != false || out["truncated"] != false {
		t.Fatalf("unexpected envelope: %+v", out)
	}
	summary := out["summary"].(map[string]any)
	if summary["total"] != int64(0) {
		t.Fatalf("summary = %+v, want total=0", summary)
	}
	cats := out["categories"].(map[string]any)
	for _, cat := range gatewayAuditCategories {
		c := cats[cat].(map[string]any)
		if c["status"] != "pass" || c["high"] != int64(0) || c["warning"] != int64(0) || c["info"] != int64(0) {
			t.Fatalf("category %s = %+v, want clean pass", cat, c)
		}
	}
	base := "/v1/sites/" + aclTestSite
	for _, path := range []string{"/v1/info", "/v1/sites", base + "/firewall/policies", base + "/devices", base + "/wans", base + "/wifi/broadcasts"} {
		if api.calls[path] != 1 {
			t.Fatalf("call count for %s = %d, want 1", path, api.calls[path])
		}
	}
}

func TestBuildGatewayAuditShadowedPolicyCases(t *testing.T) {
	base := "/v1/sites/" + aclTestSite

	t.Run("positive ordering ALLOW and BLOCK/REJECT shadowing plus protocol coverage", func(t *testing.T) {
		api := newCleanGatewayAPI()
		api.pages[base+"/firewall/policies"] = unifi.PageResult{
			Items: []map[string]any{
				mkPolicy(gwPol1, "CatchAll Block", 200, "USER_DEFINED", true, "BLOCK", gwZoneSrc, gwZoneDst, "IPV4_AND_IPV6", nil, nil),
				mkPolicy(gwPol2, "Narrow Allow", 100, "USER_DEFINED", true, "ALLOW", gwZoneSrc, gwZoneDst, "IPV4", map[string]any{"type": "IP_ADDRESS"}, nil),
				mkPolicy(gwPol3, "Later Allow", 300, "USER_DEFINED", true, "ALLOW", gwZoneSrc, gwZoneDst, "IPV6", map[string]any{"type": "IP_ADDRESS"}, nil),
				mkPolicy(gwPolSys, "System Rule", firewall.DefaultRuleIndex, "SYSTEM_DEFINED", true, "ALLOW", gwZoneSrc, gwZoneDst, "IPV4_AND_IPV6", nil, nil),
			},
			Total: 4,
		}
		// Ordering places gwPol1 in beforeSystemDefined ahead of gwPol2 and gwPol3 in afterSystemDefined.
		api.details[base+"/firewall/policies/ordering"] = map[string]any{
			"orderedFirewallPolicyIds": map[string]any{
				"beforeSystemDefined": []any{gwPol1},
				"afterSystemDefined":  []any{gwPol2, gwPol3},
			},
		}
		out, err := BuildGatewayAudit(t.Context(), api, aclTestSite)
		if err != nil {
			t.Fatalf("BuildGatewayAudit: %v", err)
		}
		shadow := findingsByCode(t, out, "SHADOWED_POLICY")
		if len(shadow) != 2 {
			t.Fatalf("SHADOWED_POLICY count = %d, want 2: %+v", len(shadow), shadow)
		}
		if shadow[0]["object_id"] != gwPol2 || shadow[1]["object_id"] != gwPol3 {
			t.Fatalf("shadowed ids = %v, %v", shadow[0]["object_id"], shadow[1]["object_id"])
		}
		if shadow[0]["severity"] != "warning" || shadow[0]["category"] != categoryFirewallHygiene {
			t.Fatalf("unexpected finding metadata: %+v", shadow[0])
		}
	})

	t.Run("index fallback when ordering returns 404 preserves partial", func(t *testing.T) {
		api := newCleanGatewayAPI()
		api.pages[base+"/firewall/policies"] = unifi.PageResult{
			Items: []map[string]any{
				mkPolicy(gwPol1, "Allow All", 100, "USER_DEFINED", true, "ALLOW", gwZoneSrc, gwZoneDst, "IPV4", nil, nil),
				mkPolicy(gwPol2, "Allow One", 101, "USER_DEFINED", true, "ALLOW", gwZoneSrc, gwZoneDst, "IPV4", map[string]any{"type": "IP_ADDRESS"}, nil),
			},
			Total: 2,
		}
		out, err := BuildGatewayAudit(t.Context(), api, aclTestSite)
		if err != nil {
			t.Fatalf("BuildGatewayAudit: %v", err)
		}
		if out["partial"] != true {
			t.Fatalf("partial = %v, want true", out["partial"])
		}
		if got := out["unavailable_relations"].([]string); !slices.Equal(got, []string{"firewall_policy_ordering"}) {
			t.Fatalf("unavailable_relations = %v", got)
		}
		shadow := findingsByCode(t, out, "SHADOWED_POLICY")
		if len(shadow) != 1 || shadow[0]["object_id"] != gwPol2 {
			t.Fatalf("SHADOWED_POLICY = %+v", shadow)
		}
	})

	t.Run("ALLOW catch-all shadows later BLOCK and REJECT in same IP scope", func(t *testing.T) {
		api := newCleanGatewayAPI()
		api.pages[base+"/firewall/policies"] = unifi.PageResult{
			Items: []map[string]any{
				mkPolicy(gwPol1, "Allow V4", 50, "USER_DEFINED", true, "ALLOW", gwZoneAlt, gwZoneDst, "IPV4", nil, nil),
				mkPolicy(gwPol2, "Block V4", 51, "USER_DEFINED", true, "BLOCK", gwZoneAlt, gwZoneDst, "IPV4", map[string]any{"type": "IP_ADDRESS"}, nil),
				mkPolicy(gwPol3, "Reject V4", 52, "USER_DEFINED", true, "REJECT", gwZoneAlt, gwZoneDst, "IPV4", map[string]any{"type": "IP_ADDRESS"}, nil),
				mkPolicy("00000000-0000-4000-8000-000000000109", "Allow V6", 53, "USER_DEFINED", true, "ALLOW", gwZoneAlt, gwZoneDst, "IPV6", map[string]any{"type": "IP_ADDRESS"}, nil),
			},
			Total: 4,
		}
		out, err := BuildGatewayAudit(t.Context(), api, aclTestSite)
		if err != nil {
			t.Fatalf("BuildGatewayAudit: %v", err)
		}
		shadow := findingsByCode(t, out, "SHADOWED_POLICY")
		if len(shadow) != 2 || shadow[0]["object_id"] != gwPol2 || shadow[1]["object_id"] != gwPol3 {
			t.Fatalf("SHADOWED_POLICY = %+v, want [%s, %s]", shadow, gwPol2, gwPol3)
		}
	})

	t.Run("negative cases avoid false positives", func(t *testing.T) {
		api := newCleanGatewayAPI()
		// Scheduled catch-all, connection-state catch-all, IPV4 vs IPV6, different zone pair,
		// afterSystemDefined catch-all vs beforeSystemDefined rule, disabled rule, sentinel index.
		returnRule := mkPolicy(gwPol2, "Allow Return", 101, "USER_DEFINED", true, "ALLOW", gwZoneSrc, gwZoneDst, "IPV4_AND_IPV6", nil, nil)
		returnRule["connectionStateFilter"] = []any{"ESTABLISHED", "RELATED"}

		api.pages[base+"/firewall/policies"] = unifi.PageResult{
			Items: []map[string]any{
				mkPolicy(gwPol1, "Scheduled Block", 100, "USER_DEFINED", true, "BLOCK", gwZoneSrc, gwZoneDst, "IPV4_AND_IPV6", nil, map[string]any{"mode": "EVERY_DAY", "timeFilter": map[string]any{"startTime": "08:00", "stopTime": "18:00"}}),
				returnRule,
				mkPolicy(gwPol3, "Specific Allow", 102, "USER_DEFINED", true, "ALLOW", gwZoneSrc, gwZoneDst, "IPV6", map[string]any{"type": "IP_ADDRESS"}, nil),
				// Disabled user rule in same zone pair.
				mkPolicy("00000000-0000-4000-8000-000000000104", "Disabled", 103, "USER_DEFINED", false, "ALLOW", gwZoneSrc, gwZoneDst, "IPV4_AND_IPV6", nil, nil),
				// Sentinel default-index user rule must never be flagged as shadowed.
				mkPolicy("00000000-0000-4000-8000-000000000105", "Sentinel", firewall.DefaultRuleIndex, "USER_DEFINED", true, "ALLOW", gwZoneSrc, gwZoneDst, "IPV4_AND_IPV6", nil, nil),
				// Different destination zone pair.
				mkPolicy("00000000-0000-4000-8000-000000000106", "AltZone Block", 10, "USER_DEFINED", true, "BLOCK", gwZoneSrc, gwZoneAlt, "IPV4_AND_IPV6", nil, nil),
				// ALLOW V4 catch-all does not shadow V6 rule.
				mkPolicy("00000000-0000-4000-8000-000000000107", "Allow V4", 50, "USER_DEFINED", true, "ALLOW", gwZoneAlt, gwZoneDst, "IPV4", nil, nil),
				mkPolicy("00000000-0000-4000-8000-000000000109", "Allow V6", 52, "USER_DEFINED", true, "ALLOW", gwZoneAlt, gwZoneDst, "IPV6", map[string]any{"type": "IP_ADDRESS"}, nil),
			},
			Total: 8,
		}
		api.details[base+"/firewall/policies/ordering"] = map[string]any{
			"orderedFirewallPolicyIds": map[string]any{
				"beforeSystemDefined": []any{gwPol3},
				"afterSystemDefined":  []any{gwPol1, gwPol2},
			},
		}
		out, err := BuildGatewayAudit(t.Context(), api, aclTestSite)
		if err != nil {
			t.Fatalf("BuildGatewayAudit: %v", err)
		}
		if shadow := findingsByCode(t, out, "SHADOWED_POLICY"); len(shadow) != 0 {
			t.Fatalf("expected no SHADOWED_POLICY, got %+v", shadow)
		}
	})
}

func TestBuildGatewayAuditDeviceWiFiAndWANFindings(t *testing.T) {
	base := "/v1/sites/" + aclTestSite
	api := newCleanGatewayAPI()
	api.pages[base+"/devices"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": aclTestDev1, "name": "CoreSwitch", "state": "ONLINE"},
			{"id": gwDev2, "name": "EdgeAP", "state": "OFFLINE"},
		},
		Total: 2,
	}
	api.details[base+"/devices/"+aclTestDev1] = map[string]any{
		"id":    aclTestDev1,
		"name":  "CoreSwitch",
		"state": "ONLINE",
		"interfaces": map[string]any{
			"ports": []any{
				// Positive: UP at 100 on 1000 port.
				map[string]any{"idx": int64(3), "state": "UP", "connector": "RJ45", "speedMbps": int64(100), "maxSpeedMbps": int64(1000)},
				// Negative: UP at 1000/1000.
				map[string]any{"idx": int64(4), "state": "UP", "connector": "RJ45", "speedMbps": int64(1000), "maxSpeedMbps": int64(1000)},
				// Negative: DOWN at 100/1000.
				map[string]any{"idx": int64(5), "state": "DOWN", "connector": "RJ45", "speedMbps": int64(100), "maxSpeedMbps": int64(1000)},
				// Negative: UP with speed 0.
				map[string]any{"idx": int64(6), "state": "UP", "connector": "SFP", "speedMbps": int64(0), "maxSpeedMbps": int64(10000)},
			},
		},
	}
	api.details[base+"/devices/"+aclTestDev1+"/statistics/latest"] = map[string]any{
		"cpuUtilizationPct":    91.2,
		"memoryUtilizationPct": 86.5,
	}
	api.details[base+"/devices/"+gwDev2] = map[string]any{"id": gwDev2, "name": "EdgeAP", "state": "OFFLINE"}
	api.details[base+"/devices/"+gwDev2+"/statistics/latest"] = map[string]any{
		"cpuUtilizationPct":    84.9,
		"memoryUtilizationPct": 84.9,
	}

	api.pages[base+"/wans"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": gwWAN1, "name": "WAN1", "enabled": true, "state": "DISCONNECTED"},
			{"id": gwWAN2, "name": "WAN2-Disabled", "enabled": false, "state": "DOWN"},
			{"id": "00000000-0000-4000-8000-000000000403", "name": "WAN3-OK", "enabled": true, "state": "active"},
		},
		Total: 3,
	}
	api.pages[base+"/wifi/broadcasts"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": gwWiFi1, "name": "LegacyOpen", "enabled": true, "securityProtocol": "open"},
			{"id": gwWiFi2, "name": "Lobby Guest", "enabled": true, "securityProtocol": "WPA2", "clientIsolationEnabled": false},
			{"id": gwWiFi3, "name": "Isolated Guest", "enabled": true, "type": "GUEST", "securityProtocol": "ENHANCED_OPEN", "clientIsolationEnabled": true},
			{"id": "00000000-0000-4000-8000-000000000504", "name": "Hotspot NoFlag", "enabled": true, "securityProtocol": "OWE"},
			{"id": "00000000-0000-4000-8000-000000000505", "name": "Disabled Guest WEP", "enabled": false, "securityProtocol": "WEP", "clientIsolationEnabled": false},
		},
		Total: 5,
	}

	out, err := BuildGatewayAudit(t.Context(), api, aclTestSite)
	if err != nil {
		t.Fatalf("BuildGatewayAudit: %v", err)
	}

	if got := findingsByCode(t, out, "DEGRADED_LINK_SPEED"); len(got) != 1 || got[0]["object_id"] != aclTestDev1+":port:3" {
		t.Fatalf("DEGRADED_LINK_SPEED = %+v", got)
	}
	if got := findingsByCode(t, out, "DEVICE_OFFLINE"); len(got) != 1 || got[0]["object_id"] != gwDev2 || got[0]["severity"] != "high" {
		t.Fatalf("DEVICE_OFFLINE = %+v", got)
	}
	if got := findingsByCode(t, out, "HIGH_DEVICE_LOAD"); len(got) != 1 || got[0]["object_id"] != aclTestDev1 ||
		!strings.Contains(got[0]["summary"].(string), "cpu 91.2%") ||
		!strings.Contains(got[0]["summary"].(string), "memory 86.5%") {
		t.Fatalf("HIGH_DEVICE_LOAD = %+v", got)
	}
	if got := findingsByCode(t, out, "WEAK_WIFI_SECURITY"); len(got) != 1 || got[0]["object_id"] != gwWiFi1 || got[0]["severity"] != "high" {
		t.Fatalf("WEAK_WIFI_SECURITY = %+v", got)
	}
	if got := findingsByCode(t, out, "GUEST_WIFI_NO_ISOLATION"); len(got) != 1 || got[0]["object_id"] != gwWiFi2 || got[0]["severity"] != "warning" {
		t.Fatalf("GUEST_WIFI_NO_ISOLATION = %+v", got)
	}
	if got := findingsByCode(t, out, "WAN_DEGRADED"); len(got) != 1 || got[0]["object_id"] != gwWAN1 || got[0]["severity"] != "high" {
		t.Fatalf("WAN_DEGRADED = %+v", got)
	}

	cats := out["categories"].(map[string]any)
	if cats[categoryPhysicalDevices].(map[string]any)["status"] != "high" {
		t.Fatalf("physical_devices = %+v", cats[categoryPhysicalDevices])
	}
	if cats[categoryWiFiDNS].(map[string]any)["status"] != "high" {
		t.Fatalf("wifi_dns = %+v", cats[categoryWiFiDNS])
	}
	if cats[categoryWANVPN].(map[string]any)["status"] != "high" {
		t.Fatalf("wan_vpn = %+v", cats[categoryWANVPN])
	}
}

func TestBuildGatewayAuditDegradationAndInvalidSite(t *testing.T) {
	base := "/v1/sites/" + aclTestSite
	api := newCleanGatewayAPI()
	api.missingPaths[base+"/acl-rules"] = true
	api.missingPaths[base+"/wans"] = true
	api.missingPaths[base+"/wifi/broadcasts"] = true

	out, err := BuildGatewayAudit(t.Context(), api, aclTestSite)
	if err != nil {
		t.Fatalf("BuildGatewayAudit: %v", err)
	}
	if out["partial"] != true {
		t.Fatalf("partial = %v, want true", out["partial"])
	}
	wantUnavail := []string{"acl_rules", "wans", "wifi_broadcasts"}
	if got := out["unavailable_relations"].([]string); !slices.Equal(got, wantUnavail) {
		t.Fatalf("unavailable_relations = %v, want %v", got, wantUnavail)
	}

	if _, err := BuildGatewayAudit(t.Context(), api, "bad-site-id"); unifi.CodeOf(err) != unifi.CodeInputInvalid {
		t.Fatalf("err = %v, want %s", err, unifi.CodeInputInvalid)
	}
}
