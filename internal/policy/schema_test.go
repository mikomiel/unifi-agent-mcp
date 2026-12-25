package policy_test

import (
	"bytes"
	json "encoding/json/v2"
	"strings"
	"testing"

	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
)

const (
	testHexSrc  = "a2222222-2222-4222-8222-22222222222a"
	testHexPol1 = "a4444444-4444-4444-8444-44444444444a"
	testHexList = "a6666666-6666-4666-8666-66666666666a"
)

func basePolicy() map[string]any {
	return map[string]any{
		"name":              "Synthetic Rule",
		"enabled":           true,
		"loggingEnabled":    true,
		"reportFlowEnabled": true,
		"action":            map[string]any{"type": "ALLOW", "allowReturnTraffic": true},
		"source":            map[string]any{"zoneId": strings.ToUpper(testHexSrc)},
		"destination":       map[string]any{"zoneId": testDst},
		"ipProtocolScope":   map[string]any{"ipVersion": "IPV4"},
	}
}

func TestCanonicalPolicyV051AndExtendedV11(t *testing.T) {
	// Rich v11 IPv6 policy via DecodeStrictObject + CanonicalPolicy + CanonicalJSON integer check.
	raw := []byte(`{
		"name": "  Allow v11 Flows  ",
		"description": "Synthetic test rule",
		"enabled": false,
		"loggingEnabled": true,
		"action": {"type": "ALLOW", "allowReturnTraffic": false},
		"ipProtocolScope": {
			"ipVersion": "IPV6",
			"protocolFilter": {
				"type": "NAMED_PROTOCOL",
				"protocol": {"name": "ICMPV6"},
				"typenameFilter": "ECHO_REQUEST",
				"matchOpposite": false
			}
		},
		"source": {
			"zoneId": "` + testSrc + `",
			"trafficFilter": {
				"type": "IPV6_IID",
				"ipv6IidFilter": {"ipv6Iid": "::1A2B", "matchOpposite": false}
			}
		},
		"destination": {
			"zoneId": "` + testDst + `",
			"trafficFilter": {
				"type": "REGION",
				"regionFilter": {"regions": ["pl", "de"], "matchOpposite": false}
			}
		},
		"connectionStateFilter": ["ESTABLISHED", "NEW"],
		"ipsecFilter": "MATCH_ENCRYPTED",
		"schedule": {
			"mode": "EVERY_WEEK",
			"repeatOnDays": ["FRIDAY", "MONDAY"],
			"timeFilter": null
		}
	}`)
	decoded, err := policy.DecodeStrictObject(raw)
	if err != nil {
		t.Fatalf("DecodeStrictObject failed: %v", err)
	}
	canon, err := policy.CanonicalPolicy(decoded)
	if err != nil {
		t.Fatalf("CanonicalPolicy failed: %v", err)
	}
	if canon["name"] != "Allow v11 Flows" {
		t.Fatalf("name not trimmed: %v", canon["name"])
	}
	sched := canon["schedule"].(map[string]any)
	if _, hasTF := sched["timeFilter"]; hasTF {
		t.Fatalf("null timeFilter should be omitted from canonical output: %v", sched)
	}
	srcTF := canon["source"].(map[string]any)["trafficFilter"].(map[string]any)
	if got := srcTF["ipv6IidFilter"].(map[string]any)["ipv6Iid"]; got != "::1a2b" {
		t.Fatalf("ipv6Iid = %v, want ::1a2b", got)
	}
	dstTF := canon["destination"].(map[string]any)["trafficFilter"].(map[string]any)
	if got := dstTF["regionFilter"].(map[string]any)["regions"].([]any)[0]; got != "PL" {
		t.Fatalf("region = %v, want PL", got)
	}

	// Verify extended APPLICATION, APPLICATION_CATEGORY, DOMAIN, SITE_TO_SITE_VPN_TUNNEL, and exact integers.
	extTests := []struct {
		name      string
		ipVersion string
		side      string
		tf        map[string]any
		wantSub   string
	}{
		{
			name:      "application exact ints",
			ipVersion: "IPV4",
			side:      "destination",
			tf: map[string]any{
				"type":              "APPLICATION",
				"applicationFilter": map[string]any{"applicationIds": []any{101, 102}},
			},
			wantSub: `"applicationIds":[101,102]`,
		},
		{
			name:      "application category exact ints",
			ipVersion: "IPV4_AND_IPV6",
			side:      "destination",
			tf: map[string]any{
				"type":                      "APPLICATION_CATEGORY",
				"applicationCategoryFilter": map[string]any{"applicationCategoryIds": []any{7}},
			},
			wantSub: `"applicationCategoryIds":[7]`,
		},
		{
			name:      "domain wildcard lowercased",
			ipVersion: "IPV4_AND_IPV6",
			side:      "destination",
			tf: map[string]any{
				"type": "DOMAIN",
				"domainFilter": map[string]any{
					"type":    "DOMAINS",
					"domains": []any{"*.Example.TEST", "app.example.test"},
				},
			},
			wantSub: `"domains":["*.example.test","app.example.test"]`,
		},
		{
			name:      "site-to-site tunnel single uuid",
			ipVersion: "IPV4",
			side:      "source",
			tf: map[string]any{
				"type": "SITE_TO_SITE_VPN_TUNNEL",
				"siteToSiteVpnTunnelFilter": map[string]any{
					"siteToSiteVpnTunnelId": strings.ToUpper(testHexPol1),
				},
			},
			wantSub: `"siteToSiteVpnTunnelId":"` + testHexPol1 + `"`,
		},
		{
			name:      "site-to-site tunnel multiple uuids",
			ipVersion: "IPV4",
			side:      "source",
			tf: map[string]any{
				"type": "SITE_TO_SITE_VPN_TUNNEL",
				"siteToSiteVpnTunnelFilter": map[string]any{
					"siteToSiteVpnTunnelIds": []any{testPol1, testPol2},
					"matchOpposite":          true,
				},
			},
			wantSub: `"siteToSiteVpnTunnelIds":["` + testPol1 + `","` + testPol2 + `"]`,
		},
		{
			name:      "ipv6 iid allowed on dual-stack",
			ipVersion: "IPV4_AND_IPV6",
			side:      "source",
			tf: map[string]any{
				"type":          "IPV6_IID",
				"ipv6IidFilter": map[string]any{"ipv6Iid": "::0001", "matchOpposite": false},
			},
			wantSub: `"ipv6Iid":"::1"`,
		},
		{
			name:      "mac address on source with ports",
			ipVersion: "IPV4",
			side:      "source",
			tf: map[string]any{
				"type":             "MAC_ADDRESS",
				"macAddressFilter": map[string]any{"macAddresses": []any{"02:00:00:00:00:AA"}},
				"portFilter": map[string]any{
					"type":          "PORTS",
					"matchOpposite": false,
					"items":         []any{map[string]any{"type": "PORT_NUMBER", "value": 443}},
				},
			},
			wantSub: `"value":443`,
		},
		{
			name:      "network with port range",
			ipVersion: "IPV4",
			side:      "source",
			tf: map[string]any{
				"type":          "NETWORK",
				"networkFilter": map[string]any{"networkIds": []any{testPol1}, "matchOpposite": false},
				"portFilter": map[string]any{
					"type":          "PORTS",
					"matchOpposite": false,
					"items":         []any{map[string]any{"type": "PORT_NUMBER_RANGE", "start": 80, "stop": 443}},
				},
			},
			wantSub: `"start":80,"stop":443`,
		},
		{
			name:      "vpn server filter",
			ipVersion: "IPV4",
			side:      "source",
			tf: map[string]any{
				"type":            "VPN_SERVER",
				"vpnServerFilter": map[string]any{"vpnServerIds": []any{testPol1}, "matchOpposite": true},
			},
			wantSub: `"vpnServerIds":["` + testPol1 + `"]`,
		},
	}
	for _, tc := range extTests {
		t.Run(tc.name, func(t *testing.T) {
			p := basePolicy()
			p["ipProtocolScope"] = map[string]any{"ipVersion": tc.ipVersion}
			p[tc.side].(map[string]any)["trafficFilter"] = tc.tf
			out, err := policy.CanonicalPolicy(p)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			encoded, err := policy.CanonicalJSON(out)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(encoded), tc.wantSub) {
				t.Fatalf("canonical %s missing %s", encoded, tc.wantSub)
			}
		})
	}

	// Custom schedule with null timeFilter and ICMP inner typenameFilter on IPV4.
	p := basePolicy()
	p["ipProtocolScope"] = map[string]any{
		"ipVersion": "IPV4",
		"protocolFilter": map[string]any{
			"type":          "NAMED_PROTOCOL",
			"protocol":      map[string]any{"name": "ICMP", "typenameFilter": "ECHO_REQUEST"},
			"matchOpposite": false,
		},
	}
	p["schedule"] = map[string]any{
		"mode":         "CUSTOM",
		"repeatOnDays": []any{"SATURDAY"},
		"startDate":    "2030-01-01",
		"stopDate":     "2030-12-31",
		"timeFilter":   nil,
	}
	if _, err := policy.CanonicalPolicy(p); err != nil {
		t.Fatalf("expected valid CUSTOM null timeFilter + inner ICMP typenameFilter, got %v", err)
	}
}

func TestCanonicalPolicyRejectionsAndNonLeak(t *testing.T) {
	const secretMarker = "MARKER_SCHEMA_SECRET"
	tests := []struct {
		name   string
		mutate func(p map[string]any)
	}{
		{
			name:   "unknown top field",
			mutate: func(p map[string]any) { p[secretMarker] = true },
		},
		{
			name: "ipv6 iid refused on ipv4",
			mutate: func(p map[string]any) {
				p["source"].(map[string]any)["trafficFilter"] = map[string]any{
					"type":          "IPV6_IID",
					"ipv6IidFilter": map[string]any{"ipv6Iid": "::1a2b", "matchOpposite": false},
				}
			},
		},
		{
			name: "ipv6 iid rejects full address",
			mutate: func(p map[string]any) {
				p["ipProtocolScope"] = map[string]any{"ipVersion": "IPV6"}
				p["source"].(map[string]any)["trafficFilter"] = map[string]any{
					"type":          "IPV6_IID",
					"ipv6IidFilter": map[string]any{"ipv6Iid": "2001:db8::1", "matchOpposite": false},
				}
			},
		},
		{
			name: "icmp typenameFilter refused on tcp",
			mutate: func(p map[string]any) {
				p["ipProtocolScope"] = map[string]any{
					"ipVersion": "IPV4",
					"protocolFilter": map[string]any{
						"type":           "NAMED_PROTOCOL",
						"protocol":       map[string]any{"name": "TCP"},
						"typenameFilter": "ECHO_REQUEST",
						"matchOpposite":  false,
					},
				}
			},
		},
		{
			name: "icmpv6 typenameFilter refused on dual-stack",
			mutate: func(p map[string]any) {
				p["ipProtocolScope"] = map[string]any{
					"ipVersion": "IPV4_AND_IPV6",
					"protocolFilter": map[string]any{
						"type":           "NAMED_PROTOCOL",
						"protocol":       map[string]any{"name": "ICMPV6"},
						"typenameFilter": "ECHO_REQUEST",
						"matchOpposite":  false,
					},
				}
			},
		},
		{
			name: "both outer and inner typenameFilter rejected",
			mutate: func(p map[string]any) {
				p["ipProtocolScope"] = map[string]any{
					"ipVersion": "IPV4",
					"protocolFilter": map[string]any{
						"type":           "NAMED_PROTOCOL",
						"protocol":       map[string]any{"name": "ICMP", "typenameFilter": "ECHO_REQUEST"},
						"typenameFilter": "ECHO_REQUEST",
						"matchOpposite":  false,
					},
				}
			},
		},
		{
			name: "mac address refused on destination",
			mutate: func(p map[string]any) {
				p["destination"].(map[string]any)["trafficFilter"] = map[string]any{
					"type":             "MAC_ADDRESS",
					"macAddressFilter": map[string]any{"macAddresses": []any{"02:00:00:00:00:01"}},
				}
			},
		},
		{
			name: "null timeFilter refused on EVERY_DAY",
			mutate: func(p map[string]any) {
				p["schedule"] = map[string]any{"mode": "EVERY_DAY", "timeFilter": nil}
			},
		},
		{
			name: "null timeFilter refused on ONE_TIME_ONLY",
			mutate: func(p map[string]any) {
				p["schedule"] = map[string]any{"mode": "ONE_TIME_ONLY", "date": "2030-06-15", "timeFilter": nil}
			},
		},
		{
			name: "subnet with host bits refused",
			mutate: func(p map[string]any) {
				p["source"].(map[string]any)["trafficFilter"] = map[string]any{
					"type": "IP_ADDRESS",
					"ipAddressFilter": map[string]any{
						"type":          "IP_ADDRESSES",
						"matchOpposite": false,
						"items":         []any{map[string]any{"type": "SUBNET", "value": "198.51.100.1/24"}},
					},
				}
			},
		},
		{
			name: "scoped ipv6 refused",
			mutate: func(p map[string]any) {
				p["ipProtocolScope"] = map[string]any{"ipVersion": "IPV6"}
				p["source"].(map[string]any)["trafficFilter"] = map[string]any{
					"type": "IP_ADDRESS",
					"ipAddressFilter": map[string]any{
						"type":          "IP_ADDRESSES",
						"matchOpposite": false,
						"items":         []any{map[string]any{"type": "IP_ADDRESS", "value": "fe80::1%eth0"}},
					},
				}
			},
		},
		{
			name: "ipv6 in ipv4 policy refused",
			mutate: func(p map[string]any) {
				p["source"].(map[string]any)["trafficFilter"] = map[string]any{
					"type": "IP_ADDRESS",
					"ipAddressFilter": map[string]any{
						"type":          "IP_ADDRESSES",
						"matchOpposite": false,
						"items":         []any{map[string]any{"type": "IP_ADDRESS", "value": "2001:db8::1"}},
					},
				}
			},
		},
		{
			name: "float rejected for strict int",
			mutate: func(p map[string]any) {
				p["destination"].(map[string]any)["trafficFilter"] = map[string]any{
					"type":              "APPLICATION",
					"applicationFilter": map[string]any{"applicationIds": []any{101.0}},
				}
			},
		},
		{
			name: "tunnel both single and multi rejected",
			mutate: func(p map[string]any) {
				p["source"].(map[string]any)["trafficFilter"] = map[string]any{
					"type": "SITE_TO_SITE_VPN_TUNNEL",
					"siteToSiteVpnTunnelFilter": map[string]any{
						"siteToSiteVpnTunnelId":  testPol1,
						"siteToSiteVpnTunnelIds": []any{testPol2},
					},
				}
			},
		},
		{
			name: "invalid domain marker not echoed",
			mutate: func(p map[string]any) {
				p["destination"].(map[string]any)["trafficFilter"] = map[string]any{
					"type":         "DOMAIN",
					"domainFilter": map[string]any{"domains": []any{"bad domain " + secretMarker}},
				}
			},
		},
		{
			name: "year 0000 rejected",
			mutate: func(p map[string]any) {
				p["schedule"] = map[string]any{
					"mode":       "ONE_TIME_ONLY",
					"date":       "0000-01-01",
					"timeFilter": map[string]any{"startTime": "08:00", "stopTime": "09:00"},
				}
			},
		},
		{
			name: "duplicate subnet after netmask respelling",
			mutate: func(p map[string]any) {
				p["source"].(map[string]any)["trafficFilter"] = map[string]any{
					"type": "IP_ADDRESS",
					"ipAddressFilter": map[string]any{
						"type":          "IP_ADDRESSES",
						"matchOpposite": false,
						"items": []any{
							map[string]any{"type": "SUBNET", "value": "192.0.2.0/24"},
							map[string]any{"type": "SUBNET", "value": "192.0.2.0/255.255.255.0"},
						},
					},
				}
			},
		},
		{
			name: "non-contiguous ipv4 netmask rejected",
			mutate: func(p map[string]any) {
				p["source"].(map[string]any)["trafficFilter"] = map[string]any{
					"type": "IP_ADDRESS",
					"ipAddressFilter": map[string]any{
						"type":          "IP_ADDRESSES",
						"matchOpposite": false,
						"items":         []any{map[string]any{"type": "SUBNET", "value": "192.0.2.0/255.0.255.0"}},
					},
				}
			},
		},
		{
			name: "host bits with netmask rejected",
			mutate: func(p map[string]any) {
				p["source"].(map[string]any)["trafficFilter"] = map[string]any{
					"type": "IP_ADDRESS",
					"ipAddressFilter": map[string]any{
						"type":          "IP_ADDRESSES",
						"matchOpposite": false,
						"items":         []any{map[string]any{"type": "SUBNET", "value": "192.0.2.5/255.255.255.0"}},
					},
				}
			},
		},
		{
			name: "ipv6 dotted mask rejected",
			mutate: func(p map[string]any) {
				p["ipProtocolScope"] = map[string]any{"ipVersion": "IPV6"}
				p["source"].(map[string]any)["trafficFilter"] = map[string]any{
					"type": "IP_ADDRESS",
					"ipAddressFilter": map[string]any{
						"type":          "IP_ADDRESSES",
						"matchOpposite": false,
						"items":         []any{map[string]any{"type": "SUBNET", "value": "2001:db8::/255.255.255.0"}},
					},
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := basePolicy()
			tc.mutate(p)
			_, err := policy.CanonicalPolicy(p)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if strings.Contains(err.Error(), secretMarker) {
				t.Fatalf("error %q leaked marker %q", err.Error(), secretMarker)
			}
		})
	}

	// DecodeStrictObject rejects float port, duplicate keys, and trailing JSON.
	for _, bad := range []string{
		`{"a":1,"a":2}`,
		`{"a":1}{"b":2}`,
		`[]`,
	} {
		if _, err := policy.DecodeStrictObject([]byte(bad)); err == nil {
			t.Fatalf("DecodeStrictObject(%s) succeeded, want error", bad)
		}
	}
	floatPort, err := policy.DecodeStrictObject([]byte(`{
		"name":"FloatPort","enabled":false,"loggingEnabled":false,
		"action":{"type":"BLOCK"},"source":{"zoneId":"` + testSrc + `"},
		"destination":{"zoneId":"` + testDst + `","trafficFilter":{"type":"PORT","portFilter":{"type":"PORTS","matchOpposite":false,"items":[{"type":"PORT_NUMBER","value":443.0}]}}},
		"ipProtocolScope":{"ipVersion":"IPV4"}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.CanonicalPolicy(floatPort); err == nil {
		t.Fatal("expected float 443.0 port to be rejected")
	}

	// DecodeStrictObject must never echo arbitrary/unknown key names in error paths.
	for _, malformed := range []string{
		`{"name":{"` + secretMarker + `":1e999}}`,
		`{"` + secretMarker + `":{"a":1,"a":2}}`,
		`{"` + secretMarker + `":99999999999999999999999999}`,
		`{"` + secretMarker + `":[1}`,
	} {
		_, err := policy.DecodeStrictObject([]byte(malformed))
		if err == nil {
			t.Fatalf("DecodeStrictObject(%s) succeeded, want error", malformed)
		}
		if strings.Contains(err.Error(), secretMarker) {
			t.Fatalf("DecodeStrictObject error %q leaked marker %q", err.Error(), secretMarker)
		}
	}
}

func TestCreateEditListRefsAndNormalized(t *testing.T) {
	fields := basePolicy()
	if _, err := policy.CreateRuleBody(fields); err == nil {
		t.Fatal("CreateRuleBody must refuse caller-supplied enabled")
	}
	delete(fields, "enabled")
	created, err := policy.CreateRuleBody(fields)
	if err != nil {
		t.Fatal(err)
	}
	if created["enabled"] != false {
		t.Fatalf("created enabled = %v, want false", created["enabled"])
	}

	edited, err := policy.ApplyEdit(created, map[string]any{
		"enabled": true,
		"sourceTrafficFilter": map[string]any{
			"type": "IP_ADDRESS",
			"ipAddressFilter": map[string]any{
				"type":                  "TRAFFIC_MATCHING_LIST",
				"matchOpposite":         false,
				"trafficMatchingListId": strings.ToUpper(testHexList),
			},
			"portFilter": map[string]any{
				"type":                  "TRAFFIC_MATCHING_LIST",
				"matchOpposite":         true,
				"trafficMatchingListId": testHexPol1,
			},
		},
		"clear": []any{"reportFlowEnabled"},
	})
	if err != nil {
		t.Fatalf("ApplyEdit failed: %v", err)
	}
	if _, hasRF := edited["reportFlowEnabled"]; hasRF {
		t.Fatal("reportFlowEnabled should be cleared")
	}
	refs, err := policy.ListReferences(edited)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 2 || refs[0].Kind != "ip" || refs[0].ListID != testHexList || refs[1].Kind != "port" || refs[1].ListID != testHexPol1 {
		t.Fatalf("unexpected refs: %+v", refs)
	}

	// Verify Python ip_network(strict=True) subnet spelling parity and normalization.
	subnetPolicy := basePolicy()
	subnetPolicy["ipProtocolScope"] = map[string]any{"ipVersion": "IPV4_AND_IPV6"}
	subnetPolicy["source"].(map[string]any)["trafficFilter"] = map[string]any{
		"type": "IP_ADDRESS",
		"ipAddressFilter": map[string]any{
			"type":          "IP_ADDRESSES",
			"matchOpposite": false,
			"items": []any{
				map[string]any{"type": "SUBNET", "value": "192.0.2.77"},
				map[string]any{"type": "SUBNET", "value": "2001:DB8::1"},
				map[string]any{"type": "SUBNET", "value": "192.0.2.0/255.255.255.0"},
				map[string]any{"type": "SUBNET", "value": "198.51.100.0/0.0.0.255"},
				map[string]any{"type": "SUBNET", "value": "0.0.0.0/0.0.0.0"},
				map[string]any{"type": "SUBNET", "value": "203.0.113.7/255.255.255.255"},
				map[string]any{"type": "SUBNET", "value": "203.0.113.0/024"},
			},
		},
	}
	canonSubnets, err := policy.CanonicalPolicy(subnetPolicy)
	if err != nil {
		t.Fatalf("CanonicalPolicy subnet parity failed: %v", err)
	}
	gotItems := canonSubnets["source"].(map[string]any)["trafficFilter"].(map[string]any)["ipAddressFilter"].(map[string]any)["items"].([]any)
	wantSubnets := []string{
		"192.0.2.77/32",
		"2001:db8::1/128",
		"192.0.2.0/24",
		"198.51.100.0/24",
		"0.0.0.0/0",
		"203.0.113.7/32",
		"203.0.113.0/24",
	}
	for i, want := range wantSubnets {
		if got := gotItems[i].(map[string]any)["value"]; got != want {
			t.Fatalf("subnet[%d] = %v, want %q", i, got, want)
		}
	}
	eqSub, err := policy.EqualNormalized(
		map[string]any{"type": "SUBNET", "value": "192.0.2.0/255.255.255.0"},
		map[string]any{"type": "SUBNET", "value": "192.0.2.0/24"},
	)
	if err != nil || !eqSub {
		t.Fatalf("EqualNormalized(netmask, cidr) = (%v, %v), want true", eqSub, err)
	}
	if canonSubnets["source"].(map[string]any)["zoneId"] != testHexSrc {
		t.Fatalf("source zoneId not lowercased: %v", canonSubnets["source"].(map[string]any)["zoneId"])
	}

	// Normalized treats null timeFilter equal to omitted, reorders unordered sets, keeps RuleOrder strict.
	a := map[string]any{
		"schedule":              map[string]any{"mode": "EVERY_WEEK", "repeatOnDays": []any{"FRIDAY", "MONDAY"}, "timeFilter": nil},
		"connectionStateFilter": []any{"NEW", "ESTABLISHED"},
		"macAddresses":          []any{"02:00:00:00:00:AA", "02:00:00:00:00:01"},
		"domains":               []any{"B.EXAMPLE.TEST", "a.example.test"},
		"regions":               []any{"pl", "DE"},
		"beforeSystemDefined":   []any{testPol1, testPol2},
	}
	b := map[string]any{
		"schedule":              map[string]any{"mode": "EVERY_WEEK", "repeatOnDays": []any{"MONDAY", "FRIDAY"}},
		"connectionStateFilter": []any{"ESTABLISHED", "NEW"},
		"macAddresses":          []any{"02:00:00:00:00:01", "02:00:00:00:00:aa"},
		"domains":               []any{"a.example.test", "b.example.test"},
		"regions":               []any{"DE", "PL"},
		"beforeSystemDefined":   []any{testPol1, testPol2},
	}
	eq, err := policy.EqualNormalized(a, b)
	if err != nil || !eq {
		t.Fatalf("EqualNormalized(a, b) = (%v, %v), want true", eq, err)
	}
	c := map[string]any{"beforeSystemDefined": []any{testPol2, testPol1}}
	d := map[string]any{"beforeSystemDefined": []any{testPol1, testPol2}}
	eqOrder, err := policy.EqualNormalized(c, d)
	if err != nil || eqOrder {
		t.Fatalf("beforeSystemDefined order must remain significant, got (%v, %v)", eqOrder, err)
	}

	if _, err := policy.ApplyEdit(created, map[string]any{"clear": []any{}}); err == nil {
		t.Fatal("empty edit must fail")
	}
	if _, err := policy.ApplyEdit(created, map[string]any{"reportFlowEnabled": false, "clear": []any{"reportFlowEnabled"}}); err == nil {
		t.Fatal("replace + clear conflict must fail")
	}

	// Controller responses decoded via encoding/json/v2 represent JSON integers as float64.
	controllerJSON := []byte(`{
		"name": "Web Port Rule",
		"enabled": true,
		"loggingEnabled": false,
		"action": {"type": "ALLOW", "allowReturnTraffic": true},
		"ipProtocolScope": {
			"ipVersion": "IPV4",
			"protocolFilter": {"type": "PROTOCOL_NUMBER", "protocolNumber": 6, "matchOpposite": false}
		},
		"source": {"zoneId": "` + testSrc + `"},
		"destination": {
			"zoneId": "` + testDst + `",
			"trafficFilter": {
				"type": "PORT",
				"portFilter": {
					"type": "PORTS",
					"matchOpposite": false,
					"items": [{"type": "PORT_NUMBER_RANGE", "start": 80, "stop": 443}]
				}
			}
		},
		"schedule": {"mode": "EVERY_WEEK", "repeatOnDays": ["MONDAY"], "timeFilter": null}
	}`)
	var controllerRule map[string]any
	if err := json.Unmarshal(controllerJSON, &controllerRule); err != nil {
		t.Fatal(err)
	}
	// Caller-path strict validation rejects raw float64 directly, while Normalized bridges controller JSON.
	if _, err := policy.CanonicalPolicy(controllerRule); err == nil {
		t.Fatal("expected CanonicalPolicy to reject raw float64 without controller normalization")
	}
	normController, ok := policy.Normalized(controllerRule).(map[string]any)
	if !ok {
		t.Fatal("Normalized did not return map")
	}
	canonController, err := policy.CanonicalPolicy(normController)
	if err != nil {
		t.Fatalf("CanonicalPolicy on Normalized controller rule failed: %v", err)
	}
	eqCtrl, err := policy.EqualNormalized(controllerRule, canonController)
	if err != nil || !eqCtrl {
		t.Fatalf("EqualNormalized(controllerRule, canonController) = (%v, %v), want true", eqCtrl, err)
	}
	var controllerList map[string]any
	if err := json.Unmarshal([]byte(`{"items":[{"type":"PORT_NUMBER","value":443}]}`), &controllerList); err != nil {
		t.Fatal(err)
	}
	canonList, err := policy.CanonicalTrafficList(map[string]any{
		"name":  "HTTPS",
		"type":  "PORTS",
		"items": []any{map[string]any{"type": "PORT_NUMBER", "value": 443}},
	})
	if err != nil {
		t.Fatal(err)
	}
	eqList, err := policy.EqualNormalized(
		policy.ListItemsNormalized(controllerList["items"]),
		policy.ListItemsNormalized(canonList["items"]),
	)
	if err != nil || !eqList {
		t.Fatalf("EqualNormalized(controllerList items, canonList items) = (%v, %v), want true", eqList, err)
	}
}

func FuzzCanonicalPolicy(f *testing.F) {
	f.Add([]byte(`{"name":"x","enabled":false,"loggingEnabled":false,"action":{"type":"BLOCK"},"source":{"zoneId":"` + testSrc + `"},"destination":{"zoneId":"` + testDst + `"},"ipProtocolScope":{"ipVersion":"IPV4"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		obj, err := policy.DecodeStrictObject(data)
		if err != nil {
			return
		}
		canon, err := policy.CanonicalPolicy(obj)
		if err != nil {
			return
		}
		b1, err := policy.CanonicalJSON(canon)
		if err != nil {
			t.Fatalf("CanonicalJSON failed on canonical policy: %v", err)
		}
		again, err := policy.CanonicalPolicy(canon)
		if err != nil {
			t.Fatalf("CanonicalPolicy not idempotent: %v", err)
		}
		b2, err := policy.CanonicalJSON(again)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b1, b2) {
			t.Fatalf("CanonicalPolicy output changed on second pass:\n%s\n%s", b1, b2)
		}
	})
}
