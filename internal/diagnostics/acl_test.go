package diagnostics

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	aclTestSite    = "00000000-0000-4000-8000-000000000001"
	aclTestNet1    = "00000000-0000-4000-8000-000000000021"
	aclTestNet2    = "00000000-0000-4000-8000-000000000022"
	aclTestZone1   = "00000000-0000-4000-8000-000000000010"
	aclTestDev1    = "00000000-0000-4000-8000-000000000031"
	aclTestClient1 = "00000000-0000-4000-8000-000000000041"
	aclTestID1     = "00000000-0000-4000-8000-000000000301"
	aclTestID2     = "00000000-0000-4000-8000-000000000302"
	aclTestID3     = "00000000-0000-4000-8000-000000000303"
	aclTestID4     = "00000000-0000-4000-8000-000000000304"
)

type fakeACLAPI struct {
	mu           sync.Mutex
	pages        map[string]unifi.PageResult
	details      map[string]map[string]any
	missingPaths map[string]bool
	calls        map[string]int
}

func newFakeACLAPI() *fakeACLAPI {
	base := "/v1/sites/" + aclTestSite
	return &fakeACLAPI{
		missingPaths: map[string]bool{},
		calls:        map[string]int{},
		pages: map[string]unifi.PageResult{
			"/v1/sites": {
				Items: []map[string]any{
					{"id": aclTestSite, "name": "Lab Site", "internalReference": "lab-site"},
				},
				Total: 1,
			},
			base + "/networks": {
				Items: []map[string]any{
					{"id": aclTestNet1, "name": "Corp"},
					{"id": aclTestNet2, "name": "CorpSub"},
				},
				Total: 2,
			},
			base + "/firewall/zones": {
				Items: []map[string]any{
					{"id": aclTestZone1, "name": "CorpZone", "networkIds": []any{aclTestNet1}},
				},
				Total: 1,
			},
			base + "/devices": {
				Items: []map[string]any{
					{"id": aclTestDev1, "name": "CoreGateway", "macAddress": "02:00:00:00:00:01"},
				},
				Total: 1,
			},
			base + "/clients": {
				Items: []map[string]any{
					{"id": aclTestClient1, "name": "Workstation-Alpha", "macAddress": "02:00:00:00:00:10", "ipAddress": "192.0.2.130", "uplinkDeviceId": aclTestDev1},
				},
				Total: 1,
			},
			base + "/firewall/policies": {
				Items: []map[string]any{},
				Total: 0,
			},
			base + "/traffic-matching-lists": {
				Items: []map[string]any{},
				Total: 0,
			},
			base + "/acl-rules": {
				Items: []map[string]any{},
				Total: 0,
			},
		},
		details: map[string]map[string]any{
			"/v1/info": {"applicationVersion": "11.1.0"},
			base + "/networks/" + aclTestNet1: {
				"id":                aclTestNet1,
				"name":              "Corp",
				"vlanId":            int64(10),
				"zoneId":            aclTestZone1,
				"ipv4Configuration": map[string]any{"hostIpAddress": "192.0.2.1", "prefixLength": int64(24)},
			},
			base + "/networks/" + aclTestNet2: {
				"id":                aclTestNet2,
				"name":              "CorpSub",
				"vlanId":            int64(20),
				"zoneId":            aclTestZone1,
				"ipv4Configuration": map[string]any{"hostIpAddress": "192.0.2.129", "prefixLength": int64(25)},
			},
			base + "/clients/" + aclTestClient1: {
				"id":       aclTestClient1,
				"hostname": "alpha.example.test",
			},
		},
	}
}

func (f *fakeACLAPI) Get(_ context.Context, path string, _ url.Values) (map[string]any, error) {
	f.mu.Lock()
	f.calls[path]++
	missing := f.missingPaths[path]
	det, ok := f.details[path]
	f.mu.Unlock()
	if missing || !ok {
		return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, Detail: "not found", HTTPStatus: http.StatusNotFound}
	}
	return det, nil
}

func (f *fakeACLAPI) GetAll(_ context.Context, path string, _ url.Values) (unifi.PageResult, error) {
	f.mu.Lock()
	f.calls[path]++
	missing := f.missingPaths[path]
	page, ok := f.pages[path]
	f.mu.Unlock()
	if missing || !ok {
		return unifi.PageResult{}, &unifi.APIError{Code: unifi.CodeAPIUnsupported, Detail: "not found", HTTPStatus: http.StatusNotFound}
	}
	return page, nil
}

func (f *fakeACLAPI) GetAllFiltered(ctx context.Context, path, _ string) (unifi.PageResult, error) {
	return f.GetAll(ctx, path, nil)
}

func assertNoACLKeys(t *testing.T, v any, forbidden ...string) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	text := string(raw)
	for _, key := range forbidden {
		if strings.Contains(text, `"`+key+`"`) {
			t.Fatalf("forbidden key %q leaked in %s", key, text)
		}
	}
}

func aclRefIDs(t *testing.T, match map[string]any) []string {
	t.Helper()
	refs, ok := match["acl_references"].([]map[string]any)
	if !ok {
		t.Fatalf("acl_references missing or wrong type: %T", match["acl_references"])
	}
	ids := make([]string, 0, len(refs))
	for _, ref := range refs {
		if ref["site_id"] != aclTestSite {
			t.Fatalf("ref site_id = %v, want %s", ref["site_id"], aclTestSite)
		}
		id, _ := ref["id"].(string)
		ids = append(ids, id)
	}
	return ids
}

func TestBuildEndpointTraceACLIPAndNetworkMatching(t *testing.T) {
	ctx := context.Background()
	base := "/v1/sites/" + aclTestSite
	api := newFakeACLAPI()
	// aclTestClient1 has IP 192.0.2.130, MAC 02:00:00:00:00:10, inferred network aclTestNet2 (/25).
	api.pages[base+"/acl-rules"] = unifi.PageResult{
		Items: []map[string]any{
			{
				"id":      aclTestID1,
				"name":    "Exact IPv4",
				"enabled": true,
				"index":   int64(1),
				"action":  "BLOCK",
				"sourceFilter": map[string]any{
					"ipAddressesOrSubnets": []any{"192.0.2.130"},
					"portFilter":           map[string]any{"ports": []any{int64(443)}},
					"unlisted_acl_secret":  "drop",
				},
				"unlisted_rule_field": "drop",
			},
			{
				"id":      aclTestID2,
				"name":    "CIDR IPv4",
				"enabled": true,
				"index":   int64(2),
				"action":  "ALLOW",
				"destinationFilter": map[string]any{
					"ipAddressesOrSubnets": []any{"192.0.2.128/25"},
				},
			},
			{
				"id":      aclTestID3,
				"name":    "Network Match",
				"enabled": true,
				"index":   int64(3),
				"action":  "ALLOW",
				"sourceFilter": map[string]any{
					"networkIds": []any{strings.ToUpper(aclTestNet2)},
				},
			},
			{
				"id":      aclTestID4,
				"name":    "Non Matching IP and Family",
				"enabled": true,
				"index":   int64(4),
				"action":  "BLOCK",
				"sourceFilter": map[string]any{
					"ipAddressesOrSubnets": []any{"198.51.100.1", "2001:db8::1", "2001:db8::/32"},
					"networkIds":           []any{aclTestNet1},
				},
			},
		},
		Total: 4,
	}

	out, err := BuildEndpointTrace(ctx, api, "192.0.2.130")
	if err != nil {
		t.Fatalf("BuildEndpointTrace: %v", err)
	}
	if api.calls[base+"/acl-rules"] != 1 {
		t.Fatalf("acl-rules calls = %d, want 1", api.calls[base+"/acl-rules"])
	}
	matches := out["matches"].([]map[string]any)
	if len(matches) != 1 {
		t.Fatalf("matches = %+v", matches)
	}
	got := aclRefIDs(t, matches[0])
	want := []string{aclTestID1, aclTestID2, aclTestID3}
	if !slices.Equal(got, want) {
		t.Fatalf("acl_references = %v, want %v", got, want)
	}
	assertNoACLKeys(t, out, "unlisted_acl_secret", "unlisted_rule_field")
}

func TestBuildEndpointTraceACLIPv6Matching(t *testing.T) {
	ctx := context.Background()
	base := "/v1/sites/" + aclTestSite
	api := newFakeACLAPI()
	api.pages[base+"/clients"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": aclTestClient1, "name": "V6-Host", "macAddress": "02:aa:bb:11:22:33", "ipAddress": "2001:db8::42", "uplinkDeviceId": aclTestDev1},
		},
		Total: 1,
	}
	api.pages[base+"/acl-rules"] = unifi.PageResult{
		Items: []map[string]any{
			{
				"id":    aclTestID1,
				"name":  "Exact IPv6",
				"index": int64(1),
				"sourceFilter": map[string]any{
					"ipAddressesOrSubnets": []any{"2001:db8::42"},
				},
			},
			{
				"id":    aclTestID2,
				"name":  "CIDR IPv6",
				"index": int64(2),
				"destinationFilter": map[string]any{
					"ipAddressesOrSubnets": []any{"2001:db8::/64"},
				},
			},
			{
				"id":    aclTestID3,
				"name":  "Wrong Family",
				"index": int64(3),
				"sourceFilter": map[string]any{
					"ipAddressesOrSubnets": []any{"::ffff:2001:db8::42", "192.0.2.0/24"},
				},
			},
			{
				"id":    aclTestID4,
				"name":  "Non Matching IPv6",
				"index": int64(4),
				"sourceFilter": map[string]any{
					"ipAddressesOrSubnets": []any{"2001:db8:1::/48", "2001:db8::43"},
				},
			},
		},
		Total: 4,
	}

	out, err := BuildEndpointTrace(ctx, api, "2001:db8::42")
	if err != nil {
		t.Fatalf("BuildEndpointTrace: %v", err)
	}
	got := aclRefIDs(t, out["matches"].([]map[string]any)[0])
	want := []string{aclTestID1, aclTestID2}
	if !slices.Equal(got, want) {
		t.Fatalf("acl_references = %v, want %v", got, want)
	}
}

func TestBuildEndpointTraceACLMACPrefixMatching(t *testing.T) {
	ctx := context.Background()
	base := "/v1/sites/" + aclTestSite

	cases := []struct {
		name      string
		clientMAC string
		ruleMAC   string
		hasPrefix bool
		prefixLen any
		wantMatch bool
	}{
		{name: "exact omitted prefixLength", clientMAC: "02:aa:bb:11:22:33", ruleMAC: "02:AA:BB:11:22:33", wantMatch: true},
		{name: "exact omitted mismatch", clientMAC: "02:aa:bb:11:22:33", ruleMAC: "02:aa:bb:11:22:34", wantMatch: false},
		{name: "exact null prefixLength", clientMAC: "02:aa:bb:11:22:33", ruleMAC: "02:aa:bb:11:22:33", hasPrefix: true, prefixLen: nil, wantMatch: true},
		{name: "null prefixLength mismatch", clientMAC: "02:aa:bb:11:22:33", ruleMAC: "02:aa:bb:11:22:34", hasPrefix: true, prefixLen: nil, wantMatch: false},
		{name: "exact prefixLength 48", clientMAC: "02:aa:bb:11:22:33", ruleMAC: "02:aa:bb:11:22:33", hasPrefix: true, prefixLen: int64(48), wantMatch: true},
		{name: "OUI prefixLength 24 match", clientMAC: "02:aa:bb:11:22:33", ruleMAC: "02:aa:bb:00:00:00", hasPrefix: true, prefixLen: int64(24), wantMatch: true},
		{name: "OUI prefixLength 24 reject", clientMAC: "02:aa:bc:11:22:33", ruleMAC: "02:aa:bb:00:00:00", hasPrefix: true, prefixLen: int64(24), wantMatch: false},
		{name: "non-byte-aligned prefixLength 20 match", clientMAC: "02:aa:bf:11:22:33", ruleMAC: "02:aa:b0:00:00:00", hasPrefix: true, prefixLen: int64(20), wantMatch: true},
		{name: "non-byte-aligned prefixLength 20 reject", clientMAC: "02:aa:af:11:22:33", ruleMAC: "02:aa:b0:00:00:00", hasPrefix: true, prefixLen: int64(20), wantMatch: false},
		{name: "invalid prefixLength 0", clientMAC: "02:aa:bb:11:22:33", ruleMAC: "02:aa:bb:11:22:33", hasPrefix: true, prefixLen: int64(0), wantMatch: false},
		{name: "invalid prefixLength 49", clientMAC: "02:aa:bb:11:22:33", ruleMAC: "02:aa:bb:11:22:33", hasPrefix: true, prefixLen: int64(49), wantMatch: false},
		{name: "invalid prefixLength -1", clientMAC: "02:aa:bb:11:22:33", ruleMAC: "02:aa:bb:11:22:33", hasPrefix: true, prefixLen: int64(-1), wantMatch: false},
		{name: "invalid prefixLength string", clientMAC: "02:aa:bb:11:22:33", ruleMAC: "02:aa:bb:11:22:33", hasPrefix: true, prefixLen: "24", wantMatch: false},
		{name: "invalid prefixLength float", clientMAC: "02:aa:bb:11:22:33", ruleMAC: "02:aa:bb:11:22:33", hasPrefix: true, prefixLen: float64(24.5), wantMatch: false},
		{name: "invalid prefixLength bool", clientMAC: "02:aa:bb:11:22:33", ruleMAC: "02:aa:bb:11:22:33", hasPrefix: true, prefixLen: true, wantMatch: false},
		{name: "non-6-byte EUI-64 client MAC ignored", clientMAC: "02:aa:bb:ff:fe:11:22:33", ruleMAC: "02:aa:bb:ff:fe:11:22:33", wantMatch: false},
		{name: "non-6-byte EUI-64 rule MAC ignored", clientMAC: "02:aa:bb:11:22:33", ruleMAC: "02:aa:bb:ff:fe:11:22:33", hasPrefix: true, prefixLen: int64(24), wantMatch: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := newFakeACLAPI()
			api.pages[base+"/clients"] = unifi.PageResult{
				Items: []map[string]any{
					{"id": aclTestClient1, "name": "MAC-Host", "macAddress": tc.clientMAC, "ipAddress": "192.0.2.130", "uplinkDeviceId": aclTestDev1},
				},
				Total: 1,
			}
			srcFilter := map[string]any{
				"macAddresses": []any{tc.ruleMAC},
			}
			if tc.hasPrefix {
				srcFilter["prefixLength"] = tc.prefixLen
			}
			api.pages[base+"/acl-rules"] = unifi.PageResult{
				Items: []map[string]any{
					{
						"id":           aclTestID1,
						"name":         "MAC Rule",
						"index":        int64(1),
						"sourceFilter": srcFilter,
					},
				},
				Total: 1,
			}

			out, err := BuildEndpointTrace(ctx, api, "MAC-Host")
			if err != nil {
				t.Fatalf("BuildEndpointTrace: %v", err)
			}
			got := aclRefIDs(t, out["matches"].([]map[string]any)[0])
			if tc.wantMatch {
				if !slices.Equal(got, []string{aclTestID1}) {
					t.Fatalf("acl_references = %v, want [%s]", got, aclTestID1)
				}
			} else {
				if len(got) != 0 {
					t.Fatalf("acl_references = %v, want empty", got)
				}
			}
		})
	}
}

func TestBuildEndpointTraceACLNetworkIdFilterScoping(t *testing.T) {
	ctx := context.Background()
	base := "/v1/sites/" + aclTestSite

	cases := []struct {
		name      string
		clientIP  string
		netFilter any
		wantMatch bool
	}{
		{name: "string UUID match", clientIP: "192.0.2.130", netFilter: aclTestNet2, wantMatch: true},
		{name: "string UUID mismatch", clientIP: "192.0.2.130", netFilter: aclTestNet1, wantMatch: false},
		{name: "string UUID missing client network", clientIP: "203.0.113.10", netFilter: aclTestNet2, wantMatch: false},
		{name: "object networkIds match", clientIP: "192.0.2.130", netFilter: map[string]any{"networkIds": []any{aclTestNet1, aclTestNet2}}, wantMatch: true},
		{name: "object networkIds mismatch", clientIP: "192.0.2.130", netFilter: map[string]any{"networkIds": []any{aclTestNet1}}, wantMatch: false},
		{name: "object value match", clientIP: "192.0.2.130", netFilter: map[string]any{"value": aclTestNet2}, wantMatch: true},
		{name: "object networkId match", clientIP: "192.0.2.130", netFilter: map[string]any{"networkId": aclTestNet2}, wantMatch: true},
		{name: "slice match", clientIP: "192.0.2.130", netFilter: []any{aclTestNet2}, wantMatch: true},
		{name: "object empty networkIds fail closed", clientIP: "192.0.2.130", netFilter: map[string]any{"networkIds": []any{}}, wantMatch: false},
		{name: "object unknown key fail closed", clientIP: "192.0.2.130", netFilter: map[string]any{"unlisted": aclTestNet2}, wantMatch: false},
		{name: "empty string networkIdFilter fail closed", clientIP: "192.0.2.130", netFilter: "", wantMatch: false},
		{name: "integer networkIdFilter fail closed", clientIP: "192.0.2.130", netFilter: int64(123), wantMatch: false},
		{name: "bool networkIdFilter fail closed", clientIP: "192.0.2.130", netFilter: true, wantMatch: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := newFakeACLAPI()
			api.pages[base+"/clients"] = unifi.PageResult{
				Items: []map[string]any{
					{"id": aclTestClient1, "name": "Scoped-Host", "macAddress": "02:aa:bb:11:22:33", "ipAddress": tc.clientIP, "uplinkDeviceId": aclTestDev1},
				},
				Total: 1,
			}
			api.pages[base+"/acl-rules"] = unifi.PageResult{
				Items: []map[string]any{
					{
						"id":              aclTestID1,
						"name":            "Scoped Rule",
						"index":           int64(1),
						"networkIdFilter": tc.netFilter,
						"sourceFilter": map[string]any{
							"ipAddressesOrSubnets": []any{tc.clientIP},
						},
					},
				},
				Total: 1,
			}

			out, err := BuildEndpointTrace(ctx, api, "Scoped-Host")
			if err != nil {
				t.Fatalf("BuildEndpointTrace: %v", err)
			}
			got := aclRefIDs(t, out["matches"].([]map[string]any)[0])
			if tc.wantMatch {
				if !slices.Equal(got, []string{aclTestID1}) {
					t.Fatalf("acl_references = %v, want [%s]", got, aclTestID1)
				}
			} else {
				if len(got) != 0 {
					t.Fatalf("acl_references = %v, want empty", got)
				}
			}
		})
	}
}

func TestBuildEndpointTraceACLDegradationAndTruncation(t *testing.T) {
	ctx := context.Background()
	base := "/v1/sites/" + aclTestSite

	t.Run("404 marks partial with acl_rules unavailable", func(t *testing.T) {
		api := newFakeACLAPI()
		api.missingPaths[base+"/acl-rules"] = true
		out, err := BuildEndpointTrace(ctx, api, "192.0.2.130")
		if err != nil {
			t.Fatalf("BuildEndpointTrace: %v", err)
		}
		if out["partial"] != true {
			t.Fatalf("partial = %v, want true", out["partial"])
		}
		if got := out["unavailable_relations"].([]string); !slices.Equal(got, []string{"acl_rules"}) {
			t.Fatalf("unavailable_relations = %v, want [acl_rules]", got)
		}
		matches := out["matches"].([]map[string]any)
		if refs := aclRefIDs(t, matches[0]); len(refs) != 0 {
			t.Fatalf("acl_references = %v, want empty", refs)
		}
	})

	t.Run("oversized ACL selector propagates truncated and partial", func(t *testing.T) {
		api := newFakeACLAPI()
		manyIPs := make([]any, unifi.MaxSelectorItems+1)
		for i := range manyIPs {
			manyIPs[i] = fmt.Sprintf("198.51.100.%d", i%256)
		}
		api.pages[base+"/acl-rules"] = unifi.PageResult{
			Items: []map[string]any{
				{
					"id":    aclTestID1,
					"name":  "Oversized Rule",
					"index": int64(1),
					"sourceFilter": map[string]any{
						"ipAddressesOrSubnets": manyIPs,
						"portFilter":           map[string]any{"ports": []any{int64(80)}},
						"unlisted_secret":      "drop",
					},
				},
			},
			Total: 1,
		}
		out, err := BuildEndpointTrace(ctx, api, "192.0.2.130")
		if err != nil {
			t.Fatalf("BuildEndpointTrace: %v", err)
		}
		if out["truncated"] != true || out["partial"] != true {
			t.Fatalf("truncated=%v partial=%v, want true/true", out["truncated"], out["partial"])
		}
		assertNoACLKeys(t, out, "unlisted_secret")
	})
}

func TestNormalizeACLRulePreservesPortFilterAndStripsSecrets(t *testing.T) {
	many := make([]any, unifi.MaxSelectorItems+5)
	for i := range many {
		many[i] = fmt.Sprintf("198.51.100.%d", i%256)
	}
	raw := map[string]any{
		"id":             aclTestID1,
		"name":           "Port Rule",
		"description":    "Allow HTTPS",
		"enabled":        true,
		"index":          int64(5),
		"type":           "IPV4",
		"action":         "ALLOW",
		"protocolFilter": []any{"TCP"},
		"networkIdFilter": map[string]any{
			"networkIds":      []any{aclTestNet1},
			"unlisted_nested": "secret",
		},
		"sourceFilter": map[string]any{
			"ipAddressesOrSubnets": many,
			"portFilter":           map[string]any{"type": "PORTS", "ports": []any{int64(443)}, "secret": "drop"},
			"portsFilter":          []any{map[string]any{"start": int64(8000), "stop": int64(8080)}},
		},
		"destinationFilter": map[string]any{
			"macAddresses": []any{"02:aa:bb:00:00:00"},
			"prefixLength": int64(24),
			"portFilter":   []any{int64(80), int64(443)},
		},
		"enforcingDeviceFilter": map[string]any{
			"deviceIds": []any{aclTestDev1},
		},
		"metadata":       map[string]any{"origin": "USER_DEFINED", "configurable": true},
		"unlisted_field": "drop",
	}

	norm, trunc := normalizeACLRule(raw)
	if !trunc {
		t.Fatalf("expected truncated=true")
	}
	if norm["truncated"] != true {
		t.Fatalf("norm[truncated] = %v, want true", norm["truncated"])
	}
	assertNoACLKeys(t, norm, "unlisted_field", "unlisted_nested", "secret")
	src := norm["source_filter"].(map[string]any)
	pf := src["portFilter"].(map[string]any)
	if pf["type"] != "PORTS" || len(pf["ports"].([]any)) != 1 {
		t.Fatalf("portFilter not preserved: %+v", pf)
	}
	if got := len(src["ipAddressesOrSubnets"].([]any)); got != unifi.MaxSelectorItems {
		t.Fatalf("ipAddressesOrSubnets len = %d, want %d", got, unifi.MaxSelectorItems)
	}
	dst := norm["destination_filter"].(map[string]any)
	dstPorts, ok := dst["portFilter"].([]any)
	if !ok || len(dstPorts) != 2 || dstPorts[0] != int64(80) || dstPorts[1] != int64(443) {
		t.Fatalf("array portFilter not preserved: %+v", dst["portFilter"])
	}
}

func TestBuildACLRulesFilteringSortingAllowlistAndDegradation(t *testing.T) {
	ctx := t.Context()
	otherSite := "00000000-0000-4000-8000-000000000002"
	base := "/v1/sites/" + aclTestSite
	otherBase := "/v1/sites/" + otherSite

	newMultiAPI := func() *fakeACLAPI {
		api := newFakeACLAPI()
		api.pages["/v1/sites"] = unifi.PageResult{
			Items: []map[string]any{
				{"id": aclTestSite, "name": "Lab Site", "internalReference": "lab-site"},
				{"id": otherSite, "name": "Branch Site", "internalReference": "branch"},
			},
			Total: 2,
		}
		api.pages[base+"/acl-rules"] = unifi.PageResult{
			Items: []map[string]any{
				{
					"id":      aclTestID3,
					"name":    "Zebra",
					"enabled": true,
					"index":   int64(200),
					"action":  "BLOCK",
					"type":    "IPV4",
				},
				{
					"id":                  aclTestID2,
					"name":                "beta",
					"enabled":             false,
					"index":               int64(100),
					"action":              "ALLOW",
					"type":                "IPV4",
					"description":         "Disabled ACL",
					"unlisted_secret_key": "drop-me",
					"sourceFilter": map[string]any{
						"ipAddressesOrSubnets": []any{"192.0.2.10"},
						"nested_secret":        "drop-me",
					},
					"metadata": map[string]any{"origin": "USER_DEFINED", "configurable": true},
				},
				{
					"id":      aclTestID1,
					"name":    "Alpha",
					"enabled": true,
					"index":   int64(100),
					"action":  "ALLOW",
					"type":    "IPV4",
				},
				{
					"id":      aclTestID4,
					"name":    "alpha",
					"enabled": true,
					"index":   int64(100),
					"action":  "ALLOW",
					"type":    "IPV4",
				},
			},
			Total: 4,
		}
		api.pages[otherBase+"/acl-rules"] = unifi.PageResult{
			Items: []map[string]any{
				{"id": aclTestID1, "name": "Branch ACL", "enabled": true, "index": int64(50)},
			},
			Total: 1,
		}
		return api
	}

	t.Run("all sites sorted deterministically and allowlisted", func(t *testing.T) {
		out, err := BuildACLRules(ctx, newMultiAPI(), "", nil)
		if err != nil {
			t.Fatalf("BuildACLRules: %v", err)
		}
		if out["schema"] != unifi.APISchema || out["partial"] != false || out["truncated"] != false {
			t.Fatalf("unexpected envelope: %+v", out)
		}
		totals := out["totals"].(map[string]any)
		if totals["sites"] != 2 || totals["acl_rules"] != 5 {
			t.Fatalf("totals = %+v, want sites=2 acl_rules=5", totals)
		}
		sites := out["sites"].([]map[string]any)
		rules := sites[0]["acl_rules"].([]map[string]any)
		gotIDs := make([]string, len(rules))
		for i, r := range rules {
			gotIDs[i] = r["id"].(string)
		}
		// (100, "alpha", id1), (100, "alpha", id4), (100, "beta", id2), (200, "zebra", id3)
		wantIDs := []string{aclTestID1, aclTestID4, aclTestID2, aclTestID3}
		if !slices.Equal(gotIDs, wantIDs) {
			t.Fatalf("sorted ids = %v, want %v", gotIDs, wantIDs)
		}
		assertNoACLKeys(t, out, "unlisted_secret_key", "nested_secret")
	})

	t.Run("site_id and enabled filters", func(t *testing.T) {
		enabled := false
		out, err := BuildACLRules(ctx, newMultiAPI(), strings.ToUpper(aclTestSite), &enabled)
		if err != nil {
			t.Fatalf("BuildACLRules: %v", err)
		}
		sites := out["sites"].([]map[string]any)
		if len(sites) != 1 || sites[0]["id"] != aclTestSite {
			t.Fatalf("sites = %+v", sites)
		}
		siteTotals := sites[0]["totals"].(map[string]any)
		if siteTotals["acl_rules"] != 4 || siteTotals["matching_acl_rules"] != 1 {
			t.Fatalf("site totals = %+v", siteTotals)
		}
		rules := sites[0]["acl_rules"].([]map[string]any)
		if len(rules) != 1 || rules[0]["id"] != aclTestID2 {
			t.Fatalf("filtered rules = %+v", rules)
		}
	})

	t.Run("invalid site_id refused", func(t *testing.T) {
		_, err := BuildACLRules(ctx, newMultiAPI(), "not-a-uuid", nil)
		if unifi.CodeOf(err) != unifi.CodeInputInvalid {
			t.Fatalf("err = %v, want %s", err, unifi.CodeInputInvalid)
		}
	})

	t.Run("404 degrades gracefully to partial", func(t *testing.T) {
		api := newFakeACLAPI()
		api.missingPaths[base+"/acl-rules"] = true
		out, err := BuildACLRules(ctx, api, aclTestSite, nil)
		if err != nil {
			t.Fatalf("BuildACLRules: %v", err)
		}
		if out["partial"] != true {
			t.Fatalf("partial = %v, want true", out["partial"])
		}
		if got := out["unavailable_relations"].([]string); !slices.Equal(got, []string{"acl_rules"}) {
			t.Fatalf("unavailable_relations = %v, want [acl_rules]", got)
		}
	})

	t.Run("page and selector truncation propagate", func(t *testing.T) {
		api := newFakeACLAPI()
		manyIPs := make([]any, unifi.MaxSelectorItems+1)
		for i := range manyIPs {
			manyIPs[i] = fmt.Sprintf("198.51.100.%d", i%256)
		}
		api.pages[base+"/acl-rules"] = unifi.PageResult{
			Items: []map[string]any{
				{
					"id":      aclTestID1,
					"name":    "Big",
					"enabled": true,
					"index":   int64(1),
					"sourceFilter": map[string]any{
						"ipAddressesOrSubnets": manyIPs,
					},
				},
			},
			Total:     2,
			Truncated: true,
		}
		out, err := BuildACLRules(ctx, api, aclTestSite, nil)
		if err != nil {
			t.Fatalf("BuildACLRules: %v", err)
		}
		if out["truncated"] != true || out["partial"] != true {
			t.Fatalf("truncated=%v partial=%v, want true/true", out["truncated"], out["partial"])
		}
	})
}
