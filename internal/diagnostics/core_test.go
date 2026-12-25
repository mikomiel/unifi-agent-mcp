package diagnostics_test

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/mikomiel/unifi-agent-mcp/internal/diagnostics"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	testSite    = "00000000-0000-4000-8000-000000000001"
	testNet1    = "00000000-0000-4000-8000-000000000021"
	testNet2    = "00000000-0000-4000-8000-000000000022"
	testSrcZone = "00000000-0000-4000-8000-000000000010"
	testDstZone = "00000000-0000-4000-8000-000000000011"
	testDev1    = "00000000-0000-4000-8000-000000000031"
	testClient1 = "00000000-0000-4000-8000-000000000041"
	testClient2 = "00000000-0000-4000-8000-000000000042"
	testPol1    = "00000000-0000-4000-8000-000000000101"
	testPol2    = "00000000-0000-4000-8000-000000000102"
	testList1   = "00000000-0000-4000-8000-000000000201"
	testACL1    = "00000000-0000-4000-8000-000000000301"
)

type fakeDiagAPI struct {
	mu           sync.Mutex
	getFn        func(path string, query url.Values) (map[string]any, error)
	pages        map[string]unifi.PageResult
	details      map[string]map[string]any
	missingPaths map[string]bool
	failPaths    map[string]error
	filterErr    error
	ignoreFilter bool
	calls        map[string]int
	lastFilter   string
}

func newFakeDiagAPI() *fakeDiagAPI {
	base := "/v1/sites/" + testSite
	return &fakeDiagAPI{
		missingPaths: map[string]bool{},
		failPaths:    map[string]error{},
		calls:        map[string]int{},
		pages: map[string]unifi.PageResult{
			"/v1/sites": {
				Items: []map[string]any{
					{"id": testSite, "name": "Lab Site", "internalReference": "lab-site", "unlisted_site_field": "drop"},
				},
				Total: 1,
			},
			base + "/networks": {
				Items: []map[string]any{
					{"id": testNet1, "name": "Corp", "unlisted_network_field": "drop"},
					{"id": testNet2, "name": "CorpSub", "unlisted_network_field": "drop"},
				},
				Total: 2,
			},
			base + "/firewall/zones": {
				Items: []map[string]any{
					{"id": testSrcZone, "name": "CorpZone", "networkIds": []any{testNet1}, "unlisted_zone_field": "drop"},
					{"id": testDstZone, "name": "ServerZone", "networkIds": []any{}, "unlisted_zone_field": "drop"},
				},
				Total: 2,
			},
			base + "/devices": {
				Items: []map[string]any{
					{"id": testDev1, "name": "CoreGateway", "macAddress": "02:00:00:00:00:01", "unlisted_device_field": "drop"},
				},
				Total: 1,
			},
			base + "/clients": {
				Items: []map[string]any{
					{"id": testClient1, "name": "Workstation-Alpha", "macAddress": "02:00:00:00:00:10", "ipAddress": "192.0.2.130", "uplinkDeviceId": testDev1, "unlisted_client_field": "drop"},
					{"id": testClient2, "name": "Host-Beta", "macAddress": "02:00:00:00:00:11", "ipAddress": "fe80::1%eth0", "uplinkDeviceId": testDev1},
				},
				Total: 2,
			},
			base + "/traffic-matching-lists": {
				Items: []map[string]any{
					{
						"id":                  testList1,
						"name":                "Synthetic Hosts",
						"type":                "IPV4_ADDRESSES",
						"items":               []any{map[string]any{"type": "SUBNET", "value": "192.0.2.128/25"}},
						"unlisted_list_field": "drop",
					},
				},
				Total: 1,
			},
			base + "/firewall/policies": {
				Items: []map[string]any{
					{
						"id":                testPol1,
						"name":              "Allow App",
						"enabled":           false,
						"index":             int64(10000),
						"metadata":          map[string]any{"origin": "USER_DEFINED", "isConfigurable": true},
						"action":            map[string]any{"type": "ALLOW", "allowReturnTraffic": true},
						"source":            map[string]any{"zoneId": testSrcZone, "trafficFilter": map[string]any{"type": "IP_ADDRESS", "ipAddressFilter": map[string]any{"trafficMatchingListId": testList1}, "unlisted_filter_field": "drop"}},
						"destination":       map[string]any{"zoneId": testDstZone},
						"ipProtocolScope":   map[string]any{"ipVersion": "IPV4"},
						"loggingEnabled":    false,
						"reportFlowEnabled": true,
						"schedule":          map[string]any{"mode": "EVERY_WEEK", "repeatOnDays": []any{"MONDAY"}, "timeFilter": nil},
					},
					{
						"id":              testPol2,
						"name":            "Block Other",
						"enabled":         true,
						"index":           int64(10001),
						"metadata":        map[string]any{"origin": "USER_DEFINED", "configurable": true},
						"action":          map[string]any{"type": "BLOCK"},
						"source":          map[string]any{"zoneId": testDstZone},
						"destination":     map[string]any{"zoneId": testSrcZone},
						"ipProtocolScope": map[string]any{"ipVersion": "IPV6", "ipv6IidFilter": map[string]any{"ipv6Iid": "::1"}},
						"loggingEnabled":  true,
					},
				},
				Total: 2,
			},
			base + "/acl-rules": {
				Items: []map[string]any{
					{
						"id":             testACL1,
						"name":           "ACL Isolate",
						"enabled":        true,
						"index":          int64(1),
						"type":           "IPV4",
						"action":         "BLOCK",
						"protocolFilter": []any{"TCP", "UDP"},
						"sourceFilter": map[string]any{
							"type":                 "IPV4",
							"ipAddressesOrSubnets": []any{"192.0.2.128/25"},
						},
						"unlisted_drop": "secret",
					},
				},
				Total: 1,
			},
		},
		details: map[string]map[string]any{
			"/v1/info": {"applicationVersion": "11.1.0", "unlisted_info_field": "drop"},
			base + "/networks/" + testNet1: {
				"id":                testNet1,
				"name":              "Corp",
				"vlanId":            int64(10),
				"zoneId":            testSrcZone,
				"ipv4Configuration": map[string]any{"hostIpAddress": "192.0.2.1", "prefixLength": int64(24), "additionalHostIpSubnets": []any{"198.51.100.0/24"}},
			},
			base + "/networks/" + testNet2: {
				"id":                testNet2,
				"name":              "CorpSub",
				"vlanId":            int64(20),
				"zoneId":            testSrcZone,
				"ipv4Configuration": map[string]any{"hostIpAddress": "192.0.2.129", "prefixLength": int64(25)},
			},
			base + "/devices/" + testDev1: {
				"id":         testDev1,
				"name":       "CoreGateway",
				"macAddress": "02:00:00:00:00:01",
				"features":   map[string]any{"switching": true, "routing": true, "disabled": false},
				"interfaces": map[string]any{
					"ports": []any{
						map[string]any{"idx": int64(1), "state": "UP", "connector": "RJ45", "speedMbps": int64(1000), "maxSpeedMbps": int64(2500), "unlisted_port_field": "drop"},
					},
				},
			},
			base + "/clients/" + testClient1: {
				"id":                    testClient1,
				"hostname":              "alpha.example.test",
				"manufacturer":          "Synthetic Corp",
				"osName":                "Linux",
				"lastSeenAt":            "2026-12-25T12:00:00Z",
				"ipv6Addresses":         []any{"2001:db8::10"},
				"unlisted_detail_field": "drop",
			},
			base + "/firewall/policies/ordering": {
				"orderedFirewallPolicyIds": map[string]any{
					"beforeSystemDefined": []any{},
					"afterSystemDefined":  []any{testPol1, testPol2},
				},
			},
		},
	}
}

func (f *fakeDiagAPI) Get(_ context.Context, path string, query url.Values) (map[string]any, error) {
	f.mu.Lock()
	f.calls[path]++
	missing := f.missingPaths[path]
	fail := f.failPaths[path]
	fn := f.getFn
	det, hasDet := f.details[path]
	f.mu.Unlock()
	if fn != nil {
		return fn(path, query)
	}
	if fail != nil {
		return nil, fail
	}
	if missing {
		return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, Detail: "not found", HTTPStatus: http.StatusNotFound}
	}
	if hasDet {
		return det, nil
	}
	return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, Detail: "not found", HTTPStatus: http.StatusNotFound}
}

func (f *fakeDiagAPI) GetAll(_ context.Context, path string, _ url.Values) (unifi.PageResult, error) {
	f.mu.Lock()
	f.calls[path]++
	missing := f.missingPaths[path]
	fail := f.failPaths[path]
	page, ok := f.pages[path]
	f.mu.Unlock()
	if fail != nil {
		return unifi.PageResult{}, fail
	}
	if missing || !ok {
		return unifi.PageResult{}, &unifi.APIError{Code: unifi.CodeAPIUnsupported, Detail: "not found", HTTPStatus: http.StatusNotFound}
	}
	return page, nil
}

func (f *fakeDiagAPI) GetAllFiltered(ctx context.Context, path, filterExpr string) (unifi.PageResult, error) {
	f.mu.Lock()
	f.lastFilter = filterExpr
	err := f.filterErr
	ignore := f.ignoreFilter
	f.mu.Unlock()
	if filterExpr != "" && err != nil {
		// Mirror unifi.Client.GetAllFiltered fallback on HTTP 400/404.
		if apiErr, ok := errors.AsType[*unifi.APIError](err); ok &&
			(apiErr.Code == unifi.CodeAPIUnsupported || apiErr.HTTPStatus == http.StatusBadRequest) {
			return f.GetAll(ctx, path, nil)
		}
		return unifi.PageResult{}, err
	}
	page, err := f.GetAll(ctx, path, nil)
	if err != nil || filterExpr == "" || ignore {
		return page, err
	}
	return page, nil
}

func assertNoKeys(t *testing.T, v any, forbidden ...string) {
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

func TestBuildConfigMapAllowlistAndDegradation(t *testing.T) {
	ctx := context.Background()
	api := newFakeDiagAPI()
	out, err := diagnostics.BuildConfigMap(ctx, api)
	if err != nil {
		t.Fatalf("BuildConfigMap: %v", err)
	}
	if out["schema"] != unifi.APISchema || out["partial"] != false || out["truncated"] != false {
		t.Fatalf("unexpected envelope: %+v", out)
	}
	assertNoKeys(t, out, "unlisted_info_field", "unlisted_site_field", "unlisted_network_field", "unlisted_zone_field", "unlisted_device_field", "unlisted_port_field")
	dev := out["sites"].([]map[string]any)[0]["devices"].([]map[string]any)[0]
	if got := dev["features"].([]string); !slices.Equal(got, []string{"routing", "switching"}) {
		t.Fatalf("features = %v, want [routing switching]", got)
	}

	// Partial degradation when zones and device details return 404.
	api2 := newFakeDiagAPI()
	base := "/v1/sites/" + testSite
	api2.missingPaths[base+"/firewall/zones"] = true
	api2.missingPaths[base+"/devices/"+testDev1] = true
	out2, err := diagnostics.BuildConfigMap(ctx, api2)
	if err != nil {
		t.Fatalf("BuildConfigMap partial: %v", err)
	}
	if out2["partial"] != true {
		t.Fatalf("expected partial=true, got %v", out2["partial"])
	}
	if got := out2["unavailable_relations"].([]string); !slices.Equal(got, []string{"device_details", "firewall_zones"}) {
		t.Fatalf("unavailable_relations = %v", got)
	}

	// Fatal error cancels concurrent detail fetches.
	api3 := newFakeDiagAPI()
	api3.failPaths[base+"/networks/"+testNet1] = unifi.NewError(unifi.CodeAuthFailed, "denied")
	if _, err := diagnostics.BuildConfigMap(ctx, api3); unifi.CodeOf(err) != unifi.CodeAuthFailed {
		t.Fatalf("err = %v, want %s", err, unifi.CodeAuthFailed)
	}
}

func TestBuildActiveClientsInferenceAndPagination(t *testing.T) {
	ctx := context.Background()
	api := newFakeDiagAPI()
	// Invalid inputs.
	if _, err := diagnostics.BuildActiveClients(ctx, api, "", "", -1, 10); unifi.CodeOf(err) != unifi.CodeInputInvalid {
		t.Fatalf("negative offset err = %v", err)
	}
	if _, err := diagnostics.BuildActiveClients(ctx, api, "", "", 0, 201); unifi.CodeOf(err) != unifi.CodeInputInvalid {
		t.Fatalf("limit 201 err = %v", err)
	}

	// Longest-prefix inference picks /25 (testNet2) over /24 (testNet1) and strips scoped IPv6.
	out, err := diagnostics.BuildActiveClients(ctx, api, "alpha", "", 0, 10)
	if err != nil {
		t.Fatalf("BuildActiveClients: %v", err)
	}
	clients := out["clients"].([]map[string]any)
	if len(clients) != 1 {
		t.Fatalf("clients = %+v", clients)
	}
	netObj := clients[0]["network"].(map[string]any)
	if netObj["id"] != testNet2 || netObj["match"] != "inferred_by_ip_subnet" {
		t.Fatalf("network inference = %+v, want %s", netObj, testNet2)
	}
	assertNoKeys(t, out, "unlisted_client_field")

	// Pagination keeps partial=false when only caller paging truncates.
	paged, err := diagnostics.BuildActiveClients(ctx, api, "", "", 0, 1)
	if err != nil {
		t.Fatalf("BuildActiveClients paged: %v", err)
	}
	if paged["partial"] != false || paged["truncated"] != true {
		t.Fatalf("paged flags: partial=%v truncated=%v", paged["partial"], paged["truncated"])
	}
	// Scoped IPv6 client has no inferred network.
	beta, err := diagnostics.BuildActiveClients(ctx, api, "beta", "", 0, 10)
	if err != nil {
		t.Fatalf("beta: %v", err)
	}
	if _, hasNet := beta["clients"].([]map[string]any)[0]["network"]; hasNet {
		t.Fatalf("scoped IPv6 should not infer network")
	}

	// Huge offset does not overflow offset+limit into truncated=true.
	hugeOff, err := diagnostics.BuildActiveClients(ctx, api, "", "", math.MaxInt, 1)
	if err != nil {
		t.Fatalf("huge offset: %v", err)
	}
	if hugeOff["truncated"] != false || len(hugeOff["clients"].([]map[string]any)) != 0 {
		t.Fatalf("huge offset = %+v, want truncated=false and 0 clients", hugeOff)
	}
}

func TestBuildFirewallPoliciesFilterFallbackAndSelectors(t *testing.T) {
	ctx := context.Background()
	disabled := false

	t.Run("filter sent and ordering attached", func(t *testing.T) {
		api := newFakeDiagAPI()
		api.ignoreFilter = true // Verify local fallback filters even if controller ignores ?filter=.
		out, err := diagnostics.BuildFirewallPolicies(ctx, api, &disabled, testSrcZone, testDstZone)
		if err != nil {
			t.Fatalf("BuildFirewallPolicies: %v", err)
		}
		wantFilter := "and(source.zoneId.eq('" + testSrcZone + "'),destination.zoneId.eq('" + testDstZone + "'))"
		if api.lastFilter != wantFilter {
			t.Fatalf("filter = %q, want %q", api.lastFilter, wantFilter)
		}
		site := out["sites"].([]map[string]any)[0]
		pols := site["policies"].([]map[string]any)
		if len(pols) != 1 || pols[0]["id"] != testPol1 {
			t.Fatalf("policies = %+v", pols)
		}
		// Nullable timeFilter preserved.
		sched := pols[0]["schedule"].(map[string]any)
		if tf, present := sched["timeFilter"]; !present || tf != nil {
			t.Fatalf("timeFilter = (%v, %v), want (nil, true)", tf, present)
		}
		if site["ordering"] == nil {
			t.Fatalf("expected ordering attached")
		}
		assertNoKeys(t, out, "unlisted_filter_field", "unlisted_list_field")
	})

	t.Run("HTTP 400 filter rejection falls back cleanly", func(t *testing.T) {
		api := newFakeDiagAPI()
		api.filterErr = &unifi.APIError{Code: unifi.CodeUpstreamUnavailable, Detail: "bad filter", HTTPStatus: http.StatusBadRequest}
		out, err := diagnostics.BuildFirewallPolicies(ctx, api, nil, testSrcZone, "")
		if err != nil {
			t.Fatalf("fallback failed: %v", err)
		}
		pols := out["sites"].([]map[string]any)[0]["policies"].([]map[string]any)
		if len(pols) != 1 || pols[0]["id"] != testPol1 {
			t.Fatalf("policies = %+v", pols)
		}
	})

	t.Run("invalid zone UUID rejected", func(t *testing.T) {
		api := newFakeDiagAPI()
		if _, err := diagnostics.BuildFirewallPolicies(ctx, api, nil, "bad-uuid", ""); unifi.CodeOf(err) != unifi.CodeInputInvalid {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestBuildEndpointTraceSinglePassAndEnrichment(t *testing.T) {
	ctx := context.Background()
	api := newFakeDiagAPI()
	if _, err := diagnostics.BuildEndpointTrace(ctx, api, "   "); unifi.CodeOf(err) != unifi.CodeInputInvalid {
		t.Fatalf("blank identifier err = %v", err)
	}

	out, err := diagnostics.BuildEndpointTrace(ctx, api, "192.0.2.130")
	if err != nil {
		t.Fatalf("BuildEndpointTrace: %v", err)
	}
	base := "/v1/sites/" + testSite
	if api.calls[base+"/firewall/zones"] != 1 || api.calls[base+"/devices"] != 1 {
		t.Fatalf("expected single-pass calls, got zones=%d devices=%d", api.calls[base+"/firewall/zones"], api.calls[base+"/devices"])
	}
	matches := out["matches"].([]map[string]any)
	if len(matches) != 1 || matches[0]["hostname"] != "alpha.example.test" {
		t.Fatalf("matches = %+v", matches)
	}
	if got := matches[0]["policy_references"].([]map[string]any); len(got) != 2 || got[0]["id"] != testPol1 || got[1]["id"] != testPol2 {
		t.Fatalf("policy_references = %+v, want [%s, %s]", got, testPol1, testPol2)
	}
	if len(matches[0]["acl_references"].([]map[string]any)) != 1 {
		t.Fatalf("acl_references = %+v", matches[0]["acl_references"])
	}
	assertNoKeys(t, out, "unlisted_client_field", "unlisted_detail_field", "unlisted_drop")

	// Degrades cleanly when acl-rules and client details return 404.
	api2 := newFakeDiagAPI()
	api2.missingPaths[base+"/acl-rules"] = true
	api2.missingPaths[base+"/clients/"+testClient1] = true
	out2, err := diagnostics.BuildEndpointTrace(ctx, api2, "192.0.2.130")
	if err != nil {
		t.Fatalf("degraded trace: %v", err)
	}
	if out2["partial"] != true {
		t.Fatalf("expected partial=true")
	}
	if got := out2["unavailable_relations"].([]string); !slices.Equal(got, []string{"acl_rules", "client_details"}) {
		t.Fatalf("unavailable_relations = %v", got)
	}

	// Oversized ACL selector (>200 items) propagates truncated=true and partial=true.
	api3 := newFakeDiagAPI()
	huge := make([]any, unifi.MaxSelectorItems+5)
	for i := range huge {
		huge[i] = "198.51.100.1"
	}
	api3.pages[base+"/acl-rules"] = unifi.PageResult{
		Items: []map[string]any{
			{
				"id":           testACL1,
				"name":         "Huge ACL",
				"enabled":      true,
				"index":        int64(1),
				"type":         "IPV4",
				"action":       "BLOCK",
				"sourceFilter": map[string]any{"type": "IPV4", "ipAddressesOrSubnets": huge},
			},
		},
		Total: 1,
	}
	out3, err := diagnostics.BuildEndpointTrace(ctx, api3, "192.0.2.130")
	if err != nil {
		t.Fatalf("huge acl trace: %v", err)
	}
	if out3["truncated"] != true || out3["partial"] != true {
		t.Fatalf("expected truncated=true partial=true for oversized ACL, got truncated=%v partial=%v", out3["truncated"], out3["partial"])
	}
}
