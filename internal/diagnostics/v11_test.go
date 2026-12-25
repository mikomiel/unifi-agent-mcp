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
	"sync/atomic"
	"testing"

	"github.com/mikomiel/unifi-agent-mcp/internal/diagnostics"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	v11Site1   = "00000000-0000-4000-8000-000000001001"
	v11Site2   = "00000000-0000-4000-8000-000000001002"
	v11SiteBad = "00000000-0000-4000-8000-000000001099"
	v11ZoneA   = "00000000-0000-4000-8000-000000002001"
	v11ZoneB   = "00000000-0000-4000-8000-000000002002"
	v11Net1    = "00000000-0000-4000-8000-000000003001"
	v11Dev1    = "00000000-0000-4000-8000-000000004001"
	v11Dev2    = "00000000-0000-4000-8000-000000004002"
	v11List1   = "00000000-0000-4000-8000-000000005001"
	v11List2   = "00000000-0000-4000-8000-000000005002"
	v11List3   = "00000000-0000-4000-8000-000000005003"
	v11ListGap = "00000000-0000-4000-8000-000000005099"
	v11Pol1    = "00000000-0000-4000-8000-000000006001"
	v11Pol2    = "00000000-0000-4000-8000-000000006002"
	v11Pol3    = "00000000-0000-4000-8000-000000006003"
	v11Pol4    = "00000000-0000-4000-8000-000000006004"
	v11Pol5    = "00000000-0000-4000-8000-000000006005"
	v11Pol6    = "00000000-0000-4000-8000-000000006006"
	v11Pol7    = "00000000-0000-4000-8000-000000006007"
	v11PolSys  = "00000000-0000-4000-8000-000000006090"
)

type fakeV11API struct {
	mu           sync.Mutex
	pages        map[string]unifi.PageResult
	details      map[string]map[string]any
	missingPaths map[string]bool
	failPaths    map[string]error
	getHook      func(ctx context.Context, path string) (map[string]any, bool, error)
	calls        map[string]int
}

func newFakeV11API() *fakeV11API {
	return &fakeV11API{
		pages: map[string]unifi.PageResult{
			"/v1/sites": {
				Items: []map[string]any{
					{"id": v11Site1, "name": "Alpha Lab", "internalReference": "alpha-lab"},
					{"id": v11Site2, "name": "Beta Lab", "internalReference": "beta-lab"},
				},
				Total: 2,
			},
		},
		details:      map[string]map[string]any{},
		missingPaths: map[string]bool{},
		failPaths:    map[string]error{},
		calls:        map[string]int{},
	}
}

func (f *fakeV11API) Get(ctx context.Context, path string, _ url.Values) (map[string]any, error) {
	if f.getHook != nil {
		if val, handled, err := f.getHook(ctx, path); handled {
			return val, err
		}
	}
	f.mu.Lock()
	f.calls[path]++
	err := f.failPaths[path]
	missing := f.missingPaths[path]
	det, ok := f.details[path]
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if path == "/v1/info" {
		return map[string]any{"applicationVersion": "11.1.0"}, nil
	}
	if missing || !ok {
		return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, HTTPStatus: http.StatusNotFound, Detail: "not found"}
	}
	return det, nil
}

func (f *fakeV11API) GetAll(_ context.Context, path string, _ url.Values) (unifi.PageResult, error) {
	f.mu.Lock()
	f.calls[path]++
	err := f.failPaths[path]
	missing := f.missingPaths[path]
	page, ok := f.pages[path]
	f.mu.Unlock()
	if err != nil {
		return unifi.PageResult{}, err
	}
	if missing {
		return unifi.PageResult{}, &unifi.APIError{Code: unifi.CodeAPIUnsupported, HTTPStatus: http.StatusNotFound, Detail: "not found"}
	}
	if !ok {
		return unifi.PageResult{Items: make([]map[string]any, 0)}, nil
	}
	return page, nil
}

func (f *fakeV11API) GetAllFiltered(ctx context.Context, path, _ string) (unifi.PageResult, error) {
	return f.GetAll(ctx, path, nil)
}

func (f *fakeV11API) callCount(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[path]
}

func mustMarshalV11(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	return string(b)
}

func assertNoMarkers(t *testing.T, encoded string, markers ...string) {
	t.Helper()
	for _, m := range markers {
		if strings.Contains(encoded, m) {
			t.Fatalf("secret or unlisted marker leaked into output: %q", m)
		}
	}
}

func TestBuildTrafficMatchingLists(t *testing.T) {
	api := newFakeV11API()
	base1 := "/v1/sites/" + v11Site1
	api.pages[base1+"/traffic-matching-lists"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": v11List2, "name": "zebra ports", "type": "PORTS", "items": []any{map[string]any{"type": "PORT_NUMBER", "value": int64(443)}}},
			{"id": v11List1, "name": "Alpha Hosts", "type": "IPV4_ADDRESSES", "items": []any{map[string]any{"type": "SUBNET", "value": "192.0.2.0/24"}}},
			{"id": v11List3, "name": "beta v6", "type": "IPV6_ADDRESSES", "items": []any{map[string]any{"type": "SUBNET", "value": "2001:db8::/48"}}},
		},
		Total: 3,
	}
	api.pages[base1+"/firewall/policies"] = unifi.PageResult{
		Items: []map[string]any{
			{
				"id":       v11Pol2,
				"name":     "Second Rule",
				"enabled":  true,
				"index":    int64(200),
				"metadata": map[string]any{"origin": "USER_DEFINED"},
				"source": map[string]any{
					"trafficFilter": map[string]any{
						"ipAddressFilter": map[string]any{"trafficMatchingListId": strings.ToUpper(v11List1)},
					},
				},
			},
			{
				"id":       v11Pol1,
				"name":     "First Rule",
				"enabled":  false,
				"index":    int64(100),
				"metadata": map[string]any{"origin": "SYSTEM_DEFINED"},
				"source": map[string]any{
					"trafficFilter": map[string]any{
						"ipAddressFilter": map[string]any{"trafficMatchingListId": v11List1},
					},
				},
				"destination": map[string]any{
					"customNestedWrapper": map[string]any{
						"trafficMatchingListId": v11List1,
					},
				},
			},
		},
		Total: 2,
	}

	if _, err := diagnostics.BuildTrafficMatchingLists(context.Background(), api, "not-a-uuid", "", true); unifi.CodeOf(err) != unifi.CodeInputInvalid {
		t.Fatalf("expected UNIFI_INPUT_INVALID for bad siteID, got %v", err)
	}
	if _, err := diagnostics.BuildTrafficMatchingLists(context.Background(), api, "", "MAC_ADDRESSES", true); unifi.CodeOf(err) != unifi.CodeInputInvalid {
		t.Fatalf("expected UNIFI_INPUT_INVALID for bad listType, got %v", err)
	}

	// Unfiltered with references on site 1 only.
	res, err := diagnostics.BuildTrafficMatchingLists(context.Background(), api, v11Site1, "", true)
	if err != nil {
		t.Fatalf("BuildTrafficMatchingLists failed: %v", err)
	}
	if res["schema"] != unifi.APISchema || res["partial"] != false || res["truncated"] != false {
		t.Fatalf("unexpected envelope: %+v", res)
	}
	sites := res["sites"].([]map[string]any)
	if len(sites) != 1 {
		t.Fatalf("expected 1 site, got %d", len(sites))
	}
	lists := sites[0]["traffic_matching_lists"].([]map[string]any)
	if len(lists) != 3 {
		t.Fatalf("expected 3 lists, got %d", len(lists))
	}
	gotNames := []string{lists[0]["name"].(string), lists[1]["name"].(string), lists[2]["name"].(string)}
	wantNames := []string{"Alpha Hosts", "beta v6", "zebra ports"}
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("list sort order mismatch: got %v want %v", gotNames, wantNames)
	}
	if lists[0]["reference_count"] != int64(2) {
		t.Fatalf("expected reference_count=2 (deduplicated per policy), got %v", lists[0]["reference_count"])
	}
	refs := lists[0]["referencing_policies"].([]map[string]any)
	if refs[0]["id"] != v11Pol1 || refs[0]["origin"] != "SYSTEM_DEFINED" || refs[1]["id"] != v11Pol2 || refs[1]["origin"] != "USER_DEFINED" {
		t.Fatalf("unexpected referencing_policies order/fields: %+v", refs)
	}
	if lists[1]["reference_count"] != int64(0) {
		t.Fatalf("expected reference_count=0 on unreferenced list, got %v", lists[1]["reference_count"])
	}
	mustMarshalV11(t, res)

	// Type filter without references skips firewall/policies fetch.
	beforeCalls := api.callCount(base1 + "/firewall/policies")
	filtered, err := diagnostics.BuildTrafficMatchingLists(context.Background(), api, v11Site1, " ports ", false)
	if err != nil {
		t.Fatalf("filtered BuildTrafficMatchingLists failed: %v", err)
	}
	if api.callCount(base1+"/firewall/policies") != beforeCalls {
		t.Fatalf("expected includeReferences=false not to call firewall/policies")
	}
	fs := filtered["sites"].([]map[string]any)[0]
	fLists := fs["traffic_matching_lists"].([]map[string]any)
	if len(fLists) != 1 || fLists[0]["id"] != v11List2 {
		t.Fatalf("unexpected filtered lists: %+v", fLists)
	}
	if _, hasRefs := fLists[0]["referencing_policies"]; hasRefs {
		t.Fatalf("did not expect referencing_policies when includeReferences=false")
	}
	totals := fs["totals"].(map[string]any)
	if totals["lists"] != 3 || totals["matching_lists"] != 1 {
		t.Fatalf("unexpected site totals: %+v", totals)
	}

	// Non-matching valid siteID yields empty sites slice (non-nil).
	emptyRes, err := diagnostics.BuildTrafficMatchingLists(context.Background(), api, v11SiteBad, "", false)
	if err != nil {
		t.Fatalf("non-matching siteID failed: %v", err)
	}
	if got := emptyRes["sites"].([]map[string]any); got == nil || len(got) != 0 {
		t.Fatalf("expected non-nil empty sites slice, got %#v", got)
	}

	// 404 degradation for traffic_matching_lists and firewall_policies.
	api404 := newFakeV11API()
	api404.missingPaths[base1+"/traffic-matching-lists"] = true
	api404.missingPaths[base1+"/firewall/policies"] = true
	deg, err := diagnostics.BuildTrafficMatchingLists(context.Background(), api404, v11Site1, "", true)
	if err != nil {
		t.Fatalf("404 degradation failed: %v", err)
	}
	if deg["partial"] != true {
		t.Fatalf("expected partial=true on 404")
	}
	unavail := deg["unavailable_relations"].([]string)
	if !slices.Equal(unavail, []string{"firewall_policies", "traffic_matching_lists"}) {
		t.Fatalf("unexpected unavailable_relations: %v", unavail)
	}
}

func TestBuildDeviceHealthAndSecretStripping(t *testing.T) {
	sshSecret := "MARKER_DEV_SSH_PASS_901"
	adoptSecret := "MARKER_DEV_ADOPT_KEY_902"
	tokenSecret := "MARKER_DEV_TOKEN_903"

	api := newFakeV11API()
	base1 := "/v1/sites/" + v11Site1
	api.pages[base1+"/devices"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": v11Dev2, "name": "zebra-sw", "state": "ONLINE", "sshPassword": sshSecret},
			{"id": v11Dev1, "name": "Alpha-GW", "state": "OFFLINE", "adoptKey": adoptSecret},
		},
		Total: 2,
	}
	api.details[base1+"/devices/"+v11Dev1] = map[string]any{
		"id":              v11Dev1,
		"name":            "Alpha-GW",
		"model":           "UGW-SYNTH",
		"state":           "ONLINE", // Detail overrides overview state.
		"firmwareVersion": "11.1.0",
		"supported":       true,
		"bearerToken":     tokenSecret,
		"interfaces": map[string]any{
			"ports": []any{
				map[string]any{
					"idx":           int64(1),
					"state":         "UP",
					"connector":     "RJ45",
					"speedMbps":     int64(1000),
					"maxSpeedMbps":  int64(2500),
					"poeEnabled":    true,
					"poeState":      "DELIVERING",
					"poePowerWatts": 12.5,
					"portSecret":    sshSecret,
				},
				map[string]any{
					"idx":           int64(2),
					"poe_enabled":   false,
					"poe_state":     "OFF",
					"poePowerWatts": math.NaN(),
				},
			},
		},
	}
	api.details[base1+"/devices/"+v11Dev1+"/statistics/latest"] = map[string]any{
		"uptimeSec":            int64(86400),
		"cpuUtilizationPct":    23.5,
		"memoryUtilizationPct": math.Inf(1),
		"loadAverage1Min":      0.42,
		"loadAverage5m":        math.NaN(),
		"loadAverage15Min":     0.31,
		"lastHeartbeatAt":      "2026-12-25T20:00:00Z",
		"uplink": map[string]any{
			"txRateBps": int64(10000000000), // > MaxInt32, must not narrow.
			"rxRateBps": float64(500000.5),
		},
		"statsToken": tokenSecret,
	}
	// v11Dev2 detail succeeds; stats returns 404 to test partial degradation.
	api.details[base1+"/devices/"+v11Dev2] = map[string]any{
		"id":    v11Dev2,
		"name":  "zebra-sw",
		"state": "ONLINE",
	}
	api.missingPaths[base1+"/devices/"+v11Dev2+"/statistics/latest"] = true

	if _, err := diagnostics.BuildDeviceHealth(context.Background(), api, "bad-uuid", ""); unifi.CodeOf(err) != unifi.CodeInputInvalid {
		t.Fatalf("expected UNIFI_INPUT_INVALID, got %v", err)
	}

	res, err := diagnostics.BuildDeviceHealth(context.Background(), api, v11Site1, "online")
	if err != nil {
		t.Fatalf("BuildDeviceHealth failed: %v", err)
	}
	if res["partial"] != true {
		t.Fatalf("expected partial=true due to missing device stats")
	}
	if unavail := res["unavailable_relations"].([]string); !slices.Equal(unavail, []string{"device_statistics"}) {
		t.Fatalf("unexpected unavailable_relations: %v", unavail)
	}
	devs := res["sites"].([]map[string]any)[0]["devices"].([]map[string]any)
	if len(devs) != 2 || devs[0]["id"] != v11Dev1 || devs[1]["id"] != v11Dev2 {
		t.Fatalf("expected both ONLINE devices sorted (Alpha-GW, zebra-sw), got %+v", devs)
	}
	gw := devs[0]
	if gw["uptime_seconds"] != int64(86400) || gw["cpu_utilization_pct"] != 23.5 || gw["uplink_tx_rate_bps"] != int64(10000000000) || gw["uplink_rx_rate_bps"] != float64(500000.5) {
		t.Fatalf("unexpected stats on Alpha-GW: %+v", gw)
	}
	if _, hasMem := gw["memory_utilization_pct"]; hasMem {
		t.Fatalf("expected +Inf memory_utilization_pct to be dropped")
	}
	if _, hasL5 := gw["load_average_5m"]; hasL5 {
		t.Fatalf("expected NaN load_average_5m to be dropped")
	}
	ports := gw["ports"].([]map[string]any)
	if ports[0]["poe_enabled"] != true || ports[0]["poe_state"] != "DELIVERING" || ports[0]["poe_power_watts"] != 12.5 {
		t.Fatalf("unexpected PoE fields on port 1: %+v", ports[0])
	}
	if _, hasW := ports[1]["poe_power_watts"]; hasW {
		t.Fatalf("expected NaN poe_power_watts to be dropped")
	}
	encoded := mustMarshalV11(t, res)
	assertNoMarkers(t, encoded, sshSecret, adoptSecret, tokenSecret)

	// 404 degradation for devices and device_details.
	apiDeg := newFakeV11API()
	apiDeg.missingPaths[base1+"/devices"] = true
	degRes, err := diagnostics.BuildDeviceHealth(context.Background(), apiDeg, v11Site1, "")
	if err != nil {
		t.Fatalf("devices 404 degradation failed: %v", err)
	}
	if !slices.Equal(degRes["unavailable_relations"].([]string), []string{"devices"}) {
		t.Fatalf("expected devices unavailable, got %v", degRes["unavailable_relations"])
	}

	apiDetDeg := newFakeV11API()
	apiDetDeg.pages[base1+"/devices"] = unifi.PageResult{
		Items: []map[string]any{{"id": v11Dev1, "name": "Solo", "state": "ONLINE"}},
		Total: 1,
	}
	apiDetDeg.missingPaths[base1+"/devices/"+v11Dev1] = true
	apiDetDeg.missingPaths[base1+"/devices/"+v11Dev1+"/statistics/latest"] = true
	detDegRes, err := diagnostics.BuildDeviceHealth(context.Background(), apiDetDeg, v11Site1, "")
	if err != nil {
		t.Fatalf("device_details 404 degradation failed: %v", err)
	}
	if !slices.Equal(detDegRes["unavailable_relations"].([]string), []string{"device_details", "device_statistics"}) {
		t.Fatalf("unexpected unavailable_relations: %v", detDegRes["unavailable_relations"])
	}
}

func TestBuildDeviceHealthFatalErrorCancelsSiblings(t *testing.T) {
	api := newFakeV11API()
	base1 := "/v1/sites/" + v11Site1
	api.pages[base1+"/devices"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": v11Dev1, "name": "Dev1"},
			{"id": v11Dev2, "name": "Dev2"},
		},
		Total: 2,
	}
	started := make(chan struct{})
	var siblingCanceled atomic.Bool
	api.getHook = func(ctx context.Context, path string) (map[string]any, bool, error) {
		switch path {
		case base1 + "/devices/" + v11Dev1:
			<-started
			return nil, true, unifi.NewError(unifi.CodeAuthFailed, "unauthorized")
		case base1 + "/devices/" + v11Dev2:
			close(started)
			<-ctx.Done()
			siblingCanceled.Store(true)
			return nil, true, ctx.Err()
		default:
			return nil, false, nil
		}
	}

	_, err := diagnostics.BuildDeviceHealth(context.Background(), api, v11Site1, "")
	if unifi.CodeOf(err) != unifi.CodeAuthFailed {
		t.Fatalf("expected UNIFI_AUTH_FAILED, got %v", err)
	}
	if !siblingCanceled.Load() {
		t.Fatalf("expected sibling device fetch context to be canceled")
	}
}

func TestBuildWanVpnStatusAndSecretStripping(t *testing.T) {
	markers := []string{
		"omitted-vpn-priv-101",
		"omitted-vpn-psk-102",
		"omitted-vpn-shared-103",
		"omitted-wan-field-104",
		"omitted-tunnel-cert-105",
		"omitted-tunnel-tok-106",
	}
	api := newFakeV11API()
	base1 := "/v1/sites/" + v11Site1
	api.pages[base1+"/wans"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": "wan-2", "name": "Backup WAN", "type": "ETHERNET", "enabled": true, "status": "STANDBY", "role": "FAILOVER", "interfaceName": "eth9", "ipAddress": "198.51.100.2", "gateway": "198.51.100.1", "failoverPriority": int64(2), "password": markers[3]},
			{"id": "wan-1", "name": "primary wan", "type": "PPPOE", "enabled": true, "state": "UP", "role": "PRIMARY", "interface": "eth8", "ipAddress": "203.0.113.10", "ipv6Address": "2001:db8::10", "gateway": "203.0.113.1", "subnet": "203.0.113.0/24", "dnsServers": []any{"192.0.2.53"}, "failoverPriority": int64(1), "metadata": map[string]any{"origin": "USER_DEFINED"}},
		},
		Total: 2,
	}
	api.pages[base1+"/vpn/servers"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": "vpn-2", "name": "WG-Staff", "type": "WIREGUARD", "enabled": true, "state": "ACTIVE", "port": int64(51820), "ipv4Subnet": "192.0.2.0/24", "interfaceName": "wg0", "networkId": v11Net1, "privateKey": markers[0], "preSharedKey": markers[1]},
			{"id": "vpn-1", "name": "alpha-vpn", "type": "OPENVPN", "enabled": false, "status": "STOPPED", "port": int64(1194), "subnet": "198.51.100.0/24", "sharedSecret": markers[2]},
		},
		Total: 2,
	}
	api.pages[base1+"/vpn/site-to-site-tunnels"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": "tun-2", "name": "Spoke-B", "type": "IPSEC", "enabled": true, "state": "CONNECTED", "localIpAddress": "203.0.113.10", "remoteIpAddress": "198.51.100.20", "remoteEndpoint": "peer.example.org", "localSubnets": []any{"192.0.2.0/24"}, "remoteSubnets": []any{"198.51.100.0/24"}, "interface": "vti0", "certificate": markers[4], "authToken": markers[5]},
			{"id": "tun-1", "name": "alpha-spoke", "type": "OPENVPN", "enabled": false, "status": "DISCONNECTED", "localIp": "203.0.113.10", "remoteIp": "198.51.100.30", "preSharedKey": markers[1]},
		},
		Total: 2,
	}

	res, err := diagnostics.BuildWanVpnStatus(context.Background(), api, v11Site1)
	if err != nil {
		t.Fatalf("BuildWanVpnStatus failed: %v", err)
	}
	site := res["sites"].([]map[string]any)[0]
	wans := site["wans"].([]map[string]any)
	vpns := site["vpn_servers"].([]map[string]any)
	tuns := site["site_to_site_vpn_tunnels"].([]map[string]any)
	if wans[0]["id"] != "wan-2" || wans[1]["id"] != "wan-1" || vpns[0]["id"] != "vpn-1" || tuns[0]["id"] != "tun-1" {
		t.Fatalf("unexpected sort order in WAN/VPN response")
	}
	if vpns[1]["port"] != int64(51820) || tuns[1]["remote_endpoint"] != "peer.example.org" {
		t.Fatalf("unexpected normalized VPN/tunnel fields")
	}
	assertNoMarkers(t, mustMarshalV11(t, res), markers...)

	// 404 degradation for all three families.
	api404 := newFakeV11API()
	api404.missingPaths[base1+"/wans"] = true
	api404.missingPaths[base1+"/vpn/servers"] = true
	api404.missingPaths[base1+"/vpn/site-to-site-tunnels"] = true
	deg, err := diagnostics.BuildWanVpnStatus(context.Background(), api404, v11Site1)
	if err != nil {
		t.Fatalf("404 degradation failed: %v", err)
	}
	wantUnavail := []string{"site_to_site_vpn_tunnels", "vpn_servers", "wans"}
	if !slices.Equal(deg["unavailable_relations"].([]string), wantUnavail) {
		t.Fatalf("unexpected unavailable_relations: %v", deg["unavailable_relations"])
	}
}

func TestBuildWifiAndDNSAndSecretStripping(t *testing.T) {
	markers := []string{
		"MARKER_WIFI_PASS_201",
		"MARKER_WIFI_PSK_202",
		"MARKER_WIFI_SAE_203",
		"MARKER_WIFI_PPSK_204",
		"MARKER_WIFI_NESTED_PASS_205",
		"MARKER_RADIUS_SECRET_206",
		"MARKER_RADIUS_AUTH_PASS_207",
	}
	api := newFakeV11API()
	base1 := "/v1/sites/" + v11Site1
	api.pages[base1+"/wifi/broadcasts"] = unifi.PageResult{
		Items: []map[string]any{
			{
				"id":                      "wifi-2",
				"name":                    "Lab-Staff",
				"enabled":                 true,
				"type":                    "STANDARD",
				"securityConfiguration":   map[string]any{"type": "WPA3_PERSONAL", "passphrase": markers[4], "saeKey": markers[2]},
				"network":                 map[string]any{"networkId": v11Net1},
				"broadcastingFrequencies": []any{"5GHz", "6GHz"},
				"hideName":                true,
				"clientIsolationEnabled":  true,
				"passphrase":              markers[0],
				"psk":                     markers[1],
				"ppskList":                []any{markers[3]},
				"metadata":                map[string]any{"origin": "USER_DEFINED"},
			},
			{
				"id":               "wifi-1",
				"name":             "alpha-guest",
				"enabled":          true,
				"securityProtocol": "OPEN",
				"networkId":        v11Net1,
				"clientIsolation":  false,
			},
		},
		Total: 2,
	}
	api.pages[base1+"/dns/policies"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": "dns-2", "type": "A_RECORD", "enabled": true, "domain": "zeta.example.com", "ipAddress": "192.0.2.20", "ttlSeconds": int64(300)},
			{"id": "dns-1", "type": "SRV_RECORD", "enabled": true, "domain": "alpha.example.com", "targetDomain": "svc.example.net", "priority": int64(10), "port": int64(8443), "weight": int64(5), "ipv4Address": "192.0.2.10", "ipv6Address": "2001:db8::10"},
		},
		Total: 2,
	}
	api.pages[base1+"/radius/profiles"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": "rad-2", "name": "Staff-RADIUS", "metadata": map[string]any{"origin": "USER_DEFINED"}, "sharedSecret": markers[5], "authServers": []any{map[string]any{"password": markers[6]}}},
			{"id": "rad-1", "name": "alpha-radius", "sharedSecret": markers[5]},
		},
		Total: 2,
	}

	res, err := diagnostics.BuildWifiAndDNS(context.Background(), api, v11Site1)
	if err != nil {
		t.Fatalf("BuildWifiAndDNS failed: %v", err)
	}
	site := res["sites"].([]map[string]any)[0]
	wifi := site["wifi_broadcasts"].([]map[string]any)
	dns := site["dns_policies"].([]map[string]any)
	rad := site["radius_profiles"].([]map[string]any)
	if wifi[0]["id"] != "wifi-1" || wifi[1]["security_protocol"] != "WPA3_PERSONAL" || wifi[1]["network_id"] != v11Net1 {
		t.Fatalf("unexpected wifi normalization/order: %+v", wifi)
	}
	if dns[0]["id"] != "dns-1" || dns[0]["ttl_seconds"] != nil || dns[1]["ttl_seconds"] != int64(300) {
		t.Fatalf("unexpected dns normalization/order: %+v", dns)
	}
	if len(rad[1]) != 3 { // Strictly id, name, metadata only.
		t.Fatalf("expected only id/name/metadata on RADIUS profile, got %+v", rad[1])
	}
	assertNoMarkers(t, mustMarshalV11(t, res), markers...)

	// 404 degradation for all three families.
	api404 := newFakeV11API()
	api404.missingPaths[base1+"/wifi/broadcasts"] = true
	api404.missingPaths[base1+"/dns/policies"] = true
	api404.missingPaths[base1+"/radius/profiles"] = true
	deg, err := diagnostics.BuildWifiAndDNS(context.Background(), api404, v11Site1)
	if err != nil {
		t.Fatalf("404 degradation failed: %v", err)
	}
	wantUnavail := []string{"dns_policies", "radius_profiles", "wifi_broadcasts"}
	if !slices.Equal(deg["unavailable_relations"].([]string), wantUnavail) {
		t.Fatalf("unexpected unavailable_relations: %v", deg["unavailable_relations"])
	}
}

func TestBuildAuditFirewallFindingsAndSuppressions(t *testing.T) {
	api := newFakeV11API()
	base1 := "/v1/sites/" + v11Site1
	api.pages[base1+"/firewall/zones"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": v11ZoneA, "name": "ZoneA"},
			{"id": v11ZoneB, "name": "ZoneB"},
		},
		Total: 2,
	}
	api.pages[base1+"/traffic-matching-lists"] = unifi.PageResult{
		Items: []map[string]any{
			{"id": v11List1, "name": "Used List", "type": "PORTS"},
			{"id": v11List2, "name": "Unused List", "type": "IPV4_ADDRESSES"},
		},
		Total: 2,
	}
	api.pages[base1+"/acl-rules"] = unifi.PageResult{
		Items: []map[string]any{{"id": "acl-1"}},
		Total: 1,
	}
	api.pages[base1+"/firewall/policies"] = unifi.PageResult{
		Items: []map[string]any{
			// 1. Disabled user-defined policy.
			{
				"id":       v11Pol1,
				"name":     "Dup Name",
				"enabled":  false,
				"metadata": map[string]any{"origin": "USER_DEFINED"},
				"action":   map[string]any{"type": "ALLOW"},
			},
			// 2. Broad ALLOW without logging across distinct zones + duplicate name.
			{
				"id":             v11Pol2,
				"name":           " dup name ",
				"enabled":        true,
				"loggingEnabled": false,
				"metadata":       map[string]any{"origin": "USER_DEFINED"},
				"action":         map[string]any{"type": "ALLOW"},
				"source":         map[string]any{"zoneId": v11ZoneA},
				"destination":    map[string]any{"zoneId": v11ZoneB},
			},
			// 3. Same-zone local ALLOW without logging (excluded from ALLOW_WITHOUT_LOGGING), scoped via filter (excluded from BROAD_ALLOW_RULE).
			{
				"id":             v11Pol3,
				"name":           "Local Allow",
				"enabled":        true,
				"loggingEnabled": false,
				"metadata":       map[string]any{"origin": "USER_DEFINED"},
				"action":         map[string]any{"type": "ALLOW"},
				"source": map[string]any{
					"zoneId": v11ZoneA,
					"trafficFilter": map[string]any{
						"portFilter": map[string]any{"trafficMatchingListId": v11List1},
					},
				},
				"destination": map[string]any{"zoneId": v11ZoneA},
			},
			// 4. Dangling traffic matching list ref + unsupported legacy write profile.
			{
				"id":             v11Pol4,
				"name":           "Extended Selector Rule",
				"enabled":        true,
				"loggingEnabled": true,
				"metadata":       map[string]any{"origin": "USER_DEFINED"},
				"action":         map[string]any{"type": "BLOCK"},
				"source": map[string]any{
					"zoneId": v11ZoneA,
					"trafficFilter": map[string]any{
						"domainFilter":    map[string]any{"domains": []any{"example.com"}},
						"ipAddressFilter": map[string]any{"trafficMatchingListId": v11ListGap},
					},
				},
				"destination": map[string]any{"zoneId": v11ZoneB},
			},
			// 5. System-defined disabled broad ALLOW without logging and extended selector — must NOT trigger user-defined findings.
			{
				"id":             v11PolSys,
				"name":           "System Rule",
				"enabled":        false,
				"loggingEnabled": false,
				"metadata":       map[string]any{"origin": "SYSTEM_DEFINED"},
				"action":         map[string]any{"type": "ALLOW"},
				"source": map[string]any{
					"zoneId":        v11ZoneA,
					"trafficFilter": map[string]any{"regionFilter": map[string]any{"regions": []any{"US"}}},
				},
				"destination": map[string]any{"zoneId": v11ZoneB},
			},
		},
		Total: 5,
	}

	res, err := diagnostics.BuildAuditFirewall(context.Background(), api, v11Site1)
	if err != nil {
		t.Fatalf("BuildAuditFirewall failed: %v", err)
	}
	findings := res["findings"].([]map[string]any)
	counts := map[string]int{}
	for _, f := range findings {
		code := f["code"].(string)
		counts[code]++
		if f["object_id"] == v11PolSys {
			t.Fatalf("system-defined policy unexpectedly triggered finding: %+v", f)
		}
		if code == "ALLOW_WITHOUT_LOGGING" && f["object_id"] == v11Pol3 {
			t.Fatalf("same-zone local ALLOW should be excluded from ALLOW_WITHOUT_LOGGING")
		}
	}
	wantCodes := map[string]int{
		"BROAD_ALLOW_RULE":          1,
		"DANGLING_TRAFFIC_LIST_REF": 1,
		"ALLOW_WITHOUT_LOGGING":     1,
		"DUPLICATE_POLICY_NAME":     2,
		"DISABLED_POLICY":           1,
		"UNREFERENCED_TRAFFIC_LIST": 1,
		"UNSUPPORTED_WRITE_PROFILE": 1,
	}
	for code, want := range wantCodes {
		if counts[code] != want {
			t.Fatalf("finding %s count mismatch: got %d want %d (all: %+v)", code, counts[code], want, findings)
		}
	}
	summary := res["summary"].(map[string]any)
	if summary["high"] != int64(2) || summary["warning"] != int64(3) || summary["info"] != int64(3) || summary["total"] != int64(8) {
		t.Fatalf("unexpected audit summary: %+v", summary)
	}
	// Verify high findings precede warning, which precede info.
	if findings[0]["severity"] != "high" || findings[2]["severity"] != "warning" || findings[5]["severity"] != "info" {
		t.Fatalf("findings not sorted by severity: %+v", findings)
	}

	// Truncated traffic lists suppress DANGLING_TRAFFIC_LIST_REF.
	apiListTrunc := newFakeV11API()
	apiListTrunc.pages[base1+"/traffic-matching-lists"] = unifi.PageResult{Items: api.pages[base1+"/traffic-matching-lists"].Items, Total: 50, Truncated: true}
	apiListTrunc.pages[base1+"/firewall/policies"] = api.pages[base1+"/firewall/policies"]
	truncListRes, err := diagnostics.BuildAuditFirewall(context.Background(), apiListTrunc, v11Site1)
	if err != nil {
		t.Fatalf("truncated lists audit failed: %v", err)
	}
	for _, f := range truncListRes["findings"].([]map[string]any) {
		if f["code"] == "DANGLING_TRAFFIC_LIST_REF" {
			t.Fatalf("DANGLING_TRAFFIC_LIST_REF must be suppressed when traffic_matching_lists is truncated")
		}
	}

	// Truncated policies suppress UNREFERENCED_TRAFFIC_LIST.
	apiPolTrunc := newFakeV11API()
	apiPolTrunc.pages[base1+"/traffic-matching-lists"] = api.pages[base1+"/traffic-matching-lists"]
	apiPolTrunc.pages[base1+"/firewall/policies"] = unifi.PageResult{Items: api.pages[base1+"/firewall/policies"].Items, Total: 50, Truncated: true}
	truncPolRes, err := diagnostics.BuildAuditFirewall(context.Background(), apiPolTrunc, v11Site1)
	if err != nil {
		t.Fatalf("truncated policies audit failed: %v", err)
	}
	for _, f := range truncPolRes["findings"].([]map[string]any) {
		if f["code"] == "UNREFERENCED_TRAFFIC_LIST" {
			t.Fatalf("UNREFERENCED_TRAFFIC_LIST must be suppressed when firewall/policies is truncated")
		}
	}

	// 404 degradation for optional relations (acl_rules, traffic_matching_lists, firewall_zones).
	apiOptDeg := newFakeV11API()
	apiOptDeg.missingPaths[base1+"/acl-rules"] = true
	apiOptDeg.missingPaths[base1+"/traffic-matching-lists"] = true
	apiOptDeg.missingPaths[base1+"/firewall/zones"] = true
	apiOptDeg.pages[base1+"/firewall/policies"] = api.pages[base1+"/firewall/policies"]
	optRes, err := diagnostics.BuildAuditFirewall(context.Background(), apiOptDeg, v11Site1)
	if err != nil {
		t.Fatalf("optional 404 degradation failed: %v", err)
	}
	wantUnavail := []string{"acl_rules", "firewall_zones", "traffic_matching_lists"}
	if !slices.Equal(optRes["unavailable_relations"].([]string), wantUnavail) {
		t.Fatalf("unexpected unavailable_relations: %v", optRes["unavailable_relations"])
	}
	for _, f := range optRes["findings"].([]map[string]any) {
		if f["code"] == "DANGLING_TRAFFIC_LIST_REF" {
			t.Fatalf("DANGLING_TRAFFIC_LIST_REF must be suppressed when traffic_matching_lists is unavailable")
		}
	}

	// Missing required firewall/policies fails instead of degrading.
	apiReqFail := newFakeV11API()
	apiReqFail.failPaths[base1+"/firewall/policies"] = errors.New("boom")
	if _, err := diagnostics.BuildAuditFirewall(context.Background(), apiReqFail, v11Site1); err == nil {
		t.Fatalf("expected error when required firewall/policies fails")
	}
}
