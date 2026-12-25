package policy_test

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

type fakePolicyGetter struct {
	pages map[int]map[string]any
	errAt map[int]error
}

func (f *fakePolicyGetter) Get(_ context.Context, _ string, query url.Values) (map[string]any, error) {
	offset, _ := strconv.Atoi(query.Get("offset"))
	if err := f.errAt[offset]; err != nil {
		return nil, err
	}
	return f.pages[offset], nil
}

func TestCanonicalTrafficListAndProjection(t *testing.T) {
	ports, err := policy.CanonicalTrafficList(map[string]any{
		"name":  "  Web Ports ",
		"type":  "PORTS",
		"items": []any{map[string]any{"type": "PORT_NUMBER", "value": 443}, map[string]any{"type": "PORT_NUMBER_RANGE", "start": 8000, "stop": 8080}},
	})
	if err != nil {
		t.Fatalf("valid PORTS list failed: %v", err)
	}
	raw, err := policy.CanonicalJSON(ports)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"value":443`) || strings.Contains(string(raw), "443.0") {
		t.Fatalf("expected integer port serialization, got %s", raw)
	}

	if _, err := policy.CanonicalTrafficList(map[string]any{
		"name": "V6", "type": "IPV6_ADDRESSES",
		"items": []any{map[string]any{"type": "IP_ADDRESS", "value": "2001:0db8::0001"}, map[string]any{"type": "SUBNET", "value": "2001:db8::/32"}},
	}); err != nil {
		t.Fatalf("valid IPV6 list failed: %v", err)
	}

	badLists := []map[string]any{
		{"name": "V6Range", "type": "IPV6_ADDRESSES", "items": []any{map[string]any{"type": "IP_ADDRESS_RANGE", "start": "2001:db8::1", "stop": "2001:db8::2"}}},
		{"name": "PortInV4", "type": "IPV4_ADDRESSES", "items": []any{map[string]any{"type": "PORT_NUMBER", "value": 443}}},
		{"name": "IPInPort", "type": "PORTS", "items": []any{map[string]any{"type": "IP_ADDRESS", "value": "192.0.2.1"}}},
		{"name": "V4InV6", "type": "IPV6_ADDRESSES", "items": []any{map[string]any{"type": "IP_ADDRESS", "value": "192.0.2.1"}}},
		{"name": "DupV6", "type": "IPV6_ADDRESSES", "items": []any{map[string]any{"type": "IP_ADDRESS", "value": "2001:0db8::1"}, map[string]any{"type": "IP_ADDRESS", "value": "2001:db8::1"}}},
		{"name": "FloatPort", "type": "PORTS", "items": []any{map[string]any{"type": "PORT_NUMBER", "value": 443.0}}},
	}
	for _, b := range badLists {
		if _, err := policy.CanonicalTrafficList(b); err == nil {
			t.Fatalf("expected error for invalid list %v", b["name"])
		}
	}

	proj, err := policy.ListProjection(map[string]any{
		"id":       strings.ToUpper(testHexList),
		"name":     "Hosts",
		"type":     "IPV4_ADDRESSES",
		"items":    []any{},
		"metadata": map[string]any{"extra": "ignored"},
	}, testHexList)
	if err != nil {
		t.Fatalf("ListProjection failed: %v", err)
	}
	if len(proj) != 4 || proj["id"] != testHexList {
		t.Fatalf("unexpected projection: %+v", proj)
	}
	if _, err := policy.ListProjection(map[string]any{"id": testHexPol1, "name": "x", "type": "PORTS", "items": []any{}}, testHexList); unifi.CodeOf(err) != unifi.CodeRuleUnsupported {
		t.Fatalf("mismatched ID err = %v, want %s", err, unifi.CodeRuleUnsupported)
	}
}

func TestScanReferencesFailClosed(t *testing.T) {
	matching := map[string]any{
		"id": testHexPol1,
		"source": map[string]any{
			"trafficFilter": map[string]any{
				"ipAddressFilter": map[string]any{"trafficMatchingListId": strings.ToUpper(testHexList)},
			},
		},
	}
	unrelated := map[string]any{"id": testPol2, "source": map[string]any{}}
	okAPI := &fakePolicyGetter{
		pages: map[int]map[string]any{
			0: {"totalCount": float64(2), "data": []any{matching}},
			1: {"totalCount": float64(2), "data": []any{unrelated}},
		},
	}
	hits, err := policy.ScanReferences(t.Context(), okAPI, testSite, testHexList)
	if err != nil || len(hits) != 1 || hits[0]["id"] != testHexPol1 {
		t.Fatalf("ScanReferences = (%v, %v), want [testHexPol1]", hits, err)
	}

	failures := []struct {
		name string
		api  *fakePolicyGetter
	}{
		{"api error", &fakePolicyGetter{errAt: map[int]error{0: unifi.NewError(unifi.CodeUpstreamUnavailable, "down")}}},
		{"missing totalCount", &fakePolicyGetter{pages: map[int]map[string]any{0: {"data": []any{}}}}},
		{"bool totalCount", &fakePolicyGetter{pages: map[int]map[string]any{0: {"totalCount": true, "data": []any{}}}}},
		{"oversized totalCount", &fakePolicyGetter{pages: map[int]map[string]any{0: {"totalCount": float64(2001), "data": []any{}}}}},
		{"shifting totalCount", &fakePolicyGetter{pages: map[int]map[string]any{
			0: {"totalCount": 2, "data": []any{matching}},
			1: {"totalCount": 3, "data": []any{unrelated}},
		}}},
		{"duplicate policy id", &fakePolicyGetter{pages: map[int]map[string]any{
			0: {"totalCount": 2, "data": []any{matching}},
			1: {"totalCount": 2, "data": []any{matching}},
		}}},
		{"duplicate policy id case variant", &fakePolicyGetter{pages: map[int]map[string]any{
			0: {"totalCount": 2, "data": []any{matching}},
			1: {"totalCount": 2, "data": []any{map[string]any{"id": strings.ToUpper(testHexPol1)}}},
		}}},
		{"short page", &fakePolicyGetter{pages: map[int]map[string]any{
			0: {"totalCount": 2, "data": []any{matching}},
			1: {"totalCount": 2, "data": []any{}},
		}}},
		{"missing policy id", &fakePolicyGetter{pages: map[int]map[string]any{
			0: {"totalCount": 1, "data": []any{map[string]any{"name": "no-id"}}},
		}}},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := policy.ScanReferences(t.Context(), tc.api, testSite, testList); unifi.CodeOf(err) != unifi.CodeScanIncomplete {
				t.Fatalf("%s: err = %v, want %s", tc.name, err, unifi.CodeScanIncomplete)
			}
		})
	}
}

func FuzzCanonicalTrafficList(f *testing.F) {
	f.Add([]byte(`{"name":"Web","type":"PORTS","items":[{"type":"PORT_NUMBER","value":443}]}`))
	f.Fuzz(func(_ *testing.T, data []byte) {
		obj, err := policy.DecodeStrictObject(data)
		if err != nil {
			return
		}
		_, _ = policy.CanonicalTrafficList(obj)
	})
}
