package policy_test

import (
	"strings"
	"testing"

	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
)

func sampleOrder() map[string]any {
	return map[string]any{
		"beforeSystemDefined": []any{},
		"afterSystemDefined":  []any{testHexPol1, testPol2},
	}
}

func sampleTarget() map[string]any {
	return map[string]any{
		"site_id":          testSite,
		"source_zone":      strings.ToUpper(testHexSrc),
		"destination_zone": testDst,
	}
}

func TestParseProposalValidMatrix(t *testing.T) {
	listBefore := map[string]any{
		"id":    strings.ToUpper(testHexList),
		"name":  "Hosts",
		"type":  "IPV4_ADDRESSES",
		"items": []any{},
	}
	listAfter := map[string]any{
		"name":  "Hosts v2",
		"type":  "IPV4_ADDRESSES",
		"items": []any{},
	}
	tests := []struct {
		name      string
		raw       map[string]any
		wantOp    string
		wantID    string
		isPolicy  bool
		isReorder bool
		isList    bool
	}{
		{
			name: "create policy",
			raw: map[string]any{
				"operation": "create", "target": sampleTarget(), "policy_id": nil,
				"before": nil, "after": map[string]any{"enabled": false},
				"order": sampleOrder(), "reason": "  Create rule  ",
			},
			wantOp: policy.OpCreate, isPolicy: true,
		},
		{
			name: "update policy",
			raw: map[string]any{
				"operation": "update", "target": sampleTarget(), "policy_id": strings.ToUpper(testHexPol1),
				"before": map[string]any{"id": testHexPol1}, "after": map[string]any{"enabled": true},
				"order": sampleOrder(), "reason": "Update rule",
			},
			wantOp: policy.OpUpdate, wantID: testHexPol1, isPolicy: true,
		},
		{
			name: "delete policy",
			raw: map[string]any{
				"operation": "delete", "target": sampleTarget(), "policy_id": testHexPol1,
				"before": map[string]any{"id": testHexPol1}, "after": nil,
				"order": sampleOrder(), "reason": "Delete rule",
			},
			wantOp: policy.OpDelete, wantID: testHexPol1, isPolicy: true,
		},
		{
			name: "reorder",
			raw: map[string]any{
				"operation": "reorder", "target": sampleTarget(),
				"order": sampleOrder(),
				"after_order": map[string]any{
					"beforeSystemDefined": []any{},
					"afterSystemDefined":  []any{testPol2, testHexPol1},
				},
				"reason": "Swap order",
			},
			wantOp: policy.OpReorder, isReorder: true,
		},
		{
			name: "traffic list create",
			raw: map[string]any{
				"operation": "traffic_list_create", "site_id": testSite, "list_id": nil,
				"before": nil, "after": listAfter, "reason": "Create list",
			},
			wantOp: policy.OpTrafficListCreate, isList: true,
		},
		{
			name: "traffic list update",
			raw: map[string]any{
				"operation": "traffic_list_update", "site_id": testSite, "list_id": testHexList,
				"before": listBefore, "after": listAfter, "reason": "Update list",
			},
			wantOp: policy.OpTrafficListUpdate, wantID: testHexList, isList: true,
		},
		{
			name: "traffic list delete",
			raw: map[string]any{
				"operation": "traffic_list_delete", "site_id": testSite, "list_id": testHexList,
				"before": listBefore, "after": nil, "reason": "Delete list",
			},
			wantOp: policy.OpTrafficListDelete, wantID: testHexList, isList: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := policy.ParseProposal(tc.raw)
			if err != nil {
				t.Fatalf("ParseProposal failed: %v", err)
			}
			if p.Operation != tc.wantOp || p.TargetID() != tc.wantID ||
				p.IsPolicy() != tc.isPolicy || p.IsReorder() != tc.isReorder || p.IsTrafficList() != tc.isList {
				t.Fatalf("unexpected proposal: %+v", p)
			}
			if _, err := policy.ParseProposal(p.ToMap()); err != nil {
				t.Fatalf("ToMap round-trip failed: %v", err)
			}
		})
	}
}

func TestParseProposalRejectionsAndNonLeak(t *testing.T) {
	const marker = "MARKER_PROPOSAL_SECRET"
	tests := []struct {
		name string
		raw  map[string]any
	}{
		{"nil", nil},
		{"unknown op", map[string]any{"operation": marker}},
		{"extra policy key", map[string]any{
			"operation": "create", "target": sampleTarget(), "policy_id": nil,
			"before": nil, "after": map[string]any{}, "order": sampleOrder(), "reason": "ok", marker: true,
		}},
		{"blank reason", map[string]any{
			"operation": "create", "target": sampleTarget(), "policy_id": nil,
			"before": nil, "after": map[string]any{}, "order": sampleOrder(), "reason": "   ",
		}},
		{"overlong reason", map[string]any{
			"operation": "create", "target": sampleTarget(), "policy_id": nil,
			"before": nil, "after": map[string]any{}, "order": sampleOrder(), "reason": strings.Repeat("r", 501),
		}},
		{"reorder unchanged", map[string]any{
			"operation": "reorder", "target": sampleTarget(),
			"order": sampleOrder(), "after_order": sampleOrder(), "reason": "No change",
		}},
		{"reorder duplicate id", map[string]any{
			"operation": "reorder", "target": sampleTarget(),
			"order":       map[string]any{"beforeSystemDefined": []any{testHexPol1}, "afterSystemDefined": []any{strings.ToUpper(testHexPol1)}},
			"after_order": map[string]any{"beforeSystemDefined": []any{testHexPol1}, "afterSystemDefined": []any{testHexPol1}},
			"reason":      "Dup",
		}},
		{"list create with id", map[string]any{
			"operation": "traffic_list_create", "site_id": testSite, "list_id": testHexList,
			"before": nil, "after": map[string]any{"name": "x", "type": "PORTS", "items": []any{}}, "reason": "bad",
		}},
		{"list update mismatched type", map[string]any{
			"operation": "traffic_list_update", "site_id": testSite, "list_id": testHexList,
			"before": map[string]any{"id": testHexList, "name": "x", "type": "PORTS", "items": []any{}},
			"after":  map[string]any{"name": "x", "type": "IPV4_ADDRESSES", "items": []any{}},
			"reason": "bad",
		}},
		{"list update non-string uncomparable type", map[string]any{
			"operation": "traffic_list_update", "site_id": testSite, "list_id": testHexList,
			"before": map[string]any{"id": testHexList, "name": "x", "type": []any{"PORTS"}, "items": []any{}},
			"after":  map[string]any{"name": "x", "type": []any{"PORTS"}, "items": []any{}},
			"reason": "bad",
		}},
		{"list delete with after", map[string]any{
			"operation": "traffic_list_delete", "site_id": testSite, "list_id": testHexList,
			"before": map[string]any{"id": testHexList, "name": "x", "type": "PORTS", "items": []any{}},
			"after":  map[string]any{"name": "x", "type": "PORTS", "items": []any{}},
			"reason": "bad",
		}},
		{"list update wrong before id", map[string]any{
			"operation": "traffic_list_update", "site_id": testSite, "list_id": testHexList,
			"before": map[string]any{"id": testHexPol1, "name": "x", "type": "PORTS", "items": []any{}},
			"after":  map[string]any{"name": "x", "type": "PORTS", "items": []any{}},
			"reason": "bad",
		}},
		{"missing policy order key", map[string]any{
			"operation": "create", "target": sampleTarget(), "policy_id": nil,
			"before": nil, "after": map[string]any{}, "reason": "ok",
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := policy.ParseProposal(tc.raw)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if strings.Contains(err.Error(), marker) {
				t.Fatalf("error %q leaked marker %q", err.Error(), marker)
			}
		})
	}
}

func FuzzParseProposal(f *testing.F) {
	f.Add([]byte(`{"operation":"traffic_list_create","site_id":"` + testSite + `","list_id":null,"before":null,"after":{"name":"x","type":"PORTS","items":[]},"reason":"ok"}`))
	f.Fuzz(func(_ *testing.T, data []byte) {
		obj, err := policy.DecodeStrictObject(data)
		if err != nil {
			return
		}
		_, _ = policy.ParseProposal(obj)
	})
}
