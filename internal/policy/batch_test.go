package policy_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
)

const (
	batchSite = "a1000000-0000-4000-8000-000000000001"
	batchSrc  = "a2000000-0000-4000-8000-000000000001"
	batchDst  = "a2000000-0000-4000-8000-000000000002"
	batchOthZ = "a2000000-0000-4000-8000-000000000003"
	batchPol1 = "a4000000-0000-4000-8000-000000000001"
	batchPol2 = "a4000000-0000-4000-8000-000000000002"
	batchPol3 = "a4000000-0000-4000-8000-000000000003"
)

func batchTarget() map[string]any {
	return map[string]any{
		"site_id":          batchSite,
		"source_zone":      batchSrc,
		"destination_zone": batchDst,
	}
}

func batchPolicyBody(name string, enabled bool, dstZone string) map[string]any {
	return map[string]any{
		"action":          map[string]any{"allowReturnTraffic": true, "type": "ALLOW"},
		"destination":     map[string]any{"zoneId": dstZone},
		"enabled":         enabled,
		"ipProtocolScope": map[string]any{"ipVersion": "IPV4"},
		"loggingEnabled":  true,
		"name":            name,
		"source":          map[string]any{"zoneId": batchSrc},
	}
}

func batchSnapshot(id, name string, enabled bool) map[string]any {
	b := batchPolicyBody(name, enabled, batchDst)
	b["id"] = id
	b["index"] = int64(10000)
	b["metadata"] = map[string]any{"origin": "USER_DEFINED"}
	return b
}

func TestParseClientRef(t *testing.T) {
	valid := []string{
		"ref:a",
		"ref:0",
		"ref:allow-web_01",
		"ref:a" + strings.Repeat("b", 59),
	}
	for _, ref := range valid {
		got, err := policy.ParseClientRef(ref)
		if err != nil || got != ref {
			t.Fatalf("ParseClientRef(%q) = (%q, %v)", ref, got, err)
		}
	}
	invalid := []string{
		"",
		"allow-web",
		"ref:",
		"ref:-bad",
		"ref:_bad",
		"ref:UPPER",
		"ref:a" + strings.Repeat("b", 60),
		"ref:ok\n",
		batchPol1,
	}
	for _, ref := range invalid {
		if _, err := policy.ParseClientRef(ref); err == nil {
			t.Fatalf("expected ParseClientRef(%q) to fail", ref)
		}
	}
}

func TestParseBatchProposalValidAndRoundTrip(t *testing.T) {
	raw := map[string]any{
		"operation": policy.OpPolicyBatch,
		"target":    batchTarget(),
		"before_order": map[string]any{
			"beforeSystemDefined": []any{batchPol1, batchPol2},
			"afterSystemDefined":  []any{},
		},
		"steps": []any{
			map[string]any{
				"op":         policy.OpCreate,
				"client_ref": "ref:allow-web",
				"after":      batchPolicyBody("Allow web", false, batchDst),
			},
			map[string]any{
				"op":        policy.OpUpdate,
				"policy_id": batchPol1,
				"before":    batchSnapshot(batchPol1, "Old One", false),
				"after":     batchPolicyBody("New One", false, batchDst),
			},
			map[string]any{
				"op":        policy.OpDelete,
				"policy_id": batchPol2,
				"before":    batchSnapshot(batchPol2, "Old Two", false),
				"after":     nil,
			},
		},
		"after_order": map[string]any{
			"beforeSystemDefined": []any{"ref:allow-web", batchPol1},
			"afterSystemDefined":  []any{},
		},
		"reason": "  Coordinate firewall batch  ",
	}
	p, err := policy.ParseProposal(raw)
	if err != nil {
		t.Fatalf("ParseProposal failed: %v", err)
	}
	if !p.IsBatch() || p.IsPolicy() || p.IsReorder() || p.IsTrafficList() || p.TargetID() != "" || !p.HasAfterOrder {
		t.Fatalf("unexpected batch proposal flags: %+v", p)
	}
	if len(p.Steps) != 3 || p.Reason != "Coordinate firewall batch" {
		t.Fatalf("unexpected batch proposal content: %+v", p)
	}
	roundTrip := p.ToMap()
	if _, err := policy.ParseProposal(roundTrip); err != nil {
		t.Fatalf("ToMap round-trip failed: %v", err)
	}
	c1, err := policy.CanonicalJSON(roundTrip)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := policy.ParseProposal(roundTrip)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := policy.CanonicalJSON(p2.ToMap())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c1, c2) {
		t.Fatalf("round-trip canonical JSON differed:\n%s\n%s", c1, c2)
	}

	// Null client_ref allowed when after_order is null.
	noOrder := map[string]any{
		"operation":    policy.OpPolicyBatch,
		"target":       batchTarget(),
		"before_order": map[string]any{"beforeSystemDefined": []any{}, "afterSystemDefined": []any{}},
		"steps": []any{
			map[string]any{
				"op":         policy.OpCreate,
				"client_ref": nil,
				"after":      batchPolicyBody("Allow web", false, batchDst),
			},
		},
		"after_order": nil,
		"reason":      "Single create without reorder",
	}
	pNoOrd, err := policy.ParseProposal(noOrder)
	if err != nil || pNoOrd.HasAfterOrder || pNoOrd.Steps[0].ClientRef != "" {
		t.Fatalf("null client_ref/after_order failed: (%+v, %v)", pNoOrd, err)
	}
}

func TestParseBatchProposalRejectionsAndNonLeak(t *testing.T) {
	const marker = "MARKER_BATCH_SECRET"
	base := func(steps []any, afterOrder any) map[string]any {
		return map[string]any{
			"operation": policy.OpPolicyBatch,
			"target":    batchTarget(),
			"before_order": map[string]any{
				"beforeSystemDefined": []any{batchPol1, batchPol2},
				"afterSystemDefined":  []any{},
			},
			"steps":       steps,
			"after_order": afterOrder,
			"reason":      "Test rejection",
		}
	}
	createStep := func(ref any, enabled bool, dst string) map[string]any {
		return map[string]any{
			"op":         policy.OpCreate,
			"client_ref": ref,
			"after":      batchPolicyBody("Rule", enabled, dst),
		}
	}
	twentyOne := make([]any, 21)
	for i := range twentyOne {
		twentyOne[i] = createStep(nil, false, batchDst)
	}
	oversizeSteps := make([]any, 0, 20)
	for range 20 {
		body := batchPolicyBody("Rule", false, batchDst)
		body["description"] = strings.Repeat("d", 512)
		oversizeSteps = append(oversizeSteps, map[string]any{
			"op":         policy.OpCreate,
			"client_ref": nil,
			"after":      body,
		})
	}
	// Push canonical JSON over 32 KiB using valid steps with large before snapshots.
	bigBefore := batchSnapshot(batchPol1, "Old One", false)
	bigBefore["extra"] = strings.Repeat("x", policy.MaxBatchProposalBytes)

	tests := []struct {
		name string
		raw  map[string]any
	}{
		{"missing after_order key", map[string]any{
			"operation":    policy.OpPolicyBatch,
			"target":       batchTarget(),
			"before_order": map[string]any{"beforeSystemDefined": []any{}, "afterSystemDefined": []any{}},
			"steps":        []any{createStep(nil, false, batchDst)},
			"reason":       "missing",
		}},
		{"empty steps", base([]any{}, nil)},
		{"21 steps", base(twentyOne, nil)},
		{"create enabled true", base([]any{createStep("ref:a", true, batchDst)}, nil)},
		{"create wrong zone", base([]any{createStep("ref:a", false, batchOthZ)}, nil)},
		{"invalid client_ref with marker", base([]any{createStep(marker, false, batchDst)}, nil)},
		{"duplicate client_ref", base([]any{createStep("ref:dup", false, batchDst), createStep("ref:dup", false, batchDst)}, nil)},
		{"create null ref when after_order set", base(
			[]any{createStep(nil, false, batchDst)},
			map[string]any{"beforeSystemDefined": []any{batchPol1, batchPol2}, "afterSystemDefined": []any{}},
		)},
		{"duplicate policy_id across update and delete", base([]any{
			map[string]any{"op": policy.OpUpdate, "policy_id": batchPol1, "before": batchSnapshot(batchPol1, "Old", false), "after": batchPolicyBody("New", false, batchDst)},
			map[string]any{"op": policy.OpDelete, "policy_id": batchPol1, "before": batchSnapshot(batchPol1, "Old", false), "after": nil},
		}, nil)},
		{"policy_id absent from before_order", base([]any{
			map[string]any{"op": policy.OpDelete, "policy_id": batchPol3, "before": batchSnapshot(batchPol3, "Missing", false), "after": nil},
		}, nil)},
		{"update no-op", base([]any{
			map[string]any{"op": policy.OpUpdate, "policy_id": batchPol1, "before": batchSnapshot(batchPol1, "Same", false), "after": batchPolicyBody("Same", false, batchDst)},
		}, nil)},
		{"delete non-null after", base([]any{
			map[string]any{"op": policy.OpDelete, "policy_id": batchPol1, "before": batchSnapshot(batchPol1, "Old", false), "after": map[string]any{}},
		}, nil)},
		{"unknown step key with marker", base([]any{
			map[string]any{"op": policy.OpCreate, "client_ref": "ref:a", "after": batchPolicyBody("Rule", false, batchDst), marker: true},
		}, nil)},
		{"after_order uppercase uuid", base(
			[]any{map[string]any{"op": policy.OpUpdate, "policy_id": batchPol1, "before": batchSnapshot(batchPol1, "Old", false), "after": batchPolicyBody("New", false, batchDst)}},
			map[string]any{"beforeSystemDefined": []any{batchPol2, strings.ToUpper(batchPol1)}, "afterSystemDefined": []any{}},
		)},
		{"after_order no-op without creates", base(
			[]any{map[string]any{"op": policy.OpDelete, "policy_id": batchPol2, "before": batchSnapshot(batchPol2, "Old", false), "after": nil}},
			map[string]any{"beforeSystemDefined": []any{batchPol1}, "afterSystemDefined": []any{}},
		)},
		{"after_order missing surviving id", base(
			[]any{createStep("ref:a", false, batchDst)},
			map[string]any{"beforeSystemDefined": []any{"ref:a", batchPol1}, "afterSystemDefined": []any{}},
		)},
		{"after_order duplicate ref", base(
			[]any{createStep("ref:a", false, batchDst)},
			map[string]any{"beforeSystemDefined": []any{"ref:a", batchPol1}, "afterSystemDefined": []any{"ref:a", batchPol2}},
		)},
		{"create with response-only id field", base([]any{
			map[string]any{"op": policy.OpCreate, "client_ref": "ref:a", "after": func() map[string]any {
				b := batchPolicyBody("Rule", false, batchDst)
				b["id"] = batchPol3
				return b
			}()},
		}, nil)},
		{"exceeds 32 KiB", base([]any{
			map[string]any{"op": policy.OpDelete, "policy_id": batchPol1, "before": bigBefore, "after": nil},
		}, nil)},
		{"unsupported step op", base([]any{
			map[string]any{"op": marker},
		}, nil)},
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

func TestCheckBatchReorderPositions(t *testing.T) {
	scope, err := policy.ParseScope([]byte(`{
		"targets": [{"site_id": "` + batchSite + `", "source_zone": "` + batchSrc + `", "destination_zone": "` + batchDst + `"}],
		"protected_policy_ids": ["` + batchPol1 + `"],
		"allow_reorder": true
	}`))
	if err != nil {
		t.Fatal(err)
	}
	before := policy.RuleOrder{
		BeforeSystemDefined: []string{batchPol2, batchPol1},
		AfterSystemDefined:  []string{batchPol3},
	}

	// Allowed in scoped mode: new ref placed AFTER protected policy in same partition.
	if err := policy.CheckBatchReorderPositions(scope, policy.ScopeOptions{}, before, policy.RuleOrder{
		BeforeSystemDefined: []string{batchPol2, batchPol1, "ref:a"},
		AfterSystemDefined:  []string{batchPol3},
	}, []string{"ref:a"}, nil); err != nil {
		t.Fatalf("new ref after protected policy should pass: %v", err)
	}
	// Refused in scoped mode: new ref ahead of protected policy in same partition.
	if err := policy.CheckBatchReorderPositions(scope, policy.ScopeOptions{}, before, policy.RuleOrder{
		BeforeSystemDefined: []string{"ref:a", batchPol2, batchPol1},
		AfterSystemDefined:  []string{batchPol3},
	}, []string{"ref:a"}, nil); err == nil {
		t.Fatal("scoped mode must refuse client_ref ahead of protected policy")
	}
	// Allowed in unscoped mode: new ref ahead of protected policy (invariant 5 is scoped-only).
	if err := policy.CheckBatchReorderPositions(scope, policy.ScopeOptions{Unscoped: true}, before, policy.RuleOrder{
		BeforeSystemDefined: []string{"ref:a", batchPol2, batchPol1},
		AfterSystemDefined:  []string{batchPol3},
	}, []string{"ref:a"}, nil); err != nil {
		t.Fatalf("unscoped mode should allow client_ref ahead of protected policy: %v", err)
	}
	// Refused: protected policy switches partition.
	if err := policy.CheckBatchReorderPositions(scope, policy.ScopeOptions{Unscoped: true}, before, policy.RuleOrder{
		BeforeSystemDefined: []string{batchPol2},
		AfterSystemDefined:  []string{batchPol1, batchPol3},
	}, nil, nil); err == nil {
		t.Fatal("protected policy switching partition must be refused")
	}
	// Refused: surviving unprotected policy crosses protected policy.
	if err := policy.CheckBatchReorderPositions(scope, policy.ScopeOptions{}, before, policy.RuleOrder{
		BeforeSystemDefined: []string{batchPol1, batchPol2},
		AfterSystemDefined:  []string{batchPol3},
	}, nil, nil); err == nil {
		t.Fatal("surviving unprotected policy crossing protected policy must be refused")
	}
	// Refused: 0 creates and 0 deletes shifts protected policy absolute index.
	if err := policy.CheckBatchReorderPositions(scope, policy.ScopeOptions{}, policy.RuleOrder{
		BeforeSystemDefined: []string{batchPol1, batchPol2, batchPol3},
		AfterSystemDefined:  []string{},
	}, policy.RuleOrder{
		BeforeSystemDefined: []string{batchPol2, batchPol1, batchPol3},
		AfterSystemDefined:  []string{},
	}, nil, nil); err == nil {
		t.Fatal("0 creates/deletes must pin protected policy index")
	}
	// Allowed: delete shifts protected policy index down without crossing.
	if err := policy.CheckBatchReorderPositions(scope, policy.ScopeOptions{}, before, policy.RuleOrder{
		BeforeSystemDefined: []string{batchPol1},
		AfterSystemDefined:  []string{batchPol3},
	}, nil, []string{batchPol2}); err != nil {
		t.Fatalf("delete before protected policy should be allowed: %v", err)
	}
	// Refused: two protected policies swap relative order.
	twoProtScope, err := policy.ParseScope([]byte(`{
		"targets": [{"site_id": "` + batchSite + `", "source_zone": "` + batchSrc + `", "destination_zone": "` + batchDst + `"}],
		"protected_policy_ids": ["` + batchPol1 + `", "` + batchPol2 + `"],
		"allow_reorder": true
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.CheckBatchReorderPositions(twoProtScope, policy.ScopeOptions{}, before, policy.RuleOrder{
		BeforeSystemDefined: []string{batchPol1, batchPol2},
		AfterSystemDefined:  []string{batchPol3},
	}, nil, nil); err == nil {
		t.Fatal("protected policies swapping relative order must be refused")
	}
}

func FuzzParseBatchProposal(f *testing.F) {
	const marker = "FUZZ_LEAK_TOKEN_9876"
	f.Add([]byte(`{"operation":"policy_batch","target":{"site_id":"` + batchSite + `","source_zone":"` + batchSrc + `","destination_zone":"` + batchDst + `"},"before_order":{"beforeSystemDefined":[],"afterSystemDefined":[]},"steps":[{"op":"create","client_ref":"ref:a","after":{"action":{"allowReturnTraffic":true,"type":"ALLOW"},"destination":{"zoneId":"` + batchDst + `"},"enabled":false,"ipProtocolScope":{"ipVersion":"IPV4"},"loggingEnabled":true,"name":"Rule","source":{"zoneId":"` + batchSrc + `"}}}],"after_order":null,"reason":"ok"}`))
	f.Add([]byte(`{"operation":"policy_batch","` + marker + `":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		obj, err := policy.DecodeStrictObject(data)
		if err != nil {
			if strings.Contains(err.Error(), marker) {
				t.Fatalf("DecodeStrictObject leaked marker: %q", err.Error())
			}
			return
		}
		_, err = policy.ParseProposal(obj)
		if err != nil && strings.Contains(err.Error(), marker) {
			t.Fatalf("ParseProposal leaked marker: %q", err.Error())
		}
	})
}
