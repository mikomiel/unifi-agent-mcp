package policy_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
)

const (
	testSite = "11111111-1111-4111-8111-111111111111"
	testSrc  = "22222222-2222-4222-8222-222222222222"
	testDst  = "33333333-3333-4333-8333-333333333333"
	testPol1 = "44444444-4444-4444-8444-444444444444"
	testPol2 = "55555555-5555-4555-8555-555555555555"
	testList = "66666666-6666-4666-8666-666666666666"
)

func TestParseScopeAndNonLeak(t *testing.T) {
	const secretMarker = "MARKER_SCOPE_VALUE"
	validJSON := `{
		"targets": [{"site_id": "` + strings.ToUpper(testSite) + `", "source_zone": "` + testSrc + `", "destination_zone": "` + testDst + `"}],
		"protected_policy_ids": ["` + testPol1 + `"],
		"allow_reorder": true,
		"traffic_list_sites": ["` + testSite + `"],
		"traffic_list_exceptions": {"` + testList + `": ["` + testPol2 + `"]}
	}`
	scope, err := policy.ParseScope([]byte(validJSON))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(scope.Targets) != 1 || scope.Targets[0].SiteID != testSite || !scope.AllowReorder {
		t.Fatalf("unexpected scope: %+v", scope)
	}

	tests := []struct {
		name     string
		input    string
		wantPath string
	}{
		{"empty", "  ", ""},
		{"invalid json", "{not-json-" + secretMarker, ""},
		{"unknown top field", `{"` + secretMarker + `": true}`, ""},
		{"unknown target field", `{"targets":[{"site_id":"` + testSite + `","source_zone":"` + testSrc + `","destination_zone":"` + testDst + `","` + secretMarker + `":1}]}`, "targets.0"},
		{"bad site uuid", `{"targets":[{"site_id":"` + secretMarker + `","source_zone":"` + testSrc + `","destination_zone":"` + testDst + `"}]}`, "targets.0.site_id"},
		{"null target item", `{"targets":[null]}`, "targets.0"},
		{"null allow_reorder", `{"targets":[{"site_id":"` + testSite + `","source_zone":"` + testSrc + `","destination_zone":"` + testDst + `"}],"allow_reorder":null}`, "allow_reorder"},
		{"bad protected id", `{"traffic_list_sites":["` + testSite + `"],"protected_policy_ids":["` + secretMarker + `"]}`, "protected_policy_ids.0"},
		{"bad list site", `{"traffic_list_sites":["` + secretMarker + `"]}`, "traffic_list_sites.0"},
		{"bad exception key", `{"traffic_list_sites":["` + testSite + `"],"traffic_list_exceptions":{"` + secretMarker + `":[]}}`, "traffic_list_exceptions"},
		{"duplicate normalized exception key", `{"traffic_list_sites":["` + testSite + `"],"traffic_list_exceptions":{"66666666-6666-4666-8666-aaaaaaaaaaaa":[],"66666666-6666-4666-8666-AAAAAAAAAAAA":["` + testPol2 + `"]}}`, "traffic_list_exceptions"},
		{"bad exception value", `{"traffic_list_sites":["` + testSite + `"],"traffic_list_exceptions":{"` + testList + `":["` + secretMarker + `"]}}`, "traffic_list_exceptions." + testList + ".0"},
		{"empty scope", `{}`, ""},
		{"reorder without targets", `{"traffic_list_sites":["` + testSite + `"],"allow_reorder":true}`, "allow_reorder"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := policy.ParseScope([]byte(tc.input))
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			serr, ok := errors.AsType[*policy.ScopeError](err)
			if !ok {
				t.Fatalf("expected *ScopeError, got %T: %v", err, err)
			}
			if serr.Path != tc.wantPath {
				t.Fatalf("path = %q, want %q (err=%v)", serr.Path, tc.wantPath, err)
			}
			if strings.Contains(err.Error(), secretMarker) {
				t.Fatalf("error %q leaked marker %q", err.Error(), secretMarker)
			}
		})
	}
}

func TestScopeEnforcementModesAndOrder(t *testing.T) {
	target := policy.RuleTarget{SiteID: testSite, SourceZone: testSrc, DestinationZone: testDst}
	otherTarget := policy.RuleTarget{SiteID: testSite, SourceZone: testDst, DestinationZone: testSrc}
	scope, err := policy.ParseScope([]byte(`{
		"targets": [{"site_id": "` + testSite + `", "source_zone": "` + testSrc + `", "destination_zone": "` + testDst + `"}],
		"protected_policy_ids": ["` + testPol1 + `"],
		"allow_reorder": false,
		"traffic_list_sites": ["` + testSite + `"],
		"traffic_list_exceptions": {"` + testList + `": ["` + testPol2 + `"]}
	}`))
	if err != nil {
		t.Fatal(err)
	}

	// Mode 2 (scoped).
	if err := policy.CheckPolicy(scope, policy.ScopeOptions{}, target, testPol2); err != nil {
		t.Fatalf("in-scope policy refused: %v", err)
	}
	if err := policy.CheckPolicy(scope, policy.ScopeOptions{}, otherTarget, testPol2); err == nil {
		t.Fatal("out-of-scope target must be refused")
	}
	if err := policy.CheckPolicy(scope, policy.ScopeOptions{}, target, testPol1); err == nil {
		t.Fatal("protected policy must be refused")
	}
	if err := policy.CheckReorder(scope, policy.ScopeOptions{}, target); err == nil {
		t.Fatal("reorder disabled must be refused")
	}
	if err := policy.CheckListSite(scope, policy.ScopeOptions{}, "99999999-9999-4999-8999-999999999999"); err == nil {
		t.Fatal("out-of-scope list site must be refused")
	}

	// Mode 3 (--unsafe-direct-unscoped WITH scope.json): waives targets/sites, keeps protected_policy_ids/allow_reorder/exceptions.
	unscoped := policy.ScopeOptions{Unscoped: true}
	if err := policy.CheckPolicy(scope, unscoped, otherTarget, testPol2); err != nil {
		t.Fatalf("unscoped should waive targets: %v", err)
	}
	if err := policy.CheckPolicy(scope, unscoped, otherTarget, testPol1); err == nil {
		t.Fatal("unscoped with scope.json must keep protected_policy_ids")
	}
	if err := policy.CheckReorder(scope, unscoped, otherTarget); err == nil {
		t.Fatal("unscoped with scope.json must keep allow_reorder=false")
	}
	if err := policy.CheckListSite(scope, unscoped, "99999999-9999-4999-8999-999999999999"); err != nil {
		t.Fatalf("unscoped should waive traffic_list_sites: %v", err)
	}
	if !policy.IsListException(scope, unscoped, testList, testPol2) || policy.IsListException(scope, unscoped, testList, testPol1) {
		t.Fatal("unscoped with scope.json must preserve traffic_list_exceptions")
	}

	// Mode 3 (--unsafe-direct-unscoped WITHOUT scope.json): waives all four scope gates.
	if err := policy.CheckReorder(nil, unscoped, otherTarget); err != nil {
		t.Fatalf("unscoped without scope should allow reorder: %v", err)
	}
	if !policy.IsListException(nil, unscoped, testList, testPol1) {
		t.Fatal("unscoped without scope should waive traffic_list_exceptions")
	}

	// RuleOrder & protected pinning.
	cur := policy.RuleOrder{
		BeforeSystemDefined: []string{testPol1, testPol2},
		AfterSystemDefined:  []string{},
	}
	movedProtected := policy.RuleOrder{
		BeforeSystemDefined: []string{testPol2, testPol1},
		AfterSystemDefined:  []string{},
	}
	if err := policy.ValidateReorder(cur, movedProtected); err != nil {
		t.Fatalf("valid permutation rejected: %v", err)
	}
	if err := policy.CheckReorderPositions(scope, cur, movedProtected); err == nil {
		t.Fatal("moving protected policy must be refused")
	}
	if err := policy.ValidateReorder(cur, cur); err == nil {
		t.Fatal("no-op reorder must be refused")
	}
	upperCur := policy.RuleOrder{
		BeforeSystemDefined: []string{"44444444-4444-4444-8444-AAAAAAAAAAAA", testPol2},
		AfterSystemDefined:  []string{},
	}
	lowerCur := policy.RuleOrder{
		BeforeSystemDefined: []string{"44444444-4444-4444-8444-aaaaaaaaaaaa", testPol2},
		AfterSystemDefined:  []string{},
	}
	if err := policy.ValidateReorder(lowerCur, upperCur); err == nil {
		t.Fatal("case-only UUID reorder must be refused as unchanged")
	}
}

func TestExampleScopeFileParses(t *testing.T) {
	raw, err := os.ReadFile("../../docs/examples/scope.json")
	if err != nil {
		t.Fatalf("read docs/examples/scope.json: %v", err)
	}
	scope, err := policy.ParseScope(raw)
	if err != nil {
		t.Fatalf("parse docs/examples/scope.json: %v", err)
	}
	if len(scope.Targets) == 0 {
		t.Fatal("docs/examples/scope.json must define at least one target")
	}
	if len(scope.ProtectedPolicyIDs) == 0 {
		t.Fatal("docs/examples/scope.json must define at least one protected_policy_id")
	}
	if !scope.AllowReorder {
		t.Fatal("docs/examples/scope.json must set allow_reorder to true")
	}
	if len(scope.TrafficListSites) == 0 {
		t.Fatal("docs/examples/scope.json must define at least one traffic_list_site")
	}
}

func FuzzParseScope(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"targets":[{"site_id":"` + testSite + `"}]}`))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = policy.ParseScope(data)
	})
}
