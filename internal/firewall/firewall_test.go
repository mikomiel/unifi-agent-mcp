package firewall_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	testSite    = "00000000-0000-4000-8000-000000000001"
	testOtherSt = "00000000-0000-4000-8000-000000000002"
	testSrcZone = "00000000-0000-4000-8000-000000000010"
	testDstZone = "00000000-0000-4000-8000-000000000011"
	testOthZone = "00000000-0000-4000-8000-000000000012"
	testPol1    = "00000000-0000-4000-8000-000000000101"
	testPol2    = "00000000-0000-4000-8000-000000000102"
	testPolNew  = "00000000-0000-4000-8000-000000000109"
	testList1   = "00000000-0000-4000-8000-000000000201"
	testListNew = "00000000-0000-4000-8000-000000000209"
	testReq1    = "00000000-0000-4000-8000-000000000301"
	testReq2    = "00000000-0000-4000-8000-000000000302"
)

type writeCall struct {
	method string
	path   string
}

type fakeAPI struct {
	policies           map[string]map[string]any
	lists              map[string]map[string]any
	order              policy.RuleOrder
	writes             []writeCall
	ignoreWrite        bool
	lostWriteErr       error
	readbackReportFlow *bool
	scanIncomplete     bool
}

func newFakeAPI() *fakeAPI {
	return &fakeAPI{
		policies: map[string]map[string]any{
			testPol1: sampleRule(testPol1, "Rule One", "USER_DEFINED", 10000),
			testPol2: sampleRule(testPol2, "Rule Two", "USER_DEFINED", 10001),
		},
		lists: map[string]map[string]any{
			testList1: {
				"id":    testList1,
				"name":  "Hosts",
				"type":  "IPV4_ADDRESSES",
				"items": []any{map[string]any{"type": "IP_ADDRESS", "value": "192.0.2.10"}},
			},
		},
		order: policy.RuleOrder{
			BeforeSystemDefined: []string{},
			AfterSystemDefined:  []string{testPol1, testPol2},
		},
	}
}

func sampleRule(id, name, origin string, index int64) map[string]any {
	return map[string]any{
		"id":              id,
		"name":            name,
		"enabled":         true,
		"index":           index,
		"metadata":        map[string]any{"origin": origin, "configurable": true},
		"action":          map[string]any{"type": "ALLOW", "allowReturnTraffic": true},
		"source":          map[string]any{"zoneId": testSrcZone},
		"destination":     map[string]any{"zoneId": testDstZone},
		"ipProtocolScope": map[string]any{"ipVersion": "IPV4"},
		"loggingEnabled":  false,
		"description":     "initial",
	}
}

func sampleRuleBody(name string) map[string]any {
	return map[string]any{
		"action":          map[string]any{"allowReturnTraffic": true, "type": "ALLOW"},
		"destination":     map[string]any{"zoneId": testDstZone},
		"ipProtocolScope": map[string]any{"ipVersion": "IPV4"},
		"loggingEnabled":  false,
		"name":            name,
		"source":          map[string]any{"zoneId": testSrcZone},
	}
}

func cloneMap(src map[string]any) map[string]any {
	raw, err := json.Marshal(src)
	if err != nil {
		panic(err)
	}
	out, err := policy.DecodeStrictObject(raw)
	if err != nil {
		panic(err)
	}
	return out
}

func (f *fakeAPI) Get(ctx context.Context, path string, query url.Values) (map[string]any, error) {
	return f.Request(ctx, http.MethodGet, path, query, nil)
}

func (f *fakeAPI) Request(_ context.Context, method, path string, _ url.Values, body any) (map[string]any, error) {
	polPrefix := "/v1/sites/" + testSite + "/firewall/policies"
	listPrefix := "/v1/sites/" + testSite + "/traffic-matching-lists"

	if method == http.MethodGet {
		switch {
		case path == polPrefix+"/ordering":
			before := make([]any, len(f.order.BeforeSystemDefined))
			for i, id := range f.order.BeforeSystemDefined {
				before[i] = id
			}
			after := make([]any, len(f.order.AfterSystemDefined))
			for i, id := range f.order.AfterSystemDefined {
				after[i] = id
			}
			return map[string]any{
				"orderedFirewallPolicyIds": map[string]any{
					"beforeSystemDefined": before,
					"afterSystemDefined":  after,
				},
			}, nil
		case path == polPrefix:
			if f.scanIncomplete {
				return map[string]any{"data": []any{}}, nil
			}
			items := make([]any, 0, len(f.policies))
			for _, p := range f.policies {
				items = append(items, cloneMap(p))
			}
			return map[string]any{"data": items, "totalCount": int64(len(items)), "offset": int64(0), "limit": int64(200)}, nil
		case strings.HasPrefix(path, polPrefix+"/"):
			id := strings.TrimPrefix(path, polPrefix+"/")
			p, ok := f.policies[id]
			if !ok {
				return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, Detail: "not found", HTTPStatus: http.StatusNotFound}
			}
			cp := cloneMap(p)
			if f.readbackReportFlow != nil && len(f.writes) > 0 {
				cp["reportFlowEnabled"] = *f.readbackReportFlow
			}
			return cp, nil
		case strings.HasPrefix(path, listPrefix+"/"):
			id := strings.TrimPrefix(path, listPrefix+"/")
			l, ok := f.lists[id]
			if !ok {
				return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, Detail: "not found", HTTPStatus: http.StatusNotFound}
			}
			return cloneMap(l), nil
		default:
			return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, Detail: "not found", HTTPStatus: http.StatusNotFound}
		}
	}

	f.writes = append(f.writes, writeCall{method: method, path: path})
	if f.ignoreWrite {
		if f.lostWriteErr != nil {
			return nil, f.lostWriteErr
		}
		return map[string]any{"id": testPolNew}, nil
	}

	var resp map[string]any
	switch {
	case method == http.MethodPost && path == polPrefix:
		rec := cloneMap(body.(map[string]any))
		rec["id"] = testPolNew
		rec["index"] = int64(10002)
		rec["metadata"] = map[string]any{"origin": "USER_DEFINED", "configurable": true}
		f.policies[testPolNew] = rec
		f.order.AfterSystemDefined = append(f.order.AfterSystemDefined, testPolNew)
		resp = cloneMap(rec)
	case method == http.MethodPut && path == polPrefix+"/ordering":
		ord := body.(map[string]any)["orderedFirewallPolicyIds"].(map[string]any)
		f.order = policy.RuleOrder{
			BeforeSystemDefined: toStrings(ord["beforeSystemDefined"]),
			AfterSystemDefined:  toStrings(ord["afterSystemDefined"]),
		}
		resp = map[string]any{"orderedFirewallPolicyIds": ord}
	case method == http.MethodPut && strings.HasPrefix(path, polPrefix+"/"):
		id := strings.TrimPrefix(path, polPrefix+"/")
		rec := cloneMap(body.(map[string]any))
		rec["id"] = id
		rec["index"] = f.policies[id]["index"]
		rec["metadata"] = f.policies[id]["metadata"]
		f.policies[id] = rec
		resp = cloneMap(rec)
	case method == http.MethodDelete && strings.HasPrefix(path, polPrefix+"/"):
		id := strings.TrimPrefix(path, polPrefix+"/")
		delete(f.policies, id)
		f.order = f.order.Without(id)
		resp = map[string]any{}
	case method == http.MethodPost && path == listPrefix:
		rec := cloneMap(body.(map[string]any))
		rec["id"] = testListNew
		f.lists[testListNew] = rec
		resp = cloneMap(rec)
	case method == http.MethodPut && strings.HasPrefix(path, listPrefix+"/"):
		id := strings.TrimPrefix(path, listPrefix+"/")
		rec := cloneMap(body.(map[string]any))
		rec["id"] = id
		f.lists[id] = rec
		resp = cloneMap(rec)
	case method == http.MethodDelete && strings.HasPrefix(path, listPrefix+"/"):
		id := strings.TrimPrefix(path, listPrefix+"/")
		delete(f.lists, id)
		resp = map[string]any{}
	default:
		return nil, &unifi.APIError{Code: unifi.CodeAPIUnsupported, Detail: "unsupported", HTTPStatus: http.StatusNotFound}
	}
	if f.lostWriteErr != nil {
		return nil, f.lostWriteErr
	}
	return resp, nil
}

func toStrings(raw any) []string {
	items := raw.([]any)
	out := make([]string, len(items))
	for i, v := range items {
		out[i] = v.(string)
	}
	return out
}

func testScope(allowReorder bool, protected []string) *policy.PolicyScope {
	prot := make(map[string]struct{}, len(protected))
	for _, id := range protected {
		prot[id] = struct{}{}
	}
	return &policy.PolicyScope{
		Targets: []policy.RuleTarget{
			{SiteID: testSite, SourceZone: testSrcZone, DestinationZone: testDstZone},
		},
		ProtectedPolicyIDs:    prot,
		AllowReorder:          allowReorder,
		TrafficListSites:      []string{testSite},
		TrafficListExceptions: map[string]map[string]struct{}{},
	}
}

type fakeBroker struct {
	ready       []string
	recoverIDs  []string
	claims      map[string]map[string]any
	recoveries  map[string]*policy.Proposal
	reported    map[string]map[string]any
	workErr     error
	claimErr    error
	recoveryErr error
	reportErr   error
	workFn      func(ctx context.Context) ([]string, []string, error)
}

func (b *fakeBroker) Work(ctx context.Context) ([]string, []string, error) {
	if b.workFn != nil {
		return b.workFn(ctx)
	}
	return b.ready, b.recoverIDs, b.workErr
}

func (b *fakeBroker) Claim(_ context.Context, requestID string) (map[string]any, error) {
	if b.claimErr != nil {
		return nil, b.claimErr
	}
	c, ok := b.claims[requestID]
	if !ok {
		return nil, unifi.NewError(unifi.CodeBrokerRefused, "missing claim")
	}
	return c, nil
}

func (b *fakeBroker) Recovery(_ context.Context, requestID string) (*policy.Proposal, error) {
	if b.recoveryErr != nil {
		return nil, b.recoveryErr
	}
	p, ok := b.recoveries[requestID]
	if !ok {
		return nil, unifi.NewError(unifi.CodeBrokerRefused, "missing recovery")
	}
	return p, nil
}

func (b *fakeBroker) Report(_ context.Context, requestID string, outcome map[string]any) error {
	if b.reportErr != nil {
		return b.reportErr
	}
	if b.reported == nil {
		b.reported = make(map[string]map[string]any)
	}
	b.reported[requestID] = outcome
	return nil
}

func generateKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return pub, priv
}

func signClaim(t *testing.T, priv ed25519.PrivateKey, identity, reqID string, p *policy.Proposal, issuedAt, expiresAt int64) map[string]any {
	t.Helper()
	propMap := p.ToMap()
	digest, err := policy.ProposalDigest(propMap)
	if err != nil {
		t.Fatalf("ProposalDigest: %v", err)
	}
	grant := map[string]any{
		"schema":          "unifi-firewall-approval.v1",
		"request_id":      reqID,
		"proposal_digest": digest,
		"executor":        identity,
		"issued_at":       issuedAt,
		"expires_at":      expiresAt,
	}
	canon, err := policy.CanonicalJSON(grant)
	if err != nil {
		t.Fatalf("CanonicalJSON(grant): %v", err)
	}
	sig := ed25519.Sign(priv, canon)
	return map[string]any{
		"grant":     grant,
		"signature": base64.RawURLEncoding.EncodeToString(sig),
		"proposal":  propMap,
	}
}

func parseJSONLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		obj, err := policy.DecodeStrictObject([]byte(line))
		if err != nil {
			t.Fatalf("invalid JSON line %q: %v", line, err)
		}
		out = append(out, obj)
	}
	return out
}

func TestExecuteAllSevenOps(t *testing.T) {
	ctx := context.Background()
	nowTime := time.Unix(1_700_000_000, 0).UTC()
	nowFn := func() time.Time { return nowTime }
	expires := nowTime.Unix() + 60
	rt := true

	tests := []struct {
		name      string
		build     func(c *firewall.Controller) (*policy.Proposal, error)
		setup     func(api *fakeAPI)
		wantWrite writeCall
		wantKey   string
		wantID    string
	}{
		{
			name: "create policy with omitted reportFlowEnabled default true",
			build: func(c *firewall.Controller) (*policy.Proposal, error) {
				return c.CreatePreview(ctx, testSite, sampleRuleBody("Created"), "create disabled rule")
			},
			setup:     func(api *fakeAPI) { api.readbackReportFlow = &rt },
			wantWrite: writeCall{http.MethodPost, "/v1/sites/" + testSite + "/firewall/policies"},
			wantKey:   "observed_policy_id",
			wantID:    testPolNew,
		},
		{
			name: "update policy",
			build: func(c *firewall.Controller) (*policy.Proposal, error) {
				return c.ChangePreview(ctx, testSite, testPol1, "update description", map[string]any{"description": "updated"})
			},
			wantWrite: writeCall{http.MethodPut, "/v1/sites/" + testSite + "/firewall/policies/" + testPol1},
			wantKey:   "observed_policy_id",
			wantID:    testPol1,
		},
		{
			name: "delete policy",
			build: func(c *firewall.Controller) (*policy.Proposal, error) {
				return c.ChangePreview(ctx, testSite, testPol2, "delete rule", nil)
			},
			wantWrite: writeCall{http.MethodDelete, "/v1/sites/" + testSite + "/firewall/policies/" + testPol2},
			wantKey:   "observed_policy_id",
			wantID:    testPol2,
		},
		{
			name: "reorder policies",
			build: func(c *firewall.Controller) (*policy.Proposal, error) {
				return c.ReorderPreview(ctx, testSite, testSrcZone, testDstZone, policy.RuleOrder{
					BeforeSystemDefined: []string{},
					AfterSystemDefined:  []string{testPol2, testPol1},
				}, "swap order")
			},
			wantWrite: writeCall{http.MethodPut, "/v1/sites/" + testSite + "/firewall/policies/ordering"},
		},
		{
			name: "traffic list create",
			build: func(c *firewall.Controller) (*policy.Proposal, error) {
				return c.ListCreatePreview(ctx, testSite, map[string]any{
					"name":  "Ports",
					"type":  "PORTS",
					"items": []any{map[string]any{"type": "PORT_NUMBER", "value": int64(443)}},
				}, "create list")
			},
			wantWrite: writeCall{http.MethodPost, "/v1/sites/" + testSite + "/traffic-matching-lists"},
			wantKey:   "observed_list_id",
			wantID:    testListNew,
		},
		{
			name: "traffic list update",
			build: func(c *firewall.Controller) (*policy.Proposal, error) {
				return c.ListUpdatePreview(ctx, testSite, testList1, map[string]any{
					"name":  "Hosts v2",
					"type":  "IPV4_ADDRESSES",
					"items": []any{map[string]any{"type": "IP_ADDRESS", "value": "192.0.2.20"}},
				}, "update list")
			},
			wantWrite: writeCall{http.MethodPut, "/v1/sites/" + testSite + "/traffic-matching-lists/" + testList1},
			wantKey:   "observed_list_id",
			wantID:    testList1,
		},
		{
			name: "traffic list delete",
			build: func(c *firewall.Controller) (*policy.Proposal, error) {
				return c.ListDeletePreview(ctx, testSite, testList1, "delete list")
			},
			wantWrite: writeCall{http.MethodDelete, "/v1/sites/" + testSite + "/traffic-matching-lists/" + testList1},
			wantKey:   "observed_list_id",
			wantID:    testList1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := newFakeAPI()
			if tc.setup != nil {
				tc.setup(api)
			}
			ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
			prop, err := tc.build(ctrl)
			if err != nil {
				t.Fatalf("preview failed: %v", err)
			}
			out := firewall.Execute(ctx, ctrl, prop, expires, nowFn)
			if out.State != "succeeded" || out.Code != unifi.CodeVerified {
				t.Fatalf("outcome = %+v, want succeeded/%s", out, unifi.CodeVerified)
			}
			if len(api.writes) != 1 || api.writes[0] != tc.wantWrite {
				t.Fatalf("writes = %+v, want [%+v]", api.writes, tc.wantWrite)
			}
			mapped := out.ToMap(prop)
			if tc.wantKey == "" {
				if _, ok := mapped["observed_policy_id"]; ok {
					t.Fatalf("reorder leaked observed_policy_id: %+v", mapped)
				}
				if _, ok := mapped["observed_list_id"]; ok {
					t.Fatalf("reorder leaked observed_list_id: %+v", mapped)
				}
			} else {
				if got, ok := mapped[tc.wantKey].(string); !ok || got != tc.wantID {
					t.Fatalf("%s = %v, want %q", tc.wantKey, mapped[tc.wantKey], tc.wantID)
				}
				other := "observed_list_id"
				if tc.wantKey == "observed_list_id" {
					other = "observed_policy_id"
				}
				if _, ok := mapped[other]; ok {
					t.Fatalf("outcome leaked mutual-exclusion key %s: %+v", other, mapped)
				}
			}
		})
	}
}

func TestExecuteReadBackReportFlowFalse(t *testing.T) {
	ctx := context.Background()
	api := newFakeAPI()
	rf := false
	ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
	prop, err := ctrl.ChangePreview(ctx, testSite, testPol1, "update", map[string]any{"description": "new"})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	// Inject unapproved reportFlowEnabled=false on read-back after preview.
	api.readbackReportFlow = &rf
	now := time.Unix(1_700_000_000, 0).UTC()
	out := firewall.Execute(ctx, ctrl, prop, now.Unix()+60, func() time.Time { return now })
	if out.State != "uncertain" || out.Code != unifi.CodeReadbackUnverified {
		t.Fatalf("outcome = %+v, want uncertain/%s", out, unifi.CodeReadbackUnverified)
	}
}

func TestExecuteRefusalsAndHardBlocks(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	nowFn := func() time.Time { return now }

	t.Run("drift policy changed", func(t *testing.T) {
		api := newFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.ChangePreview(ctx, testSite, testPol1, "update", map[string]any{"description": "new"})
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		api.policies[testPol1]["description"] = "drifted"
		out := firewall.Execute(ctx, ctrl, prop, now.Unix()+60, nowFn)
		if out.State != "refused" || out.Code != unifi.CodePolicyChanged || len(api.writes) != 0 {
			t.Fatalf("outcome=%+v writes=%v, want refused/%s and 0 writes", out, api.writes, unifi.CodePolicyChanged)
		}
	})

	t.Run("expired grant", func(t *testing.T) {
		api := newFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.ChangePreview(ctx, testSite, testPol1, "update", map[string]any{"description": "new"})
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		out := firewall.Execute(ctx, ctrl, prop, now.Unix(), nowFn)
		if out.State != "refused" || out.Code != unifi.CodeGrantExpired || len(api.writes) != 0 {
			t.Fatalf("outcome=%+v writes=%v, want refused/%s and 0 writes", out, api.writes, unifi.CodeGrantExpired)
		}
	})

	t.Run("scan incomplete blocks list delete", func(t *testing.T) {
		api := newFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.ListDeletePreview(ctx, testSite, testList1, "delete list")
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		api.scanIncomplete = true
		out := firewall.Execute(ctx, ctrl, prop, now.Unix()+60, nowFn)
		if out.State != "refused" || out.Code != unifi.CodeScanIncomplete || len(api.writes) != 0 {
			t.Fatalf("outcome=%+v writes=%v, want refused/%s and 0 writes", out, api.writes, unifi.CodeScanIncomplete)
		}
	})

	t.Run("referenced list delete refused", func(t *testing.T) {
		api := newFakeAPI()
		api.policies[testPol1]["destination"] = map[string]any{
			"zoneId":                testDstZone,
			"trafficMatchingListId": testList1,
		}
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		_, err := ctrl.ListDeletePreview(ctx, testSite, testList1, "delete referenced")
		if unifi.CodeOf(err) != unifi.CodeTrafficListReferenced {
			t.Fatalf("err = %v, want %s", err, unifi.CodeTrafficListReferenced)
		}
	})

	for _, tc := range []struct {
		name   string
		origin string
		index  int64
	}{
		{"system defined policy", "SYSTEM_DEFINED", 10000},
		{"default index policy", "USER_DEFINED", firewall.DefaultRuleIndex},
	} {
		t.Run("hard block "+tc.name+" mode 2 and unscoped mode 3", func(t *testing.T) {
			api := newFakeAPI()
			api.policies[testPol1] = sampleRule(testPol1, "Protected", tc.origin, tc.index)
			for _, tcMode := range []struct {
				name  string
				scope *policy.PolicyScope
				opts  policy.ScopeOptions
			}{
				{"mode2", testScope(true, nil), policy.ScopeOptions{}},
				{"mode3_unscoped", nil, policy.ScopeOptions{Unscoped: true}},
			} {
				ctrl := firewall.NewController(api, tcMode.scope, tcMode.opts)
				_, err := ctrl.ChangePreview(ctx, testSite, testPol1, "mutate protected", nil)
				if unifi.CodeOf(err) != unifi.CodeTargetRefused {
					t.Fatalf("%s: ChangePreview err = %v, want %s", tcMode.name, err, unifi.CodeTargetRefused)
				}
			}
			// List referenced by system/default-index rule is also hard-blocked even unscoped.
			api.policies[testPol1]["destination"] = map[string]any{
				"zoneId":                testDstZone,
				"trafficMatchingListId": testList1,
			}
			ctrl := firewall.NewController(api, nil, policy.ScopeOptions{Unscoped: true})
			_, err := ctrl.ListUpdatePreview(ctx, testSite, testList1, map[string]any{
				"name":  "Hosts v2",
				"type":  "IPV4_ADDRESSES",
				"items": []any{map[string]any{"type": "IP_ADDRESS", "value": "192.0.2.20"}},
			}, "update referenced")
			if unifi.CodeOf(err) != unifi.CodeTrafficListReferenced {
				t.Fatalf("list update err = %v, want %s", err, unifi.CodeTrafficListReferenced)
			}
		})
	}

	t.Run("readBackList handles non-string uncomparable fields without panic", func(t *testing.T) {
		api := newFakeAPI()
		api.lists[testList1]["name"] = []any{"bad"}
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := policy.ParseProposal(map[string]any{
			"operation": "traffic_list_update",
			"site_id":   testSite,
			"list_id":   testList1,
			"before":    map[string]any{"id": testList1, "name": "Hosts", "type": "IPV4_ADDRESSES", "items": []any{}},
			"after":     map[string]any{"name": []any{"bad"}, "type": "IPV4_ADDRESSES", "items": []any{}},
			"reason":    "malformed proposal",
		})
		if err != nil {
			t.Fatalf("ParseProposal: %v", err)
		}
		ok, err := ctrl.ReadBack(ctx, prop, testList1)
		if ok || unifi.CodeOf(err) != unifi.CodeRuleUnsupported {
			t.Fatalf("ReadBack = (%v, %v), want (false, %s)", ok, err, unifi.CodeRuleUnsupported)
		}
	})
}

func TestReconcileReadOnly(t *testing.T) {
	ctx := context.Background()
	api := newFakeAPI()
	ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
	prop, err := ctrl.ChangePreview(ctx, testSite, testPol2, "delete rule", nil)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	// Not yet deleted -> uncertain, zero writes.
	out := firewall.Reconcile(ctx, ctrl, prop)
	if out.State != "uncertain" || out.Code != unifi.CodeReadbackUnverified || len(api.writes) != 0 {
		t.Fatalf("outcome=%+v writes=%v, want uncertain and 0 writes", out, api.writes)
	}
	// Deleted externally -> succeeded, zero writes.
	delete(api.policies, testPol2)
	api.order = api.order.Without(testPol2)
	out = firewall.Reconcile(ctx, ctrl, prop)
	if out.State != "succeeded" || out.Code != unifi.CodeVerified || len(api.writes) != 0 {
		t.Fatalf("outcome=%+v writes=%v, want succeeded and 0 writes", out, api.writes)
	}
}

func TestExecuteDirectMode3(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0).UTC()
	nowFn := func() time.Time { return now }

	t.Run("scoped allowed emits audit JSON", func(t *testing.T) {
		api := newFakeAPI()
		var stderr bytes.Buffer
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.ChangePreview(ctx, testSite, testPol1, "direct update", map[string]any{"description": "d1"})
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		out := firewall.ExecuteDirect(ctx, ctrl, prop, &stderr, nowFn)
		if out.State != "succeeded" || out.Unscoped || out.ObservedPolicyID != testPol1 {
			t.Fatalf("unexpected direct outcome: %+v", out)
		}
		lines := parseJSONLines(t, &stderr)
		if len(lines) != 1 || lines[0]["event"] != "unifi.direct.outcome" || lines[0]["level"] != "info" || lines[0]["unscoped"] != false {
			t.Fatalf("unexpected audit lines: %+v", lines)
		}
	})

	t.Run("scoped out of scope refused", func(t *testing.T) {
		api := newFakeAPI()
		var stderr bytes.Buffer
		emptyScope := &policy.PolicyScope{
			Targets:               []policy.RuleTarget{{SiteID: testOtherSt, SourceZone: testOthZone, DestinationZone: testDstZone}},
			ProtectedPolicyIDs:    map[string]struct{}{},
			TrafficListSites:      []string{},
			TrafficListExceptions: map[string]map[string]struct{}{},
		}
		ctrl := firewall.NewController(api, emptyScope, policy.ScopeOptions{})
		prop, err := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{}).ChangePreview(ctx, testSite, testPol1, "blocked", map[string]any{"description": "d1"})
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		out := firewall.ExecuteDirect(ctx, ctrl, prop, &stderr, nowFn)
		if out.State != "refused" || out.Code != unifi.CodeTargetRefused || len(api.writes) != 0 {
			t.Fatalf("outcome=%+v writes=%v, want refused", out, api.writes)
		}
	})

	t.Run("unscoped without scope succeeds", func(t *testing.T) {
		api := newFakeAPI()
		var stderr bytes.Buffer
		ctrl := firewall.NewController(api, nil, policy.ScopeOptions{Unscoped: true})
		prop, err := ctrl.ChangePreview(ctx, testSite, testPol1, "unscoped update", map[string]any{"description": "d2"})
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		out := firewall.ExecuteDirect(ctx, ctrl, prop, &stderr, nowFn)
		if out.State != "succeeded" || !out.Unscoped {
			t.Fatalf("outcome = %+v, want succeeded unscoped=true", out)
		}
	})

	t.Run("unscoped with scope keeps protected_policy_ids and allow_reorder", func(t *testing.T) {
		api := newFakeAPI()
		var stderr bytes.Buffer
		scope := testScope(false, []string{testPol1})
		ctrl := firewall.NewController(api, scope, policy.ScopeOptions{Unscoped: true})
		baseCtrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		polProp, err := baseCtrl.ChangePreview(ctx, testSite, testPol1, "protected", map[string]any{"description": "no"})
		if err != nil {
			t.Fatalf("pol preview: %v", err)
		}
		if out := firewall.ExecuteDirect(ctx, ctrl, polProp, &stderr, nowFn); out.State != "refused" || out.Code != unifi.CodeTargetRefused {
			t.Fatalf("protected policy outcome = %+v, want refused", out)
		}
		reProp, err := baseCtrl.ReorderPreview(ctx, testSite, testSrcZone, testDstZone, policy.RuleOrder{
			BeforeSystemDefined: []string{},
			AfterSystemDefined:  []string{testPol2, testPol1},
		}, "reorder blocked")
		if err != nil {
			t.Fatalf("reorder preview: %v", err)
		}
		if out := firewall.ExecuteDirect(ctx, ctrl, reProp, &stderr, nowFn); out.State != "refused" || out.Code != unifi.CodeTargetRefused {
			t.Fatalf("reorder outcome = %+v, want refused", out)
		}
		if len(api.writes) != 0 {
			t.Fatalf("expected 0 writes, got %v", api.writes)
		}
	})

	t.Run("lost write response reconciles via single readback without replay", func(t *testing.T) {
		api := newFakeAPI()
		api.lostWriteErr = unifi.NewError(unifi.CodeUpstreamUnavailable, "connection reset")
		var stderr bytes.Buffer
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.ChangePreview(ctx, testSite, testPol1, "lost response", map[string]any{"description": "applied"})
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		out := firewall.ExecuteDirect(ctx, ctrl, prop, &stderr, nowFn)
		if out.State != "succeeded" || out.Code != unifi.CodeVerified || len(api.writes) != 1 {
			t.Fatalf("outcome=%+v writes=%v, want succeeded and 1 write", out, api.writes)
		}
	})

	t.Run("incomplete scan refused with warning audit record", func(t *testing.T) {
		api := newFakeAPI()
		var stderr bytes.Buffer
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.ListDeletePreview(ctx, testSite, testList1, "scan fail")
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		api.scanIncomplete = true
		out := firewall.ExecuteDirect(ctx, ctrl, prop, &stderr, nowFn)
		if out.State != "refused" || out.Code != unifi.CodeScanIncomplete {
			t.Fatalf("outcome = %+v, want refused/%s", out, unifi.CodeScanIncomplete)
		}
		lines := parseJSONLines(t, &stderr)
		if len(lines) != 1 || lines[0]["level"] != "warning" || lines[0]["code"] != unifi.CodeScanIncomplete {
			t.Fatalf("unexpected audit lines: %+v", lines)
		}
	})
}

func TestRunReadyExitCodes(t *testing.T) {
	ctx := context.Background()
	pub, priv := generateKeypair(t)
	now := time.Unix(1_700_000_000, 0).UTC()
	nowFn := func() time.Time { return now }
	const identity = "exec-test"

	t.Run("empty queue returns 0", func(t *testing.T) {
		api := newFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		var stderr bytes.Buffer
		code, err := firewall.RunReady(ctx, &fakeBroker{}, ctrl, identity, pub, &stderr, nowFn)
		if err != nil || code != 0 {
			t.Fatalf("RunReady = (%d, %v), want (0, nil)", code, err)
		}
	})

	t.Run("succeeded and refused return 0", func(t *testing.T) {
		api := newFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		pOK, err := ctrl.ChangePreview(ctx, testSite, testPol1, "ok", map[string]any{"description": "ok"})
		if err != nil {
			t.Fatalf("preview ok: %v", err)
		}
		pDrift, err := ctrl.ChangePreview(ctx, testSite, testPol2, "drift", map[string]any{"description": "drift"})
		if err != nil {
			t.Fatalf("preview drift: %v", err)
		}
		api.policies[testPol2]["description"] = "changed"
		brk := &fakeBroker{
			ready: []string{testReq1, testReq2},
			claims: map[string]map[string]any{
				testReq1: signClaim(t, priv, identity, testReq1, pOK, now.Unix()-5, now.Unix()+60),
				testReq2: signClaim(t, priv, identity, testReq2, pDrift, now.Unix()-5, now.Unix()+60),
			},
		}
		var stderr bytes.Buffer
		code, err := firewall.RunReady(ctx, brk, ctrl, identity, pub, &stderr, nowFn)
		if err != nil || code != 0 {
			t.Fatalf("RunReady = (%d, %v), want (0, nil)", code, err)
		}
		if brk.reported[testReq1]["state"] != "succeeded" || brk.reported[testReq2]["state"] != "refused" {
			t.Fatalf("reported = %+v", brk.reported)
		}
	})

	t.Run("uncertain execute finishes remaining queue and returns 1", func(t *testing.T) {
		api := newFakeAPI()
		rf := false
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		pUnc, err := ctrl.ChangePreview(ctx, testSite, testPol1, "unc", map[string]any{"description": "unc"})
		if err != nil {
			t.Fatalf("preview unc: %v", err)
		}
		pOK, err := ctrl.ListCreatePreview(ctx, testSite, map[string]any{
			"name": "Ports", "type": "PORTS", "items": []any{map[string]any{"type": "PORT_NUMBER", "value": int64(443)}},
		}, "ok")
		if err != nil {
			t.Fatalf("preview ok: %v", err)
		}
		api.readbackReportFlow = &rf
		brk := &fakeBroker{
			ready: []string{testReq1, testReq2},
			claims: map[string]map[string]any{
				testReq1: signClaim(t, priv, identity, testReq1, pUnc, now.Unix()-5, now.Unix()+60),
				testReq2: signClaim(t, priv, identity, testReq2, pOK, now.Unix()-5, now.Unix()+60),
			},
		}
		var stderr bytes.Buffer
		code, err := firewall.RunReady(ctx, brk, ctrl, identity, pub, &stderr, nowFn)
		if err != nil || code != 1 {
			t.Fatalf("RunReady = (%d, %v), want (1, nil)", code, err)
		}
		if len(brk.reported) != 2 || brk.reported[testReq1]["state"] != "uncertain" || brk.reported[testReq2]["state"] != "succeeded" {
			t.Fatalf("reported = %+v", brk.reported)
		}
	})

	t.Run("uncertain reconcile returns 1", func(t *testing.T) {
		api := newFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.ChangePreview(ctx, testSite, testPol2, "del", nil)
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		brk := &fakeBroker{
			recoverIDs: []string{testReq2},
			recoveries: map[string]*policy.Proposal{testReq2: prop},
		}
		var stderr bytes.Buffer
		code, err := firewall.RunReady(ctx, brk, ctrl, identity, pub, &stderr, nowFn)
		if err != nil || code != 1 || brk.reported[testReq2]["state"] != "uncertain" {
			t.Fatalf("RunReady=(%d,%v) reported=%+v", code, err, brk.reported)
		}
	})

	t.Run("broker unreachable returns 1 and error", func(t *testing.T) {
		api := newFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		wantErr := &unifi.APIError{Code: unifi.CodeBrokerUnavailable, Detail: "down", HTTPStatus: 503}
		var stderr bytes.Buffer
		code, err := firewall.RunReady(ctx, &fakeBroker{workErr: wantErr}, ctrl, identity, pub, &stderr, nowFn)
		if code != 1 || !errors.Is(err, wantErr) {
			t.Fatalf("RunReady = (%d, %v), want (1, %v)", code, err, wantErr)
		}
	})

	t.Run("bad claim still processes second item and returns 1", func(t *testing.T) {
		api := newFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		pOK, err := ctrl.ChangePreview(ctx, testSite, testPol1, "ok", map[string]any{"description": "ok"})
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		badClaim := signClaim(t, priv, identity, testReq1, pOK, now.Unix()-5, now.Unix()+60)
		badClaim["signature"] = "invalid"
		brk := &fakeBroker{
			ready: []string{testReq1, testReq2},
			claims: map[string]map[string]any{
				testReq1: badClaim,
				testReq2: signClaim(t, priv, identity, testReq2, pOK, now.Unix()-5, now.Unix()+60),
			},
		}
		var stderr bytes.Buffer
		code, err := firewall.RunReady(ctx, brk, ctrl, identity, pub, &stderr, nowFn)
		if err != nil || code != 1 {
			t.Fatalf("RunReady = (%d, %v), want (1, nil)", code, err)
		}
		if brk.reported[testReq2]["state"] != "succeeded" {
			t.Fatalf("expected second request processed, reported=%+v", brk.reported)
		}
	})
}

func TestServeObservabilityAndFatal(t *testing.T) {
	pub, _ := generateKeypair(t)
	api := newFakeAPI()
	ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})

	t.Run("transitions, throttle, numeric http_status, recovery, cancel during work", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		cur := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
		offsets := []time.Duration{0, 10 * time.Second, 55 * time.Second, time.Second, time.Second, time.Second}
		pass := 0
		brk := &fakeBroker{
			workFn: func(_ context.Context) ([]string, []string, error) {
				pass++
				switch pass {
				case 1, 2, 3:
					return nil, nil, &unifi.APIError{Code: unifi.CodeBrokerUnavailable, Detail: "forbidden", HTTPStatus: http.StatusForbidden}
				case 4:
					return nil, nil, &unifi.APIError{Code: unifi.CodeBrokerUnavailable, Detail: "missing", HTTPStatus: http.StatusNotFound}
				case 5:
					return nil, nil, nil
				default:
					cancel()
					return nil, nil, &unifi.APIError{Code: unifi.CodeBrokerUnavailable, Detail: "canceled", HTTPStatus: 0}
				}
			},
		}
		var stderr bytes.Buffer
		var notifies []string
		waitCalls := 0
		err := firewall.Serve(ctx, firewall.ServeConfig{
			Broker:         brk,
			Controller:     ctrl,
			Identity:       "exec-test",
			PublicKey:      pub,
			Interval:       time.Second,
			RepeatInterval: 60 * time.Second,
			Stderr:         &stderr,
			Now:            func() time.Time { return cur },
			Notify: func(state string) bool {
				notifies = append(notifies, state)
				return true
			},
			Wait: func(_ context.Context, _ time.Duration) bool {
				waitCalls++
				if waitCalls < len(offsets) {
					cur = cur.Add(offsets[waitCalls])
				}
				return true
			},
		})
		if err != nil {
			t.Fatalf("Serve returned unexpected error: %v", err)
		}
		lines := parseJSONLines(t, &stderr)
		var brokerStates, errStatuses []any
		for _, rec := range lines {
			switch rec["event"] {
			case "unifi.executor.broker":
				brokerStates = append(brokerStates, maps.Clone(rec))
			case "unifi.executor.error":
				errStatuses = append(errStatuses, rec["http_status"])
			}
		}
		if len(brokerStates) != 2 {
			t.Fatalf("broker state transitions = %+v, want exactly 2 (unreachable, reachable)", brokerStates)
		}
		if b0 := brokerStates[0].(map[string]any); b0["state"] != "unreachable" || b0["http_status"] != int64(403) {
			t.Fatalf("first broker state = %+v, want unreachable/403", b0)
		}
		if b1 := brokerStates[1].(map[string]any); b1["state"] != "reachable" {
			t.Fatalf("second broker state = %+v, want reachable", b1)
		}
		// Pass 1 (403), pass 2 throttled, pass 3 (>=60s, 403), pass 4 (404), pass 5 ok, pass 6 canceled.
		if len(errStatuses) != 3 || errStatuses[0] != int64(403) || errStatuses[1] != int64(403) || errStatuses[2] != int64(404) {
			t.Fatalf("error http_statuses = %+v, want [403 403 404]", errStatuses)
		}
		if notifies[0] != "READY=1" || notifies[len(notifies)-1] != "STOPPING=1" {
			t.Fatalf("notifies = %v, want READY=1 ... STOPPING=1", notifies)
		}
		joined := strings.Join(notifies, "\n")
		if !strings.Contains(joined, "STATUS=broker=unreachable last_ok=none last_error=UNIFI_BROKER_UNAVAILABLE") ||
			!strings.Contains(joined, "STATUS=broker=reachable last_ok=2026-12-25T12:01:07Z") ||
			!strings.Contains(joined, "WATCHDOG=1") {
			t.Fatalf("missing expected notify states in %v", notifies)
		}
	})

	t.Run("unexpected non-APIError omits WATCHDOG and STOPPING", func(t *testing.T) {
		fatalErr := errors.New("unexpected panic-like defect")
		for _, tc := range []struct {
			name string
			brk  *fakeBroker
		}{
			{"work", &fakeBroker{workErr: fatalErr}},
			{"claim", &fakeBroker{ready: []string{testReq1}, claimErr: fatalErr}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stderr bytes.Buffer
				var notifies []string
				err := firewall.Serve(context.Background(), firewall.ServeConfig{
					Broker:     tc.brk,
					Controller: ctrl,
					Identity:   "exec-test",
					PublicKey:  pub,
					Interval:   time.Second,
					Stderr:     &stderr,
					Notify: func(state string) bool {
						notifies = append(notifies, state)
						return true
					},
					Wait: func(context.Context, time.Duration) bool { return false },
				})
				if !errors.Is(err, fatalErr) {
					t.Fatalf("Serve err = %v, want %v", err, fatalErr)
				}
				for _, n := range notifies {
					if n == "WATCHDOG=1" || n == "STOPPING=1" {
						t.Fatalf("fatal error emitted %s in %v", n, notifies)
					}
				}
			})
		}
	})
}
