package firewall_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	json "encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

type batchFakeAPI struct {
	base             *fakeAPI
	nextCreatedIdx   int
	createdIDs       []string
	failWriteAt      int // 1-based write count; 0 means never fail
	failReadbackAt   int // 1-based write count after which GET returns mismatch
	panicAtWrite     int // 1-based write count that panics
	panicBeforeWrite bool
	insertAtFront    bool
	omitCreatedID    bool
}

func newBatchFakeAPI() *batchFakeAPI {
	return &batchFakeAPI{
		base: newFakeAPI(),
		createdIDs: []string{
			"00000000-0000-4000-8000-000000000111",
			"00000000-0000-4000-8000-000000000112",
		},
	}
}

func (b *batchFakeAPI) Get(ctx context.Context, path string, query url.Values) (map[string]any, error) {
	if b.panicBeforeWrite && len(b.base.writes) == 0 {
		panic("boom before write")
	}
	res, err := b.base.Get(ctx, path, query)
	if err != nil {
		return nil, err
	}
	if b.failReadbackAt > 0 && len(b.base.writes) == b.failReadbackAt && strings.Contains(path, "/firewall/policies/") && !strings.HasSuffix(path, "/ordering") {
		res["loggingEnabled"] = !res["loggingEnabled"].(bool)
	}
	return res, nil
}

func (b *batchFakeAPI) Request(ctx context.Context, method, path string, query url.Values, body any) (map[string]any, error) {
	if method == http.MethodGet {
		return b.Get(ctx, path, query)
	}
	writeNum := len(b.base.writes) + 1
	if b.panicAtWrite == writeNum {
		b.base.writes = append(b.base.writes, writeCall{method: method, path: path})
		panic("boom during write")
	}
	if b.failWriteAt == writeNum {
		b.base.writes = append(b.base.writes, writeCall{method: method, path: path})
		return nil, &unifi.APIError{Code: unifi.CodeUpstreamUnavailable, Detail: "simulated failure", HTTPStatus: http.StatusServiceUnavailable}
	}
	polPrefix := "/v1/sites/" + testSite + "/firewall/policies"
	if method == http.MethodPost && path == polPrefix {
		b.base.writes = append(b.base.writes, writeCall{method: method, path: path})
		id := b.createdIDs[b.nextCreatedIdx]
		b.nextCreatedIdx++
		rec := cloneMap(body.(map[string]any))
		rec["id"] = id
		rec["index"] = int64(10010 + b.nextCreatedIdx)
		rec["metadata"] = map[string]any{"origin": "USER_DEFINED", "configurable": true}
		b.base.policies[id] = rec
		if b.insertAtFront {
			b.base.order.AfterSystemDefined = append([]string{id}, b.base.order.AfterSystemDefined...)
		} else {
			b.base.order.AfterSystemDefined = append(b.base.order.AfterSystemDefined, id)
		}
		if b.omitCreatedID {
			return map[string]any{}, nil
		}
		return cloneMap(rec), nil
	}
	return b.base.Request(ctx, method, path, query, body)
}

func TestBatchCreateUpdateDeleteAndReorderSuccess(t *testing.T) {
	api := newBatchFakeAPI()
	ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
	now := func() time.Time { return time.Unix(1000, 0).UTC() }

	steps := []firewall.BatchStepInput{
		{Op: policy.OpCreate, ClientRef: "ref:rule-a", Rule: sampleRuleBody("Rule A")},
		{Op: policy.OpCreate, ClientRef: "ref:rule-b", Rule: sampleRuleBody("Rule B")},
		{Op: policy.OpUpdate, PolicyID: testPol1, Edit: map[string]any{"name": "Rule One Updated"}},
		{Op: policy.OpDelete, PolicyID: testPol2},
	}
	afterOrder := &policy.RuleOrder{
		BeforeSystemDefined: []string{},
		AfterSystemDefined:  []string{"ref:rule-a", "ref:rule-b", testPol1},
	}
	prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone, steps, afterOrder, "Coordinate batch")
	if err != nil {
		t.Fatalf("BatchPreview failed: %v", err)
	}
	if len(api.base.writes) != 0 {
		t.Fatalf("preview issued writes: %v", api.base.writes)
	}
	out := firewall.Execute(t.Context(), ctrl, prop, 1060, now)
	if out.State != "succeeded" || out.Code != unifi.CodeVerified || out.Batch == nil {
		t.Fatalf("Execute = %+v", out)
	}
	if out.Batch.ReorderStatus != "verified" || len(out.Batch.CreatedPolicyIDs) != 2 ||
		len(out.Batch.UpdatedPolicyIDs) != 1 || len(out.Batch.DeletedPolicyIDs) != 1 ||
		out.Batch.FailedStepIndex != nil || out.Batch.StepsVerified != 4 {
		t.Fatalf("unexpected BatchResult: %+v", out.Batch)
	}
	if len(api.base.writes) != 5 {
		t.Fatalf("writes = %d, want 5 (4 steps + 1 ordering PUT)", len(api.base.writes))
	}
	resultMap := out.ToMap(prop)
	if _, hasPol := resultMap["observed_policy_id"]; hasPol {
		t.Fatalf("batch ToMap must omit observed_policy_id: %v", resultMap)
	}
	var logBuf bytes.Buffer
	firewall.EmitOutcome(&logBuf, "execute", testReq1, prop, out)
	if !strings.Contains(logBuf.String(), `"batch"`) || !strings.Contains(logBuf.String(), `"operation":"policy_batch"`) {
		t.Fatalf("EmitOutcome missing batch fields: %s", logBuf.String())
	}
}

func TestBatchSkippedAlreadyMatched(t *testing.T) {
	api := newBatchFakeAPI()
	api.insertAtFront = true
	ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
	now := func() time.Time { return time.Unix(1000, 0).UTC() }

	steps := []firewall.BatchStepInput{
		{Op: policy.OpCreate, ClientRef: "ref:front", Rule: sampleRuleBody("Front Rule")},
	}
	afterOrder := &policy.RuleOrder{
		BeforeSystemDefined: []string{},
		AfterSystemDefined:  []string{"ref:front", testPol1, testPol2},
	}
	prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone, steps, afterOrder, "Insert at front")
	if err != nil {
		t.Fatal(err)
	}
	out := firewall.Execute(t.Context(), ctrl, prop, 1060, now)
	if out.State != "succeeded" || out.Code != unifi.CodeVerified || out.Batch == nil || out.Batch.ReorderStatus != "skipped_already_matched" {
		t.Fatalf("Execute = %+v, want skipped_already_matched", out)
	}
	if len(api.base.writes) != 1 {
		t.Fatalf("writes = %d, want 1 (zero redundant ordering PUT)", len(api.base.writes))
	}
}

func TestBatchPreflightRefusals(t *testing.T) {
	const polSys = "00000000-0000-4000-8000-000000000103"
	const polDef = "00000000-0000-4000-8000-000000000104"
	now := func() time.Time { return time.Unix(1000, 0).UTC() }

	t.Run("enabled true at preview and recheck", func(t *testing.T) {
		api := newBatchFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		badRule := sampleRuleBody("Enabled")
		badRule["enabled"] = true
		_, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone,
			[]firewall.BatchStepInput{{Op: policy.OpCreate, ClientRef: "ref:a", Rule: badRule}}, nil, "bad")
		if unifi.CodeOf(err) != unifi.CodeInputInvalid {
			t.Fatalf("preview err = %v, want %s", err, unifi.CodeInputInvalid)
		}
		validProp, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone,
			[]firewall.BatchStepInput{{Op: policy.OpCreate, ClientRef: "ref:a", Rule: sampleRuleBody("Ok")}}, nil, "ok")
		if err != nil {
			t.Fatal(err)
		}
		validProp.Steps[0].After["enabled"] = true
		out := firewall.Execute(t.Context(), ctrl, validProp, 1060, now)
		if out.State != "refused" || out.Code != unifi.CodeTargetRefused || len(api.base.writes) != 0 {
			t.Fatalf("recheck tampered enabled = (%+v, writes=%d)", out, len(api.base.writes))
		}
	})

	t.Run("drift ordering and policy", func(t *testing.T) {
		api := newBatchFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone,
			[]firewall.BatchStepInput{{Op: policy.OpUpdate, PolicyID: testPol1, Edit: map[string]any{"name": "Renamed"}}}, nil, "ok")
		if err != nil {
			t.Fatal(err)
		}
		api.base.order.AfterSystemDefined = []string{testPol2, testPol1}
		if out := firewall.Execute(t.Context(), ctrl, prop, 1060, now); out.State != "refused" || out.Code != unifi.CodePolicyChanged || len(api.base.writes) != 0 {
			t.Fatalf("order drift = (%+v, writes=%d)", out, len(api.base.writes))
		}
		api.base.order.AfterSystemDefined = []string{testPol1, testPol2}
		api.base.policies[testPol1]["description"] = "drifted"
		if out := firewall.Execute(t.Context(), ctrl, prop, 1060, now); out.State != "refused" || out.Code != unifi.CodePolicyChanged || len(api.base.writes) != 0 {
			t.Fatalf("policy drift = (%+v, writes=%d)", out, len(api.base.writes))
		}
	})

	t.Run("scope, reorder flag, protected, system, default index", func(t *testing.T) {
		api := newBatchFakeAPI()
		api.base.policies[polSys] = sampleRule(polSys, "Sys", "SYSTEM_DEFINED", 100)
		api.base.policies[polDef] = sampleRule(polDef, "Def", "USER_DEFINED", firewall.DefaultRuleIndex)
		api.base.order.AfterSystemDefined = []string{testPol1, testPol2, polSys, polDef}

		noReorder := firewall.NewController(api, testScope(false, []string{testPol1}), policy.ScopeOptions{})
		_, err := noReorder.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone,
			[]firewall.BatchStepInput{{Op: policy.OpCreate, ClientRef: "ref:a", Rule: sampleRuleBody("A")}},
			&policy.RuleOrder{BeforeSystemDefined: []string{}, AfterSystemDefined: []string{testPol1, testPol2, polSys, polDef, "ref:a"}},
			"reorder disallowed")
		if unifi.CodeOf(err) != unifi.CodeTargetRefused {
			t.Fatalf("allow_reorder=false err = %v", err)
		}
		_, err = noReorder.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone,
			[]firewall.BatchStepInput{{Op: policy.OpDelete, PolicyID: testPol1}}, nil, "protected")
		if unifi.CodeOf(err) != unifi.CodeTargetRefused {
			t.Fatalf("protected err = %v", err)
		}
		unscoped := firewall.NewController(api, nil, policy.ScopeOptions{Unscoped: true})
		for _, id := range []string{polSys, polDef} {
			_, err = unscoped.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone,
				[]firewall.BatchStepInput{{Op: policy.OpDelete, PolicyID: id}}, nil, "hardblock")
			if unifi.CodeOf(err) != unifi.CodeTargetRefused {
				t.Fatalf("hard block %s err = %v", id, err)
			}
		}
	})

	t.Run("out-of-scope zone pair", func(t *testing.T) {
		api := newBatchFakeAPI()
		outOfScopeRule := sampleRuleBody("Out of scope")
		outOfScopeRule["destination"] = map[string]any{"zoneId": testOthZone}

		unscoped := firewall.NewController(api, nil, policy.ScopeOptions{Unscoped: true})
		if _, err := unscoped.BatchPreview(t.Context(), testSite, testSrcZone, testOthZone,
			[]firewall.BatchStepInput{{Op: policy.OpCreate, ClientRef: "ref:a", Rule: outOfScopeRule}}, nil, "unscoped positive control"); err != nil {
			t.Fatalf("unscoped preview out-of-scope = %v, want nil", err)
		}

		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		_, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testOthZone,
			[]firewall.BatchStepInput{{Op: policy.OpCreate, ClientRef: "ref:a", Rule: outOfScopeRule}}, nil, "out of scope")
		if unifi.CodeOf(err) != unifi.CodeTargetRefused || len(api.base.writes) != 0 {
			t.Fatalf("preview out-of-scope = (err=%v, writes=%d)", err, len(api.base.writes))
		}
		prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone,
			[]firewall.BatchStepInput{{Op: policy.OpCreate, ClientRef: "ref:a", Rule: sampleRuleBody("In scope")}}, nil, "in scope")
		if err != nil {
			t.Fatal(err)
		}
		prop.Target.DestinationZone = testOthZone
		prop.Steps[0].After["destination"] = map[string]any{"zoneId": testOthZone}
		out := firewall.Execute(t.Context(), ctrl, prop, 1060, now)
		if out.State != "refused" || out.Code != unifi.CodeTargetRefused || len(api.base.writes) != 0 {
			t.Fatalf("recheck out-of-scope = (%+v, writes=%d)", out, len(api.base.writes))
		}
	})

	t.Run("grant expired before step zero", func(t *testing.T) {
		api := newBatchFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone,
			[]firewall.BatchStepInput{{Op: policy.OpCreate, ClientRef: "ref:a", Rule: sampleRuleBody("A")}}, nil, "ok")
		if err != nil {
			t.Fatal(err)
		}
		out := firewall.Execute(t.Context(), ctrl, prop, 1000, now)
		if out.State != "refused" || out.Code != unifi.CodeGrantExpired || len(api.base.writes) != 0 {
			t.Fatalf("expired before step 0 = (%+v, writes=%d)", out, len(api.base.writes))
		}
	})
}

func TestBatchFailureHaltsAndReconciles(t *testing.T) {
	now := func() time.Time { return time.Unix(1000, 0).UTC() }

	t.Run("step zero write failure", func(t *testing.T) {
		api := newBatchFakeAPI()
		api.failWriteAt = 1
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone, []firewall.BatchStepInput{
			{Op: policy.OpCreate, ClientRef: "ref:a", Rule: sampleRuleBody("A")},
			{Op: policy.OpDelete, PolicyID: testPol2},
		}, nil, "fail step 0")
		if err != nil {
			t.Fatal(err)
		}
		out := firewall.Execute(t.Context(), ctrl, prop, 1060, now)
		if out.State != "uncertain" || out.Code != unifi.CodeReadbackUnverified ||
			out.Batch.Steps[0].Status != "uncertain" || out.Batch.Steps[0].PolicyID != nil ||
			out.Batch.Steps[1].Status != "not_attempted" || len(out.Batch.CreatedPolicyIDs) != 0 ||
			*out.Batch.FailedStepIndex != 0 || len(api.base.writes) != 1 {
			t.Fatalf("step 0 failure = (%+v, writes=%d)", out, len(api.base.writes))
		}
	})

	t.Run("mid-batch failure after verified create does not retry or rollback", func(t *testing.T) {
		api := newBatchFakeAPI()
		api.failWriteAt = 2
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone, []firewall.BatchStepInput{
			{Op: policy.OpCreate, ClientRef: "ref:a", Rule: sampleRuleBody("A")},
			{Op: policy.OpUpdate, PolicyID: testPol1, Edit: map[string]any{"name": "Updated"}},
			{Op: policy.OpDelete, PolicyID: testPol2},
		}, &policy.RuleOrder{BeforeSystemDefined: []string{}, AfterSystemDefined: []string{"ref:a", testPol1}}, "fail step 1")
		if err != nil {
			t.Fatal(err)
		}
		out := firewall.Execute(t.Context(), ctrl, prop, 1060, now)
		if out.State != "uncertain" || out.Code != unifi.CodeBatchPartialUncertain ||
			len(out.Batch.CreatedPolicyIDs) != 1 || out.Batch.Steps[0].Status != "verified" ||
			out.Batch.Steps[1].Status != "uncertain" || out.Batch.Steps[2].Status != "not_attempted" ||
			out.Batch.ReorderStatus != "not_attempted" || *out.Batch.FailedStepIndex != 1 || len(api.base.writes) != 2 {
			t.Fatalf("mid-batch failure = (%+v, writes=%d)", out, len(api.base.writes))
		}
	})

	t.Run("grant expires before step 1", func(t *testing.T) {
		api := newBatchFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone, []firewall.BatchStepInput{
			{Op: policy.OpCreate, ClientRef: "ref:a", Rule: sampleRuleBody("A")},
			{Op: policy.OpDelete, PolicyID: testPol2},
		}, nil, "expire mid-batch")
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		advancingClock := func() time.Time {
			calls++
			if calls <= 2 {
				return time.Unix(1000, 0).UTC()
			}
			return time.Unix(1061, 0).UTC()
		}
		out := firewall.Execute(t.Context(), ctrl, prop, 1060, advancingClock)
		if out.State != "uncertain" || out.Code != unifi.CodeBatchPartialUncertain ||
			out.Batch.Steps[0].Status != "verified" || out.Batch.Steps[1].Status != "not_attempted" ||
			*out.Batch.FailedStepIndex != 1 || len(api.base.writes) != 1 {
			t.Fatalf("mid-batch expiry = (%+v, writes=%d)", out, len(api.base.writes))
		}
	})

	t.Run("final reorder failure after all steps verified", func(t *testing.T) {
		api := newBatchFakeAPI()
		api.failWriteAt = 3
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone, []firewall.BatchStepInput{
			{Op: policy.OpUpdate, PolicyID: testPol1, Edit: map[string]any{"name": "Updated"}},
			{Op: policy.OpCreate, ClientRef: "ref:a", Rule: sampleRuleBody("A")},
		}, &policy.RuleOrder{BeforeSystemDefined: []string{}, AfterSystemDefined: []string{"ref:a", testPol1, testPol2}}, "fail reorder")
		if err != nil {
			t.Fatal(err)
		}
		out := firewall.Execute(t.Context(), ctrl, prop, 1060, now)
		if out.State != "uncertain" || out.Code != unifi.CodeBatchPartialUncertain ||
			out.Batch.ReorderStatus != "uncertain" || out.Batch.FailedStepIndex != nil ||
			len(out.Batch.CreatedPolicyIDs) != 1 || len(out.Batch.UpdatedPolicyIDs) != 1 || len(api.base.writes) != 3 {
			t.Fatalf("final reorder failure = (%+v, writes=%d)", out, len(api.base.writes))
		}
	})

	t.Run("reconcile without creates", func(t *testing.T) {
		api := newBatchFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone, []firewall.BatchStepInput{
			{Op: policy.OpUpdate, PolicyID: testPol1, Edit: map[string]any{"name": "Updated"}},
			{Op: policy.OpDelete, PolicyID: testPol2},
		}, nil, "reconcile no create")
		if err != nil {
			t.Fatal(err)
		}
		// None match yet -> UNIFI_READBACK_UNVERIFIED.
		rec := firewall.Reconcile(t.Context(), ctrl, prop)
		if rec.State != "uncertain" || rec.Code != unifi.CodeReadbackUnverified || len(api.base.writes) != 0 {
			t.Fatalf("reconcile none = (%+v, writes=%d)", rec, len(api.base.writes))
		}
		// One matches -> UNIFI_BATCH_PARTIAL_UNCERTAIN.
		api.base.policies[testPol1]["name"] = "Updated"
		api.base.policies[testPol1]["enabled"] = true
		rec = firewall.Reconcile(t.Context(), ctrl, prop)
		if rec.State != "uncertain" || rec.Code != unifi.CodeBatchPartialUncertain || len(rec.Batch.UpdatedPolicyIDs) != 1 {
			t.Fatalf("reconcile partial = %+v", rec)
		}
		// Both match and ordering matches -> succeeded.
		delete(api.base.policies, testPol2)
		api.base.order = api.base.order.Without(testPol2)
		rec = firewall.Reconcile(t.Context(), ctrl, prop)
		if rec.State != "succeeded" || rec.Code != unifi.CodeVerified || len(api.base.writes) != 0 {
			t.Fatalf("reconcile all = (%+v, writes=%d)", rec, len(api.base.writes))
		}
	})

	t.Run("reconcile with creates stays strictly uncertain", func(t *testing.T) {
		api := newBatchFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone, []firewall.BatchStepInput{
			{Op: policy.OpCreate, ClientRef: "ref:a", Rule: sampleRuleBody("A")},
			{Op: policy.OpUpdate, PolicyID: testPol1, Edit: map[string]any{"name": "Updated"}},
		}, &policy.RuleOrder{BeforeSystemDefined: []string{}, AfterSystemDefined: []string{"ref:a", testPol1, testPol2}}, "reconcile create")
		if err != nil {
			t.Fatal(err)
		}
		api.base.policies[testPol1]["name"] = "Updated"
		rec := firewall.Reconcile(t.Context(), ctrl, prop)
		if rec.State != "uncertain" || rec.Code != unifi.CodeBatchPartialUncertain ||
			rec.Batch.Steps[0].Status != "uncertain" || rec.Batch.Steps[0].PolicyID != nil ||
			rec.Batch.Steps[1].Status != "verified" || rec.Batch.ReorderStatus != "uncertain" ||
			len(api.base.writes) != 0 {
			t.Fatalf("reconcile with create = (%+v, writes=%d)", rec, len(api.base.writes))
		}
	})
}

func TestExecuteBatchDirectAndPanicRecovery(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }

	t.Run("panic before writeSent emits refused audit", func(t *testing.T) {
		api := newBatchFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone,
			[]firewall.BatchStepInput{{Op: policy.OpCreate, ClientRef: "ref:a", Rule: sampleRuleBody("A")}}, nil, "panic pre")
		if err != nil {
			t.Fatal(err)
		}
		api.panicBeforeWrite = true
		var stderr bytes.Buffer
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			firewall.ExecuteBatchDirect(t.Context(), ctrl, prop, &stderr, now)
		}()
		if recovered == nil {
			t.Fatal("expected panic to be re-panicked")
		}
		var evt map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &evt); err != nil {
			t.Fatalf("invalid audit JSON %q: %v", stderr.String(), err)
		}
		if evt["event"] != "unifi.direct.outcome" || evt["state"] != "refused" || evt["code"] != unifi.CodeUpstreamUnavailable || evt["batch"] != nil {
			t.Fatalf("unexpected pre-write panic event: %v", evt)
		}
	})

	t.Run("panic mid-batch emits partial uncertain audit", func(t *testing.T) {
		api := newBatchFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone, []firewall.BatchStepInput{
			{Op: policy.OpCreate, ClientRef: "ref:a", Rule: sampleRuleBody("A")},
			{Op: policy.OpUpdate, PolicyID: testPol1, Edit: map[string]any{"name": "Updated"}},
			{Op: policy.OpDelete, PolicyID: testPol2},
		}, nil, "panic mid")
		if err != nil {
			t.Fatal(err)
		}
		api.panicAtWrite = 2
		var stderr bytes.Buffer
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			firewall.ExecuteBatchDirect(t.Context(), ctrl, prop, &stderr, now)
		}()
		if recovered == nil {
			t.Fatal("expected panic to be re-panicked")
		}
		var evt map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &evt); err != nil {
			t.Fatalf("invalid audit JSON %q: %v", stderr.String(), err)
		}
		if evt["state"] != "uncertain" || evt["code"] != unifi.CodeBatchPartialUncertain || evt["level"] != "error" {
			t.Fatalf("unexpected mid-batch panic event: %v", evt)
		}
		batch := evt["batch"].(map[string]any)
		steps := batch["steps"].([]any)
		if steps[0].(map[string]any)["status"] != "verified" ||
			steps[1].(map[string]any)["status"] != "uncertain" ||
			steps[2].(map[string]any)["status"] != "not_attempted" {
			t.Fatalf("unexpected panic step statuses: %v", steps)
		}
	})
}

func TestExecuteBatchMode2PanicRecovery(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	t.Run("panic before writeSent returns refused with zero writes", func(t *testing.T) {
		api := newBatchFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone,
			[]firewall.BatchStepInput{{Op: policy.OpCreate, ClientRef: "ref:a", Rule: sampleRuleBody("A")}}, nil, "panic pre")
		if err != nil {
			t.Fatal(err)
		}
		api.panicBeforeWrite = true
		out := firewall.Execute(t.Context(), ctrl, prop, now.Unix()+60, nowFn)
		if out.State != "refused" || out.Code != unifi.CodeUpstreamUnavailable || out.Batch != nil || len(api.base.writes) != 0 {
			t.Fatalf("Execute pre-write panic = (%+v, writes=%d)", out, len(api.base.writes))
		}
	})

	t.Run("panic mid-batch reports partial uncertain via RunReady without replay", func(t *testing.T) {
		api := newBatchFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone, []firewall.BatchStepInput{
			{Op: policy.OpCreate, ClientRef: "ref:a", Rule: sampleRuleBody("A")},
			{Op: policy.OpUpdate, PolicyID: testPol1, Edit: map[string]any{"name": "Updated"}},
			{Op: policy.OpDelete, PolicyID: testPol2},
		}, nil, "panic mid mode2")
		if err != nil {
			t.Fatal(err)
		}
		api.panicAtWrite = 2
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		const identity = "executor.example.test"
		brk := &fakeBroker{
			ready: []string{testReq1},
			claims: map[string]map[string]any{
				testReq1: signClaim(t, priv, identity, testReq1, prop, now.Unix()-5, now.Unix()+60),
			},
			reported: map[string]map[string]any{},
		}
		var stderr bytes.Buffer
		exitCode, err := firewall.RunReady(t.Context(), brk, ctrl, identity, pub, &stderr, nowFn)
		if err != nil || exitCode != 1 {
			t.Fatalf("RunReady = (%d, %v), want (1, nil)", exitCode, err)
		}
		if len(api.base.writes) != 2 {
			t.Fatalf("writes = %d, want 2 (no replay)", len(api.base.writes))
		}
		rep := brk.reported[testReq1]
		if rep == nil || rep["state"] != "uncertain" || rep["code"] != unifi.CodeBatchPartialUncertain {
			t.Fatalf("reported = %+v", rep)
		}
		batch, ok := rep["batch"].(*broker.BatchResult)
		if !ok || batch == nil {
			t.Fatalf("reported batch missing: %+v", rep)
		}
		if len(batch.CreatedPolicyIDs) != 1 || batch.CreatedPolicyIDs[0].PolicyID != api.createdIDs[0] ||
			batch.Steps[0].Status != "verified" || batch.Steps[1].Status != "uncertain" ||
			batch.Steps[2].Status != "not_attempted" || batch.FailedStepIndex == nil || *batch.FailedStepIndex != 1 {
			t.Fatalf("unexpected reported batch: %+v", batch)
		}
		if !strings.Contains(stderr.String(), `"event":"unifi.executor.outcome"`) || !strings.Contains(stderr.String(), unifi.CodeBatchPartialUncertain) {
			t.Fatalf("stderr missing outcome event: %s", stderr.String())
		}
	})

	t.Run("panic during final ordering keeps all verified IDs", func(t *testing.T) {
		api := newBatchFakeAPI()
		ctrl := firewall.NewController(api, testScope(true, nil), policy.ScopeOptions{})
		prop, err := ctrl.BatchPreview(t.Context(), testSite, testSrcZone, testDstZone, []firewall.BatchStepInput{
			{Op: policy.OpCreate, ClientRef: "ref:a", Rule: sampleRuleBody("A")},
			{Op: policy.OpUpdate, PolicyID: testPol1, Edit: map[string]any{"name": "Updated"}},
		}, &policy.RuleOrder{BeforeSystemDefined: []string{}, AfterSystemDefined: []string{"ref:a", testPol1, testPol2}}, "panic reorder mode2")
		if err != nil {
			t.Fatal(err)
		}
		api.panicAtWrite = 3
		out := firewall.Execute(t.Context(), ctrl, prop, now.Unix()+60, nowFn)
		if out.State != "uncertain" || out.Code != unifi.CodeBatchPartialUncertain || out.Batch == nil ||
			out.Batch.ReorderStatus != "uncertain" || out.Batch.FailedStepIndex != nil ||
			len(out.Batch.CreatedPolicyIDs) != 1 || len(out.Batch.UpdatedPolicyIDs) != 1 ||
			len(api.base.writes) != 3 {
			t.Fatalf("Execute reorder panic = (%+v, writes=%d)", out, len(api.base.writes))
		}
	})
}
