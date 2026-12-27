package broker_test

import (
	json "encoding/json/v2"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	batchTestPol1 = "a4000000-0000-4000-8000-000000000001"
	batchTestPol2 = "a4000000-0000-4000-8000-000000000002"
)

func TestBrokerCapabilitiesAndSubmit405Unsupported(t *testing.T) {
	if broker.ExecutorCapabilities != "policy,reorder,traffic_list,policy_batch" {
		t.Fatalf("ExecutorCapabilities = %q", broker.ExecutorCapabilities)
	}
	f := newMTLSFixture(t)
	srv := newMTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == broker.Prefix {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	client, err := broker.NewClient(broker.Config{
		BaseURL:    srv.URL,
		ClientCert: f.clientCert,
		RootCAs:    f.caPool,
		Timeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)

	_, err = client.Submit(t.Context(), map[string]any{"operation": "policy_batch"})
	if unifi.CodeOf(err) != unifi.CodeBrokerUnsupported {
		t.Fatalf("Submit HTTP 405 err = %v, want %s", err, unifi.CodeBrokerUnsupported)
	}
	if strings.Contains(strings.ToLower(err.Error()), "unknown") {
		t.Fatalf("Submit HTTP 405 must not report ambiguous unknown outcome: %v", err)
	}
}

func TestBrokerBatchResultStatusListAndMarshal(t *testing.T) {
	f := newMTLSFixture(t)
	srv := newMTLSServer(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == broker.Prefix+"/"+testReqID:
			_, _ = w.Write([]byte(`{
				"request_id":"` + testReqID + `",
				"status":"approved",
				"execution_state":"uncertain",
				"result":{
					"state":"uncertain",
					"code":"UNIFI_BATCH_PARTIAL_UNCERTAIN",
					"batch":{
						"created_policy_ids":[{"step_index":0,"client_ref":"ref:web","policy_id":"` + batchTestPol1 + `"}],
						"updated_policy_ids":[],
						"deleted_policy_ids":[],
						"reorder_status":"not_attempted",
						"steps_total":2,
						"steps_attempted":2,
						"steps_verified":1,
						"failed_step_index":1,
						"steps":[
							{"index":0,"op":"create","client_ref":"ref:web","policy_id":"` + batchTestPol1 + `","status":"verified"},
							{"index":1,"op":"update","policy_id":"` + batchTestPol2 + `","status":"uncertain"}
						]
					}
				}
			}`))
		case r.Method == http.MethodGet && r.URL.Path == broker.Prefix:
			// Compact summary returns counts only (omits created/updated/deleted ID lists and steps).
			_, _ = w.Write([]byte(`{"requests":[{
				"request_id":"` + testReqID + `",
				"operation":"policy_batch",
				"status":"approved",
				"execution_state":"succeeded",
				"created_at":"2026-12-26T12:00:00Z",
				"expires_at":"2026-12-26T12:05:00Z",
				"result":{
					"state":"succeeded",
					"code":"UNIFI_VERIFIED",
					"batch":{
						"reorder_status":"none",
						"steps_total":1,
						"steps_attempted":1,
						"steps_verified":1,
						"failed_step_index":null
					}
				}
			}]}`))
		}
	}))
	client, err := broker.NewClient(broker.Config{
		BaseURL:    srv.URL,
		ClientCert: f.clientCert,
		RootCAs:    f.caPool,
		Timeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)

	st, err := client.Status(t.Context(), testReqID)
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if st.Result == nil || st.Result.Batch == nil || len(st.Result.Batch.Steps) != 2 {
		t.Fatalf("unexpected batch status: %+v", st.Result)
	}
	encoded, err := json.Marshal(st.Result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "observed_policy_id") || strings.Contains(string(encoded), "observed_list_id") {
		t.Fatalf("batch Result JSON must omit observed_*_id: %s", encoded)
	}

	// Single-op JSON remains unchanged with explicit observed_*_id keys.
	singleState, singleCode := "succeeded", "UNIFI_VERIFIED"
	singleEncoded, err := json.Marshal(&broker.RequestResult{State: &singleState, Code: &singleCode})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(singleEncoded), `"observed_policy_id":null`) || !strings.Contains(string(singleEncoded), `"observed_list_id":null`) {
		t.Fatalf("single-op Result JSON changed: %s", singleEncoded)
	}

	list, err := client.ListRequests(t.Context(), "", 10)
	if err != nil {
		t.Fatalf("ListRequests with compact summary failed: %v", err)
	}
	if len(list) != 1 || list[0].Result == nil || list[0].Result.Batch == nil ||
		list[0].Result.Batch.Steps != nil || list[0].Result.Batch.CreatedPolicyIDs != nil ||
		list[0].Result.Batch.UpdatedPolicyIDs != nil || list[0].Result.Batch.DeletedPolicyIDs != nil {
		t.Fatalf("unexpected compact summary: %+v", list)
	}
	summaryJSON, err := json.Marshal(list[0].Result)
	if err != nil {
		t.Fatal(err)
	}
	for _, detailOnly := range []string{"created_policy_ids", "updated_policy_ids", "deleted_policy_ids", "steps"} {
		if strings.Contains(string(summaryJSON), `"`+detailOnly+`":`) {
			t.Fatalf("compact summary JSON must omit %s: %s", detailOnly, summaryJSON)
		}
	}
	// Full BatchResult with non-nil empty slices must keep [] for POST /result compatibility.
	fullEmpty := &broker.BatchResult{
		CreatedPolicyIDs: []broker.BatchCreatedID{},
		UpdatedPolicyIDs: []string{},
		DeletedPolicyIDs: []string{},
		ReorderStatus:    "none",
		StepsTotal:       1,
		StepsAttempted:   1,
		StepsVerified:    0,
		Steps:            []broker.BatchStepResult{{Index: 0, Op: policy.OpDelete, PolicyID: new(batchTestPol1), Status: "uncertain"}},
	}
	fullEmptyJSON, err := json.Marshal(fullEmpty)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"created_policy_ids":[]`, `"updated_policy_ids":[]`, `"deleted_policy_ids":[]`} {
		if !strings.Contains(string(fullEmptyJSON), want) {
			t.Fatalf("full BatchResult JSON missing %s: %s", want, fullEmptyJSON)
		}
	}
}

func TestParseRequestResultRejections(t *testing.T) {
	const marker = "MARKER_RESULT_SECRET"
	validBatch := func() map[string]any {
		return map[string]any{
			"created_policy_ids": []any{map[string]any{"step_index": int64(0), "client_ref": "ref:a", "policy_id": batchTestPol1}},
			"updated_policy_ids": []any{},
			"deleted_policy_ids": []any{},
			"reorder_status":     "none",
			"steps_total":        int64(1),
			"steps_attempted":    int64(1),
			"steps_verified":     int64(1),
			"failed_step_index":  nil,
			"steps": []any{
				map[string]any{"index": int64(0), "op": "create", "client_ref": "ref:a", "policy_id": batchTestPol1, "status": "verified"},
			},
		}
	}
	tests := []struct {
		name              string
		raw               map[string]any
		allowOmittedSteps bool
	}{
		{"conflicting observed_policy_id", map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_policy_id": batchTestPol1, "batch": validBatch()}, false},
		{"conflicting observed_list_id", map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_list_id": batchTestPol1, "batch": validBatch()}, false},
		{"omitted steps when disallowed", func() map[string]any {
			b := validBatch()
			delete(b, "steps")
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"invalid reorder_status with marker", func() map[string]any {
			b := validBatch()
			b["reorder_status"] = marker
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"steps_total > 20", func() map[string]any {
			b := validBatch()
			b["steps_total"] = int64(21)
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), true},
		{"created id references unverified step", func() map[string]any {
			b := validBatch()
			b["steps"] = []any{
				map[string]any{"index": int64(0), "op": "create", "client_ref": "ref:a", "policy_id": nil, "status": "uncertain"},
			}
			return map[string]any{"state": "uncertain", "code": "UNIFI_READBACK_UNVERIFIED", "batch": b}
		}(), false},
		{"non-create step carries client_ref", func() map[string]any {
			b := validBatch()
			b["created_policy_ids"] = []any{}
			b["steps"] = []any{
				map[string]any{"index": int64(0), "op": "update", "client_ref": "ref:a", "policy_id": batchTestPol1, "status": "verified"},
			}
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"invalid uuid with marker", func() map[string]any {
			b := validBatch()
			b["updated_policy_ids"] = []any{marker}
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"steps_verified mismatch with not_attempted steps", func() map[string]any {
			b := validBatch()
			b["created_policy_ids"] = []any{}
			b["steps_attempted"] = int64(0)
			b["steps_verified"] = int64(1)
			b["steps"] = []any{
				map[string]any{"index": int64(0), "op": "create", "client_ref": "ref:a", "policy_id": nil, "status": "not_attempted"},
			}
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"steps_verified mismatch with not_attempted steps exact counts", func() map[string]any {
			b := validBatch()
			b["steps"] = []any{
				map[string]any{"index": int64(0), "op": "create", "client_ref": "ref:a", "policy_id": nil, "status": "not_attempted"},
			}
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"steps_attempted mismatch against verified plus uncertain", func() map[string]any {
			b := validBatch()
			b["steps_total"] = int64(2)
			b["steps_attempted"] = int64(1)
			b["steps"] = []any{
				map[string]any{"index": int64(0), "op": "create", "client_ref": "ref:a", "policy_id": batchTestPol1, "status": "verified"},
				map[string]any{"index": int64(1), "op": "update", "policy_id": batchTestPol2, "status": "uncertain"},
			}
			return map[string]any{"state": "uncertain", "code": "UNIFI_BATCH_PARTIAL_UNCERTAIN", "batch": b}
		}(), false},
		{"failed_step_index points to verified step", func() map[string]any {
			b := validBatch()
			b["failed_step_index"] = int64(0)
			return map[string]any{"state": "uncertain", "code": "UNIFI_BATCH_PARTIAL_UNCERTAIN", "batch": b}
		}(), false},
		{"created_policy_ids uuid mismatch", func() map[string]any {
			b := validBatch()
			b["created_policy_ids"] = []any{map[string]any{"step_index": int64(0), "client_ref": "ref:a", "policy_id": batchTestPol2}}
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"created_policy_ids client_ref mismatch", func() map[string]any {
			b := validBatch()
			b["created_policy_ids"] = []any{map[string]any{"step_index": int64(0), "client_ref": "ref:other", "policy_id": batchTestPol1}}
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"updated_policy_ids mismatch", func() map[string]any {
			b := validBatch()
			b["created_policy_ids"] = []any{}
			b["updated_policy_ids"] = []any{batchTestPol2}
			b["steps"] = []any{
				map[string]any{"index": int64(0), "op": "update", "policy_id": batchTestPol1, "status": "verified"},
			}
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"deleted_policy_ids mismatch", func() map[string]any {
			b := validBatch()
			b["created_policy_ids"] = []any{}
			b["deleted_policy_ids"] = []any{batchTestPol2}
			b["steps"] = []any{
				map[string]any{"index": int64(0), "op": "delete", "policy_id": batchTestPol1, "status": "verified"},
			}
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"non-sequential step indices", func() map[string]any {
			b := validBatch()
			b["steps_total"] = int64(2)
			b["steps_attempted"] = int64(2)
			b["steps_verified"] = int64(2)
			b["updated_policy_ids"] = []any{batchTestPol2}
			b["steps"] = []any{
				map[string]any{"index": int64(1), "op": "update", "policy_id": batchTestPol2, "status": "verified"},
				map[string]any{"index": int64(0), "op": "create", "client_ref": "ref:a", "policy_id": batchTestPol1, "status": "verified"},
			}
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"update step null policy_id", func() map[string]any {
			b := validBatch()
			b["created_policy_ids"] = []any{}
			b["steps_verified"] = int64(0)
			b["steps"] = []any{
				map[string]any{"index": int64(0), "op": "update", "policy_id": nil, "status": "uncertain"},
			}
			return map[string]any{"state": "uncertain", "code": "UNIFI_READBACK_UNVERIFIED", "batch": b}
		}(), false},
		{"verified create step null policy_id", func() map[string]any {
			b := validBatch()
			b["created_policy_ids"] = []any{}
			b["steps"] = []any{
				map[string]any{"index": int64(0), "op": "create", "client_ref": "ref:a", "policy_id": nil, "status": "verified"},
			}
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"update step explicit null client_ref", func() map[string]any {
			b := validBatch()
			b["created_policy_ids"] = []any{}
			b["updated_policy_ids"] = []any{batchTestPol1}
			b["steps"] = []any{
				map[string]any{"index": int64(0), "op": "update", "client_ref": nil, "policy_id": batchTestPol1, "status": "verified"},
			}
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"omitted created_policy_ids when disallowed", func() map[string]any {
			b := validBatch()
			delete(b, "created_policy_ids")
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"omitted updated_policy_ids when disallowed", func() map[string]any {
			b := validBatch()
			delete(b, "updated_policy_ids")
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"omitted deleted_policy_ids when disallowed", func() map[string]any {
			b := validBatch()
			delete(b, "deleted_policy_ids")
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), false},
		{"omitted steps mismatch still rejected in summary when steps present", func() map[string]any {
			b := validBatch()
			b["steps"] = []any{
				map[string]any{"index": int64(0), "op": "create", "client_ref": "ref:a", "policy_id": nil, "status": "not_attempted"},
			}
			return map[string]any{"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": b}
		}(), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := broker.ParseRequestResult(tc.raw, tc.allowOmittedSteps)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if unifi.CodeOf(err) != unifi.CodeBrokerInvalid {
				t.Fatalf("code = %q, want %s", unifi.CodeOf(err), unifi.CodeBrokerInvalid)
			}
			if strings.Contains(err.Error(), marker) {
				t.Fatalf("error %q leaked marker %q", err.Error(), marker)
			}
		})
	}
}

func TestBrokerRefusedBatchResultOmitsObservedIDs(t *testing.T) {
	refused, err := broker.ParseRequestResult(map[string]any{
		"state": "refused",
		"code":  "UNIFI_POLICY_CHANGED",
	}, false)
	if err != nil {
		t.Fatalf("ParseRequestResult refused batch failed: %v", err)
	}
	encoded, err := json.Marshal(refused)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"state":"refused","code":"UNIFI_POLICY_CHANGED"}` {
		t.Fatalf("refused batch JSON = %s, want observed IDs omitted", encoded)
	}

	single, err := broker.ParseRequestResult(map[string]any{
		"state":              "refused",
		"code":               "UNIFI_POLICY_CHANGED",
		"observed_policy_id": nil,
	}, false)
	if err != nil {
		t.Fatalf("ParseRequestResult single refused failed: %v", err)
	}
	singleEncoded, err := json.Marshal(single)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(singleEncoded), `"observed_policy_id":null`) || !strings.Contains(string(singleEncoded), `"observed_list_id":null`) {
		t.Fatalf("single-op refused JSON changed: %s", singleEncoded)
	}
}

func FuzzParseBatchResult(f *testing.F) {
	const marker = "FUZZ_RESULT_MARKER_4321"
	f.Add([]byte(`{"state":"succeeded","code":"UNIFI_VERIFIED","batch":{"created_policy_ids":[],"updated_policy_ids":[],"deleted_policy_ids":[],"reorder_status":"skipped_already_matched","steps_total":1,"steps_attempted":1,"steps_verified":1,"failed_step_index":null,"steps":[{"index":0,"op":"update","policy_id":"` + batchTestPol1 + `","status":"verified"}]}}`))
	f.Add([]byte(`{"state":"uncertain","code":"` + marker + `","batch":{"reorder_status":"` + marker + `"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		obj, err := policy.DecodeStrictObject(data)
		if err != nil {
			if strings.Contains(err.Error(), marker) {
				t.Fatalf("DecodeStrictObject leaked marker: %q", err.Error())
			}
			return
		}
		_, err = broker.ParseRequestResult(obj, true)
		if err != nil && strings.Contains(err.Error(), marker) {
			t.Fatalf("ParseRequestResult leaked marker: %q", err.Error())
		}
	})
}
