package tools_test

import (
	"bytes"
	json "encoding/json/v2"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/tools"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

func TestBatchToolCountsAndExecution(t *testing.T) {
	impl := &mcp.Implementation{Name: "unifi-agent-mcp", Version: "0.0.0-test"}
	if got := len(tools.DiagnosticToolNames()) + len(tools.ApprovalToolNames()); got != 21 {
		t.Fatalf("approval mode tool count = %d, want 21", got)
	}
	if got := len(tools.DiagnosticToolNames()) + len(tools.DirectToolNames()); got != 19 {
		t.Fatalf("direct mode tool count = %d, want 19", got)
	}

	t.Run("Mode 2 batch request success and arg rejections", func(t *testing.T) {
		ctrlAPI := newFakeControllerAPI()
		var (
			mu        sync.Mutex
			submitted []map[string]any
		)
		brk := newMTLSBroker(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == broker.Prefix {
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				obj, err := policy.DecodeStrictObject(raw)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				submitted = append(submitted, obj)
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"request_id":"` + testReq1 + `","status":"pending","approval_url":"https://broker.example.test/v1/unifi/requests/` + testReq1 + `/approval"}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		srv, err := tools.NewApprovalServer(impl, tools.Backend{
			Diagnostics: newStubDiagAPI(),
			Controller:  firewall.NewController(ctrlAPI, newTestScope(true, nil), policy.ScopeOptions{}),
			Broker:      brk,
			Now:         func() time.Time { return fixedAuditTime },
		})
		if err != nil {
			t.Fatal(err)
		}
		session := connectServer(t, srv)
		res := callJSON(t, session, "unifi_firewall_batch_request", map[string]any{
			"site_id":          testSite,
			"source_zone":      testSrcZone,
			"destination_zone": testDstZone,
			"steps": []any{
				map[string]any{"op": "create", "client_ref": "ref:web", "rule": newCreateRuleInput(testSrcZone, testDstZone, "Web Rule")},
				map[string]any{"op": "update", "policy_id": testPol1, "edit": map[string]any{"name": "Updated One"}},
			},
			"after_order": map[string]any{
				"beforeSystemDefined": []any{},
				"afterSystemDefined":  []any{"ref:web", testPol1, testPol2},
			},
			"reason": "Batch approval test",
		})
		if res.IsError {
			t.Fatalf("batch request failed: %s", resultText(t, res))
		}
		mu.Lock()
		gotSub := len(submitted)
		var gotOp any
		if gotSub == 1 {
			gotOp = submitted[0]["operation"]
		}
		mu.Unlock()
		if gotSub != 1 || gotOp != policy.OpPolicyBatch {
			t.Fatalf("unexpected submitted proposal count=%d op=%v", gotSub, gotOp)
		}

		// Reject extra field on delete step.
		badRes := callJSON(t, session, "unifi_firewall_batch_request", map[string]any{
			"site_id":          testSite,
			"source_zone":      testSrcZone,
			"destination_zone": testDstZone,
			"steps": []any{
				map[string]any{"op": "delete", "policy_id": testPol1, "client_ref": "ref:nope"},
			},
			"reason": "Bad delete step",
		})
		if !badRes.IsError || !strings.Contains(resultText(t, badRes), unifi.CodeInputInvalid) {
			t.Fatalf("expected UNIFI_INPUT_INVALID, got: %v (%s)", badRes.IsError, resultText(t, badRes))
		}
	})

	t.Run("Mode 3 batch direct success and audit record", func(t *testing.T) {
		ctrlAPI := newFakeControllerAPI()
		var stderr bytes.Buffer
		srv, err := tools.NewDirectServer(impl, tools.Backend{
			Diagnostics: newStubDiagAPI(),
			Controller:  firewall.NewController(ctrlAPI, newTestScope(true, nil), policy.ScopeOptions{}),
			Stderr:      &stderr,
			Now:         func() time.Time { return fixedAuditTime },
		})
		if err != nil {
			t.Fatal(err)
		}
		session := connectServer(t, srv)
		res := callJSON(t, session, "unifi_firewall_batch_direct", map[string]any{
			"site_id":          testSite,
			"source_zone":      testSrcZone,
			"destination_zone": testDstZone,
			"steps": []any{
				map[string]any{"op": "create", "client_ref": "ref:web", "rule": newCreateRuleInput(testSrcZone, testDstZone, "Direct Web")},
				map[string]any{"op": "update", "policy_id": testPol1, "edit": map[string]any{"name": "Direct Updated"}},
			},
			"after_order": map[string]any{
				"beforeSystemDefined": []any{},
				"afterSystemDefined":  []any{"ref:web", testPol1, testPol2},
			},
			"reason": "Direct batch test",
		})
		if res.IsError {
			t.Fatalf("batch direct failed: %s", resultText(t, res))
		}
		var out firewall.DirectOutcome
		if err := json.Unmarshal([]byte(resultText(t, res)), &out); err != nil {
			t.Fatalf("decode DirectOutcome: %v", err)
		}
		if out.State != "succeeded" || out.Code != unifi.CodeVerified || out.Batch == nil || out.Batch.ReorderStatus != "verified" {
			t.Fatalf("unexpected DirectOutcome: %+v", out)
		}
		evts := parseAuditLines(t, &stderr)
		if len(evts) != 1 || evts[0]["event"] != "unifi.direct.outcome" ||
			evts[0]["operation"] != policy.OpPolicyBatch || evts[0]["level"] != "info" || evts[0]["batch"] == nil {
			t.Fatalf("unexpected audit events: %v", evts)
		}
	})
}
