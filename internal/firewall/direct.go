package firewall

import (
	"context"
	"io"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

// DirectOutcome reports the result of a Mode 3 unsafe direct mutation attempt.
type DirectOutcome struct {
	State            string              `json:"state"`
	Code             string              `json:"code"`
	Unscoped         bool                `json:"unscoped"`
	TargetID         string              `json:"target_id,omitempty"`
	ObservedPolicyID string              `json:"observed_policy_id,omitempty"`
	ObservedListID   string              `json:"observed_list_id,omitempty"`
	Batch            *broker.BatchResult `json:"batch,omitempty"`
}

// ExecuteDirect runs one Mode 3 direct write with full re-check, hard blocks,
// single-write dispatch (no replays), single read-back verification, and JSON audit logging.
func ExecuteDirect(ctx context.Context, ctrl *Controller, p *policy.Proposal, stderr io.Writer, now func() time.Time) DirectOutcome {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	targetID := p.TargetID()
	out := DirectOutcome{
		Unscoped: ctrl.Unscoped(),
		TargetID: targetID,
	}
	observed := targetID
	var (
		writeSent bool
		emitted   bool
	)
	defer func() {
		if cause := recover(); cause != nil {
			if !emitted {
				panicOut := DirectOutcome{
					Unscoped: ctrl.Unscoped(),
					TargetID: targetID,
				}
				if writeSent {
					panicOut.State = "uncertain"
					panicOut.Code = unifi.CodeReadbackUnverified
					if p.IsPolicy() && observed != "" {
						panicOut.ObservedPolicyID = observed
					} else if p.IsTrafficList() && observed != "" {
						panicOut.ObservedListID = observed
					}
				} else {
					panicOut.State = "refused"
					panicOut.Code = unifi.CodeUpstreamUnavailable
				}
				emitDirectOutcome(stderr, now(), p, panicOut)
			}
			panic(cause)
		}
	}()
	if err := ctrl.Recheck(ctx, p); err != nil {
		code := unifi.CodeOf(err)
		if code == "" {
			code = unifi.CodeRuleUnsupported
		}
		out.State = "refused"
		out.Code = code
		emitted = true
		emitDirectOutcome(stderr, now(), p, out)
		return out
	}

	writeSent = true
	resp, err := ctrl.Send(ctx, p)
	if err == nil && (p.Operation == policy.OpCreate || p.Operation == policy.OpTrafficListCreate) {
		if rawID, ok := resp["id"].(string); ok {
			if normID, perr := policy.ParseUUID(rawID); perr == nil {
				observed = normID
			}
		}
	}
	// A failed write response may follow an applied controller change. Verify state once without replay.
	ok, rbErr := ctrl.ReadBack(ctx, p, observed)
	if rbErr == nil && ok {
		out.State = "succeeded"
		out.Code = unifi.CodeVerified
	} else {
		out.State = "uncertain"
		out.Code = unifi.CodeReadbackUnverified
	}
	if p.IsPolicy() && observed != "" {
		out.ObservedPolicyID = observed
	} else if p.IsTrafficList() && observed != "" {
		out.ObservedListID = observed
	}
	emitted = true
	emitDirectOutcome(stderr, now(), p, out)
	return out
}

// ExecuteBatchDirect runs a Mode 3 direct policy_batch through the shared pre-flight,
// sequential read-back, no-retry engine with full panic recovery and JSON audit logging.
func ExecuteBatchDirect(ctx context.Context, ctrl *Controller, p *policy.Proposal, stderr io.Writer, now func() time.Time) DirectOutcome {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	st := newBatchExecState(p)
	emitted := false
	defer func() {
		if cause := recover(); cause != nil {
			if !emitted {
				panicOut := DirectOutcome{Unscoped: ctrl.Unscoped()}
				if st.writeSent {
					st.markPanicUncertain()
					state, code := classifyBatchOutcome(&st, len(p.Steps))
					panicOut.State = state
					panicOut.Code = code
					panicOut.Batch = st.toResult(len(p.Steps))
				} else {
					panicOut.State = "refused"
					panicOut.Code = unifi.CodeUpstreamUnavailable
				}
				emitDirectOutcome(stderr, now(), p, panicOut)
			}
			panic(cause)
		}
	}()
	state, code, batch := executeBatch(ctx, ctrl, p, 0, now, false, &st)
	out := DirectOutcome{
		State:    state,
		Code:     code,
		Unscoped: ctrl.Unscoped(),
		Batch:    batch,
	}
	emitted = true
	emitDirectOutcome(stderr, now(), p, out)
	return out
}

func emitDirectOutcome(stderr io.Writer, ts time.Time, p *policy.Proposal, out DirectOutcome) {
	if stderr == nil {
		return
	}
	record := map[string]any{
		"event":     "unifi.direct.outcome",
		"level":     outcomeLevel(out.State),
		"timestamp": ts.UTC().Format(time.RFC3339),
		"operation": p.Operation,
		"state":     out.State,
		"code":      out.Code,
		"unscoped":  out.Unscoped,
		"reason":    p.Reason,
	}
	if out.TargetID != "" {
		record["target_id"] = out.TargetID
	}
	if out.ObservedPolicyID != "" {
		record["observed_policy_id"] = out.ObservedPolicyID
	}
	if out.ObservedListID != "" {
		record["observed_list_id"] = out.ObservedListID
	}
	if out.Batch != nil {
		record["batch"] = out.Batch
	}
	// Best-effort audit write on stderr; do not alter mutation outcome reporting.
	_ = runtime.WriteJSONLine(stderr, record)
}
