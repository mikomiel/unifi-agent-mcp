package firewall

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/runtime"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

// DefaultRepeatInterval throttles identical repeated broker pass-error logs in daemon mode.
const DefaultRepeatInterval = 60 * time.Second

// Broker is the narrow broker client interface required by RunReady and Serve.
type Broker interface {
	Work(ctx context.Context) (ready, recover []string, err error)
	Claim(ctx context.Context, requestID string) (map[string]any, error)
	Recovery(ctx context.Context, requestID string) (*policy.Proposal, error)
	Report(ctx context.Context, requestID string, outcome map[string]any) error
}

// Outcome matches privilege-broker's UniFiResult schema.
// ObservedPolicyID is populated only for policy ops, ObservedListID only for list ops,
// Batch only for policy_batch, and none for reorder.
type Outcome struct {
	State            string
	Code             string
	ObservedPolicyID *string
	ObservedListID   *string
	Batch            *broker.BatchResult
}

// ToMap formats Outcome for privilege-broker result reporting with strict ID mutual exclusion.
func (o Outcome) ToMap(p *policy.Proposal) map[string]any {
	out := map[string]any{
		"state": o.State,
		"code":  o.Code,
	}
	if p.IsBatch() {
		if o.Batch != nil {
			out["batch"] = o.Batch
		}
		return out
	}
	if p.IsPolicy() {
		if o.ObservedPolicyID != nil && *o.ObservedPolicyID != "" {
			out["observed_policy_id"] = *o.ObservedPolicyID
		} else {
			out["observed_policy_id"] = nil
		}
	} else if p.IsTrafficList() {
		if o.ObservedListID != nil && *o.ObservedListID != "" {
			out["observed_list_id"] = *o.ObservedListID
		} else {
			out["observed_list_id"] = nil
		}
	}
	return out
}

func makeOutcome(p *policy.Proposal, state, code, observed string) Outcome {
	out := Outcome{State: state, Code: code}
	if observed != "" {
		id := observed
		if p.IsPolicy() {
			out.ObservedPolicyID = &id
		} else if p.IsTrafficList() {
			out.ObservedListID = &id
		}
	}
	return out
}

func outcomeLevel(state string) string {
	switch state {
	case "succeeded":
		return "info"
	case "refused":
		return "warning"
	default:
		return "error"
	}
}

// Execute re-checks, checks grant expiry, dispatches one write (or sequential batch without replay),
// and verifies read-back.
func Execute(ctx context.Context, ctrl *Controller, p *policy.Proposal, expiresAt int64, now func() time.Time) Outcome {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if p != nil && p.IsBatch() {
		return executeBatchWithRecovery(ctx, ctrl, p, expiresAt, now)
	}
	if err := ctrl.Recheck(ctx, p); err != nil {
		code := unifi.CodeOf(err)
		if code == "" {
			code = unifi.CodeRuleUnsupported
		}
		return makeOutcome(p, "refused", code, "")
	}
	if now().UTC().Unix() >= expiresAt {
		return makeOutcome(p, "refused", unifi.CodeGrantExpired, "")
	}
	observed := p.TargetID()
	resp, err := ctrl.Send(ctx, p)
	if err == nil && (p.Operation == policy.OpCreate || p.Operation == policy.OpTrafficListCreate) {
		if rawID, ok := resp["id"].(string); ok {
			if normID, perr := policy.ParseUUID(rawID); perr == nil {
				observed = normID
			}
		}
	}
	// A failed response may follow an applied write. Verify state once without replaying.
	if ok, rbErr := ctrl.ReadBack(ctx, p, observed); rbErr == nil && ok {
		return makeOutcome(p, "succeeded", unifi.CodeVerified, observed)
	}
	return makeOutcome(p, "uncertain", unifi.CodeReadbackUnverified, observed)
}

func executeBatchWithRecovery(ctx context.Context, ctrl *Controller, p *policy.Proposal, expiresAt int64, now func() time.Time) (out Outcome) {
	st := newBatchExecState(p)
	defer func() {
		if recover() != nil {
			if st.writeSent {
				st.markPanicUncertain()
				state, code := classifyBatchOutcome(&st, len(p.Steps))
				out = Outcome{State: state, Code: code, Batch: st.toResult(len(p.Steps))}
			} else {
				out = Outcome{State: "refused", Code: unifi.CodeUpstreamUnavailable}
			}
		}
	}()
	state, code, batch := executeBatch(ctx, ctrl, p, expiresAt, now, true, &st)
	return Outcome{State: state, Code: code, Batch: batch}
}

// Reconcile resolves a previously claimed request through controller reads only.
func Reconcile(ctx context.Context, ctrl *Controller, p *policy.Proposal) Outcome {
	if p != nil && p.IsBatch() {
		return reconcileBatch(ctx, ctrl, p)
	}
	observed := p.TargetID()
	if err := ctrl.checkProposalScope(p); err != nil {
		return makeOutcome(p, "uncertain", unifi.CodeReadbackUnverified, observed)
	}
	if ok, err := ctrl.ReadBack(ctx, p, observed); err == nil && ok {
		return makeOutcome(p, "succeeded", unifi.CodeVerified, observed)
	}
	return makeOutcome(p, "uncertain", unifi.CodeReadbackUnverified, observed)
}

// EmitOutcome writes one structured unifi.executor.outcome JSON record to w.
func EmitOutcome(w io.Writer, phase, requestID string, p *policy.Proposal, out Outcome) {
	if w == nil {
		return
	}
	record := map[string]any{
		"event":      "unifi.executor.outcome",
		"level":      outcomeLevel(out.State),
		"phase":      phase,
		"request_id": requestID,
		"operation":  p.Operation,
		"state":      out.State,
		"code":       out.Code,
	}
	if out.ObservedPolicyID != nil && *out.ObservedPolicyID != "" {
		record["observed_policy_id"] = *out.ObservedPolicyID
	}
	if out.ObservedListID != nil && *out.ObservedListID != "" {
		record["observed_list_id"] = *out.ObservedListID
	}
	if out.Batch != nil {
		record["batch"] = out.Batch
	}
	// Best-effort stderr structured log write.
	_ = runtime.WriteJSONLine(w, record)
}

// EmitError writes one structured unifi.executor.error JSON record to w.
func EmitError(w io.Writer, code string, httpStatus int, requestID string) {
	if w == nil {
		return
	}
	record := map[string]any{
		"event": "unifi.executor.error",
		"level": "error",
		"code":  code,
	}
	if httpStatus > 0 {
		record["http_status"] = httpStatus
	}
	if requestID != "" {
		record["request_id"] = requestID
	}
	// Best-effort stderr structured log write.
	_ = runtime.WriteJSONLine(w, record)
}

func emitBrokerState(w io.Writer, state, code string, httpStatus int) {
	if w == nil {
		return
	}
	level := "info"
	if state == "unreachable" {
		level = "error"
	}
	record := map[string]any{
		"event": "unifi.executor.broker",
		"level": level,
		"state": state,
	}
	if code != "" {
		record["code"] = code
	}
	if httpStatus > 0 {
		record["http_status"] = httpStatus
	}
	// Best-effort stderr structured log write.
	_ = runtime.WriteJSONLine(w, record)
}

// RunReady drains the broker's bounded approved and recovery queues once without aborting early.
// It returns exit code 0 only when Work succeeded, no per-request error occurred, and no outcome
// was failed or uncertain in either execute or reconcile. Otherwise it returns exit code 1.
func RunReady(ctx context.Context, brk Broker, ctrl *Controller, identity string, pub ed25519.PublicKey, stderr io.Writer, now func() time.Time) (int, error) {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	ready, recoverIDs, err := brk.Work(ctx)
	if err != nil {
		return 1, err
	}
	hadFailure := false
	for _, reqID := range ready {
		claim, err := brk.Claim(ctx, reqID)
		if err != nil {
			if _, isAPI := errors.AsType[*unifi.APIError](err); !isAPI {
				return 1, err
			}
			hadFailure = true
			emitAPIError(stderr, err, reqID)
			continue
		}
		proposal, expiresAt, err := broker.VerifyClaim(claim, reqID, identity, pub, now)
		if err != nil {
			hadFailure = true
			emitAPIError(stderr, err, reqID)
			continue
		}
		out := Execute(ctx, ctrl, proposal, expiresAt, now)
		EmitOutcome(stderr, "execute", reqID, proposal, out)
		if out.State == "failed" || out.State == "uncertain" {
			hadFailure = true
		}
		if err := brk.Report(ctx, reqID, out.ToMap(proposal)); err != nil {
			if _, isAPI := errors.AsType[*unifi.APIError](err); !isAPI {
				return 1, err
			}
			hadFailure = true
			emitAPIError(stderr, err, reqID)
		}
	}
	for _, reqID := range recoverIDs {
		proposal, err := brk.Recovery(ctx, reqID)
		if err != nil {
			if _, isAPI := errors.AsType[*unifi.APIError](err); !isAPI {
				return 1, err
			}
			hadFailure = true
			emitAPIError(stderr, err, reqID)
			continue
		}
		out := Reconcile(ctx, ctrl, proposal)
		EmitOutcome(stderr, "reconcile", reqID, proposal, out)
		if out.State == "failed" || out.State == "uncertain" {
			hadFailure = true
		}
		if err := brk.Report(ctx, reqID, out.ToMap(proposal)); err != nil {
			if _, isAPI := errors.AsType[*unifi.APIError](err); !isAPI {
				return 1, err
			}
			hadFailure = true
			emitAPIError(stderr, err, reqID)
		}
	}
	if hadFailure {
		return 1, nil
	}
	return 0, nil
}

func emitAPIError(w io.Writer, err error, requestID string) {
	if apiErr, ok := errors.AsType[*unifi.APIError](err); ok {
		EmitError(w, apiErr.Code, apiErr.HTTPStatus, requestID)
		return
	}
	EmitError(w, unifi.CodeUpstreamUnavailable, 0, requestID)
}

// ServeConfig configures daemon polling mode for Serve.
type ServeConfig struct {
	Broker         Broker
	Controller     *Controller
	Identity       string
	PublicKey      ed25519.PublicKey
	Interval       time.Duration
	RepeatInterval time.Duration
	Stderr         io.Writer
	Notify         func(state string) bool
	Now            func() time.Time
	Wait           func(ctx context.Context, d time.Duration) bool
}

// Serve polls the broker queue until ctx cancels, reporting reachability state changes,
// systemd STATUS=/READY=1/WATCHDOG=1/STOPPING=1, and rate-limited repeat pass errors.
// Unexpected non-APIError failures return immediately without WATCHDOG=1 or STOPPING=1.
func Serve(ctx context.Context, cfg ServeConfig) error {
	if cfg.Interval < time.Second || cfg.Interval > 60*time.Second {
		return errors.New("poll interval must be between 1 and 60 seconds")
	}
	repeat := cfg.RepeatInterval
	if repeat <= 0 {
		repeat = DefaultRepeatInterval
	}
	now := cfg.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	notify := cfg.Notify
	if notify == nil {
		notify = func(string) bool { return false }
	}
	wait := cfg.Wait
	if wait == nil {
		wait = func(ctx context.Context, d time.Duration) bool {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return false
			case <-timer.C:
				return true
			}
		}
	}

	notify("READY=1")
	var (
		reachState  string
		lastOK      time.Time
		lastErrKey  string
		lastErrTime time.Time
	)
	for {
		if ctx.Err() != nil {
			notify("STOPPING=1")
			return nil
		}
		_, err := RunReady(ctx, cfg.Broker, cfg.Controller, cfg.Identity, cfg.PublicKey, cfg.Stderr, now)
		ts := now().UTC()
		if err != nil {
			if ctx.Err() != nil {
				notify("STOPPING=1")
				return nil
			}
			apiErr, isAPI := errors.AsType[*unifi.APIError](err)
			if !isAPI {
				// Omit WATCHDOG=1 and STOPPING=1 so systemd restarts on unexpected fatal errors.
				return err
			}
			if reachState != "unreachable" {
				reachState = "unreachable"
				emitBrokerState(cfg.Stderr, "unreachable", apiErr.Code, apiErr.HTTPStatus)
			}
			errKey := fmt.Sprintf("%s:%d", apiErr.Code, apiErr.HTTPStatus)
			if errKey != lastErrKey || ts.Sub(lastErrTime) >= repeat {
				EmitError(cfg.Stderr, apiErr.Code, apiErr.HTTPStatus, "")
				lastErrKey = errKey
				lastErrTime = ts
			}
			lastOKStr := "none"
			if !lastOK.IsZero() {
				lastOKStr = lastOK.Format(time.RFC3339)
			}
			notify(fmt.Sprintf("STATUS=broker=unreachable last_ok=%s last_error=%s", lastOKStr, apiErr.Code))
		} else {
			lastOK = ts
			if reachState != "reachable" {
				reachState = "reachable"
				emitBrokerState(cfg.Stderr, "reachable", "", 0)
			}
			lastErrKey = ""
			lastErrTime = time.Time{}
			notify("STATUS=broker=reachable last_ok=" + lastOK.Format(time.RFC3339))
		}
		notify("WATCHDOG=1")
		if !wait(ctx, cfg.Interval) {
			notify("STOPPING=1")
			return nil
		}
	}
}
