package firewall

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/broker"
	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

// BatchStepInput is the caller input for one step in a policy_batch request.
type BatchStepInput struct {
	Op        string
	ClientRef string
	Rule      map[string]any
	PolicyID  string
	Edit      map[string]any
}

type batchExecState struct {
	writeSent    bool
	activeStep   int
	activeOrder  bool
	steps        []broker.BatchStepResult
	created      []broker.BatchCreatedID
	updated      []string
	deleted      []string
	attempted    int
	verified     int
	failedIdx    *int
	reorderState string
}

func newBatchExecState(p *policy.Proposal) batchExecState {
	reorderState := "none"
	if p.HasAfterOrder {
		reorderState = "not_attempted"
	}
	steps := make([]broker.BatchStepResult, len(p.Steps))
	for i, step := range p.Steps {
		var clientRef *string
		if step.Op == policy.OpCreate && step.ClientRef != "" {
			r := step.ClientRef
			clientRef = &r
		}
		var polID *string
		if step.PolicyID != "" {
			id := step.PolicyID
			polID = &id
		}
		steps[i] = broker.BatchStepResult{
			Index:     i,
			Op:        step.Op,
			ClientRef: clientRef,
			PolicyID:  polID,
			Status:    "not_attempted",
		}
	}
	return batchExecState{
		activeStep:   -1,
		steps:        steps,
		created:      make([]broker.BatchCreatedID, 0),
		updated:      make([]string, 0),
		deleted:      make([]string, 0),
		reorderState: reorderState,
	}
}

func (s *batchExecState) toResult(total int) *broker.BatchResult {
	return &broker.BatchResult{
		CreatedPolicyIDs: s.created,
		UpdatedPolicyIDs: s.updated,
		DeletedPolicyIDs: s.deleted,
		ReorderStatus:    s.reorderState,
		StepsTotal:       total,
		StepsAttempted:   s.attempted,
		StepsVerified:    s.verified,
		FailedStepIndex:  s.failedIdx,
		Steps:            s.steps,
	}
}

func (s *batchExecState) markPanicUncertain() {
	if s.activeStep >= 0 && s.activeStep < len(s.steps) {
		s.steps[s.activeStep].Status = "uncertain"
		idx := s.activeStep
		s.failedIdx = &idx
		s.activeStep = -1
	}
	if s.activeOrder {
		s.reorderState = "uncertain"
		s.activeOrder = false
	}
}

func classifyBatchOutcome(st *batchExecState, total int) (state, code string) {
	reorderOK := st.reorderState == "none" || st.reorderState == "verified" || st.reorderState == "skipped_already_matched"
	if st.verified == total && reorderOK {
		return "succeeded", unifi.CodeVerified
	}
	if st.verified == 0 && st.attempted == 1 && (st.reorderState == "none" || st.reorderState == "not_attempted") {
		return "uncertain", unifi.CodeReadbackUnverified
	}
	return "uncertain", unifi.CodeBatchPartialUncertain
}

// BatchPreview resolves live ordering and snapshots for one directed zone pair and returns
// a validated canonical policy_batch Proposal without issuing any controller writes.
func (c *Controller) BatchPreview(
	ctx context.Context,
	siteID, srcZone, dstZone string,
	steps []BatchStepInput,
	afterOrder *policy.RuleOrder,
	reason string,
) (*policy.Proposal, error) {
	normSite, err := policy.ParseUUID(siteID)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "site_id must be a UUID")
	}
	normSrc, err := policy.ParseUUID(srcZone)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "source_zone must be a UUID")
	}
	normDst, err := policy.ParseUUID(dstZone)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "destination_zone must be a UUID")
	}
	if len(steps) < 1 || len(steps) > policy.MaxBatchSteps {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "steps must contain between 1 and 20 items")
	}
	target := policy.RuleTarget{SiteID: normSite, SourceZone: normSrc, DestinationZone: normDst}
	if err := policy.CheckPolicy(c.scope, c.opts, target, ""); err != nil {
		return nil, targetRefused(err)
	}
	if afterOrder != nil {
		if err := policy.CheckReorder(c.scope, c.opts, target); err != nil {
			return nil, targetRefused(err)
		}
	}
	beforeOrder, err := c.Order(ctx, target)
	if err != nil {
		return nil, err
	}

	seenRefs := make(map[string]struct{})
	seenPolIDs := make(map[string]struct{})
	createdRefs := make([]string, 0)
	deletedIDs := make([]string, 0)
	rawSteps := make([]any, 0, len(steps))

	for _, in := range steps {
		switch in.Op {
		case policy.OpCreate:
			var refVal any
			if in.ClientRef != "" {
				normRef, err := policy.ParseClientRef(in.ClientRef)
				if err != nil {
					return nil, unifi.NewError(unifi.CodeInputInvalid, "client_ref must match ref:[a-z0-9][a-z0-9_-]{0,59}")
				}
				if _, dup := seenRefs[normRef]; dup {
					return nil, unifi.NewError(unifi.CodeInputInvalid, "duplicate client_ref in batch")
				}
				seenRefs[normRef] = struct{}{}
				createdRefs = append(createdRefs, normRef)
				refVal = normRef
			} else if afterOrder != nil {
				return nil, unifi.NewError(unifi.CodeInputInvalid, "create steps require client_ref when after_order is set")
			}
			after, err := policy.CreateRuleBody(in.Rule)
			if err != nil {
				return nil, unifi.NewError(unifi.CodeInputInvalid, err.Error())
			}
			bodyTarget, err := extractBodyTarget(normSite, after)
			if err != nil {
				return nil, err
			}
			if bodyTarget != target {
				return nil, unifi.NewError(unifi.CodeTargetRefused, "batch step leaves the approved zone pair")
			}
			if err := c.checkReferences(ctx, normSite, after); err != nil {
				return nil, err
			}
			rawSteps = append(rawSteps, map[string]any{
				"op":         policy.OpCreate,
				"client_ref": refVal,
				"after":      after,
			})
		case policy.OpUpdate:
			normPol, err := policy.ParseUUID(in.PolicyID)
			if err != nil {
				return nil, unifi.NewError(unifi.CodeInputInvalid, "policy_id must be a UUID")
			}
			if _, dup := seenPolIDs[normPol]; dup {
				return nil, unifi.NewError(unifi.CodeInputInvalid, "duplicate policy_id in batch")
			}
			seenPolIDs[normPol] = struct{}{}
			before, err := c.Rule(ctx, normSite, normPol)
			if err != nil {
				return nil, err
			}
			polTarget, err := userTarget(normSite, normPol, before)
			if err != nil {
				return nil, err
			}
			if polTarget != target {
				return nil, unifi.NewError(unifi.CodeTargetRefused, "batch step leaves the approved zone pair")
			}
			if err := policy.CheckPolicy(c.scope, c.opts, target, normPol); err != nil {
				return nil, targetRefused(err)
			}
			if beforeOrder.Without(normPol).Equal(beforeOrder) {
				return nil, unifi.NewError(unifi.CodeTargetRefused, "policy is absent from the user-defined ordering")
			}
			current, err := supportedBody(before)
			if err != nil {
				return nil, err
			}
			after, err := policy.ApplyEdit(current, in.Edit)
			if err != nil {
				return nil, unifi.NewError(unifi.CodeInputInvalid, "the edited rule is invalid: "+err.Error())
			}
			same, err := policy.EqualNormalized(after, current)
			if err != nil {
				return nil, unifi.NewError(unifi.CodeRuleUnsupported, "controller rule could not be compared")
			}
			if same {
				return nil, unifi.NewError(unifi.CodeInputInvalid, "the edit does not change the rule")
			}
			afterTarget, err := extractBodyTarget(normSite, after)
			if err != nil {
				return nil, err
			}
			if afterTarget != target {
				return nil, unifi.NewError(unifi.CodeTargetRefused, "batch step leaves the approved zone pair")
			}
			if err := c.checkReferences(ctx, normSite, after); err != nil {
				return nil, err
			}
			rawSteps = append(rawSteps, map[string]any{
				"op":        policy.OpUpdate,
				"policy_id": normPol,
				"before":    before,
				"after":     after,
			})
		case policy.OpDelete:
			normPol, err := policy.ParseUUID(in.PolicyID)
			if err != nil {
				return nil, unifi.NewError(unifi.CodeInputInvalid, "policy_id must be a UUID")
			}
			if _, dup := seenPolIDs[normPol]; dup {
				return nil, unifi.NewError(unifi.CodeInputInvalid, "duplicate policy_id in batch")
			}
			seenPolIDs[normPol] = struct{}{}
			before, err := c.Rule(ctx, normSite, normPol)
			if err != nil {
				return nil, err
			}
			polTarget, err := userTarget(normSite, normPol, before)
			if err != nil {
				return nil, err
			}
			if polTarget != target {
				return nil, unifi.NewError(unifi.CodeTargetRefused, "batch step leaves the approved zone pair")
			}
			if err := policy.CheckPolicy(c.scope, c.opts, target, normPol); err != nil {
				return nil, targetRefused(err)
			}
			if beforeOrder.Without(normPol).Equal(beforeOrder) {
				return nil, unifi.NewError(unifi.CodeTargetRefused, "policy is absent from the user-defined ordering")
			}
			deletedIDs = append(deletedIDs, normPol)
			rawSteps = append(rawSteps, map[string]any{
				"op":        policy.OpDelete,
				"policy_id": normPol,
				"before":    before,
				"after":     nil,
			})
		default:
			return nil, unifi.NewError(unifi.CodeInputInvalid, "unsupported batch step operation")
		}
	}

	var afterOrderMap any
	if afterOrder != nil {
		afterOrderMap = orderToMap(*afterOrder)
	}
	rawProposal := map[string]any{
		"operation":    policy.OpPolicyBatch,
		"target":       targetToMap(target),
		"before_order": orderToMap(beforeOrder),
		"steps":        rawSteps,
		"after_order":  afterOrderMap,
		"reason":       reason,
	}
	canonical, err := policy.CanonicalJSON(rawProposal)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "proposal cannot be encoded as canonical JSON")
	}
	if len(canonical) > broker.MaxProposalBytes {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "the proposal exceeds the broker's 32 KiB limit")
	}
	proposal, err := policy.ParseProposal(rawProposal)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, err.Error())
	}
	if proposal.HasAfterOrder {
		if err := policy.CheckBatchReorderPositions(c.scope, c.opts, beforeOrder, proposal.AfterOrder, createdRefs, deletedIDs); err != nil {
			return nil, targetRefused(err)
		}
	}
	return proposal, nil
}

// RecheckBatch performs all zero-write pre-flight checks on a policy_batch proposal before step 0.
func (c *Controller) RecheckBatch(ctx context.Context, p *policy.Proposal) error {
	if p == nil || !p.IsBatch() {
		return unifi.NewError(unifi.CodeTargetRefused, "proposal is required")
	}
	if len(p.Steps) < 1 || len(p.Steps) > policy.MaxBatchSteps {
		return unifi.NewError(unifi.CodeInputInvalid, "steps must contain between 1 and 20 items")
	}
	raw := p.ToMap()
	canonical, err := policy.CanonicalJSON(raw)
	if err != nil {
		return unifi.NewError(unifi.CodeInputInvalid, "proposal cannot be encoded as canonical JSON")
	}
	if len(canonical) > broker.MaxProposalBytes {
		return unifi.NewError(unifi.CodeInputInvalid, "the proposal exceeds the broker's 32 KiB limit")
	}
	// Check enabled: false before ParseProposal so a tampered create returns UNIFI_TARGET_REFUSED.
	for _, step := range p.Steps {
		if step.Op == policy.OpCreate {
			if step.After == nil {
				return unifi.NewError(unifi.CodeTargetRefused, "the proposal carries no replacement body")
			}
			if enabled, ok := step.After["enabled"].(bool); !ok || enabled {
				return unifi.NewError(unifi.CodeTargetRefused, "a created rule must start disabled")
			}
		}
	}
	if err := c.checkBatchScope(p); err != nil {
		return err
	}
	validated, err := policy.ParseProposal(raw)
	if err != nil {
		return unifi.NewError(unifi.CodeInputInvalid, err.Error())
	}
	createdRefs, deletedIDs := collectBatchRefsAndDeletes(validated.Steps)
	if validated.HasAfterOrder {
		if err := policy.CheckBatchReorderPositions(c.scope, c.opts, validated.Order, validated.AfterOrder, createdRefs, deletedIDs); err != nil {
			return targetRefused(err)
		}
	}

	liveOrder, err := c.Order(ctx, validated.Target)
	if err != nil {
		return err
	}
	if !liveOrder.Equal(validated.Order) {
		return unifi.NewError(unifi.CodePolicyChanged, "rule order changed since the approved preview")
	}

	for _, step := range validated.Steps {
		switch step.Op {
		case policy.OpCreate:
			body, err := approvedBodyFor(validated.Target, step.After)
			if err != nil {
				return err
			}
			if enabled, ok := body["enabled"].(bool); !ok || enabled {
				return unifi.NewError(unifi.CodeTargetRefused, "a created rule must start disabled")
			}
			if err := c.checkReferences(ctx, validated.Target.SiteID, body); err != nil {
				return err
			}
		case policy.OpUpdate, policy.OpDelete:
			if step.PolicyID == "" || step.Before == nil {
				return unifi.NewError(unifi.CodeTargetRefused, "a current rule is required")
			}
			current, err := c.Rule(ctx, validated.Target.SiteID, step.PolicyID)
			if err != nil {
				return err
			}
			target, err := userTarget(validated.Target.SiteID, step.PolicyID, current)
			if err != nil {
				return err
			}
			if !canonicalEqual(current, step.Before) || target != validated.Target {
				return unifi.NewError(unifi.CodePolicyChanged, "rule changed since the approved preview")
			}
			if validated.Order.Without(step.PolicyID).Equal(validated.Order) {
				return unifi.NewError(unifi.CodeTargetRefused, "approved ordering does not include the target")
			}
			if step.Op == policy.OpUpdate {
				after, err := approvedBodyFor(validated.Target, step.After)
				if err != nil {
					return err
				}
				currBody, err := supportedBody(current)
				if err != nil {
					return err
				}
				same, err := policy.EqualNormalized(after, currBody)
				if err != nil {
					return unifi.NewError(unifi.CodeRuleUnsupported, "controller rule could not be compared")
				}
				if same {
					return unifi.NewError(unifi.CodeTargetRefused, "the approved edit does not change the rule")
				}
				if err := c.checkReferences(ctx, validated.Target.SiteID, after); err != nil {
					return err
				}
			} else if step.After != nil {
				return unifi.NewError(unifi.CodeTargetRefused, "delete must describe removal")
			}
		}
	}
	return nil
}

func (c *Controller) checkBatchScope(p *policy.Proposal) error {
	if err := policy.CheckPolicy(c.scope, c.opts, p.Target, ""); err != nil {
		return targetRefused(err)
	}
	for _, step := range p.Steps {
		if step.Op == policy.OpUpdate || step.Op == policy.OpDelete {
			if err := policy.CheckPolicy(c.scope, c.opts, p.Target, step.PolicyID); err != nil {
				return targetRefused(err)
			}
		}
	}
	if p.HasAfterOrder {
		if err := policy.CheckReorder(c.scope, c.opts, p.Target); err != nil {
			return targetRefused(err)
		}
	}
	return nil
}

func collectBatchRefsAndDeletes(steps []policy.BatchStep) (createdRefs, deletedIDs []string) {
	createdRefs = make([]string, 0)
	deletedIDs = make([]string, 0)
	for _, step := range steps {
		switch step.Op {
		case policy.OpCreate:
			if step.ClientRef != "" {
				createdRefs = append(createdRefs, step.ClientRef)
			}
		case policy.OpDelete:
			deletedIDs = append(deletedIDs, step.PolicyID)
		}
	}
	return createdRefs, deletedIDs
}

func executeBatch(
	ctx context.Context,
	ctrl *Controller,
	p *policy.Proposal,
	expiresAt int64,
	now func() time.Time,
	checkExpiry bool,
	st *batchExecState,
) (state, code string, res *broker.BatchResult) {
	if err := ctrl.RecheckBatch(ctx, p); err != nil {
		c := unifi.CodeOf(err)
		if c == "" {
			c = unifi.CodeRuleUnsupported
		}
		return "refused", c, nil
	}
	if checkExpiry && now().UTC().Unix() >= expiresAt {
		return "refused", unifi.CodeGrantExpired, nil
	}

	expectedOrder := p.Order
	createdByRef := make(map[string]string)

	for i, step := range p.Steps {
		if checkExpiry && now().UTC().Unix() >= expiresAt {
			if !st.writeSent {
				return "refused", unifi.CodeGrantExpired, nil
			}
			idx := i
			st.failedIdx = &idx
			break
		}
		st.writeSent = true
		st.activeStep = i
		st.attempted++
		unifi.MarkWriteAttempted(ctx)

		var (
			resp     map[string]any
			writeErr error
		)
		switch step.Op {
		case policy.OpCreate:
			resp, writeErr = ctrl.api.Request(ctx, http.MethodPost, policyPath(p.Target.SiteID, ""), nil, step.After)
		case policy.OpUpdate:
			resp, writeErr = ctrl.api.Request(ctx, http.MethodPut, policyPath(p.Target.SiteID, step.PolicyID), nil, step.After)
		case policy.OpDelete:
			resp, writeErr = ctrl.api.Request(ctx, http.MethodDelete, policyPath(p.Target.SiteID, step.PolicyID), nil, nil)
		}
		observed := step.PolicyID
		if writeErr == nil && step.Op == policy.OpCreate {
			if rawID, ok := resp["id"].(string); ok {
				if normID, perr := policy.ParseUUID(rawID); perr == nil {
					observed = normID
					idCopy := normID
					st.steps[i].PolicyID = &idCopy
					if step.ClientRef != "" {
						createdByRef[step.ClientRef] = normID
					}
				}
			}
		}
		if writeErr != nil {
			st.steps[i].Status = "uncertain"
			idx := i
			st.failedIdx = &idx
			st.activeStep = -1
			break
		}

		obsOrder, ok, rbErr := ctrl.readBackPolicyStep(ctx, p.Target, expectedOrder, step.Op, observed, step.After)
		if rbErr != nil || !ok {
			st.steps[i].Status = "uncertain"
			idx := i
			st.failedIdx = &idx
			st.activeStep = -1
			break
		}

		st.steps[i].Status = "verified"
		st.verified++
		st.activeStep = -1
		switch step.Op {
		case policy.OpCreate:
			expectedOrder = obsOrder
			var refPtr *string
			if step.ClientRef != "" {
				r := step.ClientRef
				refPtr = &r
			}
			st.created = append(st.created, broker.BatchCreatedID{
				StepIndex: i,
				ClientRef: refPtr,
				PolicyID:  observed,
			})
		case policy.OpUpdate:
			st.updated = append(st.updated, observed)
		case policy.OpDelete:
			expectedOrder = obsOrder
			st.deleted = append(st.deleted, observed)
		}
	}

	if st.failedIdx == nil && p.HasAfterOrder {
		resolvedOrder, ok := resolveBatchOrder(p.AfterOrder, createdByRef, expectedOrder)
		if !ok {
			st.reorderState = "uncertain"
		} else if resolvedOrder.Equal(expectedOrder) {
			st.reorderState = "skipped_already_matched"
		} else if checkExpiry && now().UTC().Unix() >= expiresAt {
			st.reorderState = "not_attempted"
		} else {
			st.activeOrder = true
			_, wErr := ctrl.api.Request(
				ctx,
				http.MethodPut,
				policyPath(p.Target.SiteID, "")+"/ordering",
				zoneQuery(p.Target),
				map[string]any{"orderedFirewallPolicyIds": orderToMap(resolvedOrder)},
			)
			if wErr != nil {
				st.reorderState = "uncertain"
			} else if obsOrder, oErr := ctrl.Order(ctx, p.Target); oErr == nil && obsOrder.Equal(resolvedOrder) {
				st.reorderState = "verified"
			} else {
				st.reorderState = "uncertain"
			}
			st.activeOrder = false
		}
	}

	state, code = classifyBatchOutcome(st, len(p.Steps))
	return state, code, st.toResult(len(p.Steps))
}

func resolveBatchOrder(afterOrder policy.RuleOrder, createdByRef map[string]string, expectedOrder policy.RuleOrder) (policy.RuleOrder, bool) {
	resolve := func(in []string) ([]string, bool) {
		out := make([]string, 0, len(in))
		for _, entry := range in {
			if id, isRef := createdByRef[entry]; isRef {
				out = append(out, id)
				continue
			}
			norm, err := policy.ParseUUID(entry)
			if err != nil {
				return nil, false
			}
			out = append(out, norm)
		}
		return out, true
	}
	before, okB := resolve(afterOrder.BeforeSystemDefined)
	after, okA := resolve(afterOrder.AfterSystemDefined)
	if !okB || !okA {
		return policy.RuleOrder{}, false
	}
	resolved := policy.RuleOrder{BeforeSystemDefined: before, AfterSystemDefined: after}
	if err := resolved.VerifyUnique(); err != nil {
		return policy.RuleOrder{}, false
	}
	expIDs := expectedOrder.IDs()
	resIDs := resolved.IDs()
	if len(expIDs) != len(resIDs) {
		return policy.RuleOrder{}, false
	}
	expSet := make(map[string]struct{}, len(expIDs))
	for _, id := range expIDs {
		expSet[strings.ToLower(id)] = struct{}{}
	}
	for _, id := range resIDs {
		if _, exists := expSet[strings.ToLower(id)]; !exists {
			return policy.RuleOrder{}, false
		}
	}
	return resolved, true
}

// reconcileBatch resolves a previously claimed policy_batch request using GET calls only.
func reconcileBatch(ctx context.Context, ctrl *Controller, p *policy.Proposal) Outcome {
	st := newBatchExecState(p)
	if err := ctrl.checkBatchScope(p); err != nil {
		for i := range st.steps {
			st.steps[i].Status = "uncertain"
		}
		st.attempted = len(st.steps)
		if p.HasAfterOrder {
			st.reorderState = "uncertain"
		}
		idx := 0
		st.failedIdx = &idx
		return Outcome{State: "uncertain", Code: unifi.CodeReadbackUnverified, Batch: st.toResult(len(p.Steps))}
	}

	hasCreate := slices.ContainsFunc(p.Steps, func(s policy.BatchStep) bool { return s.Op == policy.OpCreate })
	deletedSet := make(map[string]struct{})
	var firstFailed *int

	for i, step := range p.Steps {
		st.attempted++
		switch step.Op {
		case policy.OpCreate:
			// Phase 2 does not persist controller-assigned UUIDs for lost create responses.
			st.steps[i].Status = "uncertain"
			st.steps[i].PolicyID = nil
			if firstFailed == nil {
				idx := i
				firstFailed = &idx
			}
		case policy.OpUpdate:
			ok, err := ctrl.policyMatchesBody(ctx, p.Target, step.PolicyID, step.After)
			if err == nil && ok {
				st.steps[i].Status = "verified"
				st.verified++
				st.updated = append(st.updated, step.PolicyID)
			} else {
				st.steps[i].Status = "uncertain"
				if firstFailed == nil {
					idx := i
					firstFailed = &idx
				}
			}
		case policy.OpDelete:
			deletedSet[strings.ToLower(step.PolicyID)] = struct{}{}
			_, err := ctrl.Rule(ctx, p.Target.SiteID, step.PolicyID)
			if unifi.CodeOf(err) == unifi.CodeAPIUnsupported {
				st.steps[i].Status = "verified"
				st.verified++
				st.deleted = append(st.deleted, step.PolicyID)
			} else {
				st.steps[i].Status = "uncertain"
				if firstFailed == nil {
					idx := i
					firstFailed = &idx
				}
			}
		}
	}

	st.failedIdx = firstFailed
	if hasCreate {
		if p.HasAfterOrder {
			st.reorderState = "uncertain"
		}
		code := unifi.CodeReadbackUnverified
		if st.verified >= 1 {
			code = unifi.CodeBatchPartialUncertain
		}
		return Outcome{State: "uncertain", Code: code, Batch: st.toResult(len(p.Steps))}
	}

	wantOrder := p.AfterOrder
	if !p.HasAfterOrder {
		wantOrder = orderExcluding(p.Order, deletedSet)
	}
	obsOrder, orderErr := ctrl.Order(ctx, p.Target)
	orderOK := orderErr == nil && obsOrder.Equal(wantOrder)
	if p.HasAfterOrder {
		if orderOK {
			st.reorderState = "verified"
		} else {
			st.reorderState = "uncertain"
		}
	} else {
		st.reorderState = "none"
	}

	if st.verified == len(p.Steps) && orderOK {
		st.failedIdx = nil
		return Outcome{State: "succeeded", Code: unifi.CodeVerified, Batch: st.toResult(len(p.Steps))}
	}
	code := unifi.CodeReadbackUnverified
	if st.verified >= 1 {
		code = unifi.CodeBatchPartialUncertain
	}
	return Outcome{State: "uncertain", Code: code, Batch: st.toResult(len(p.Steps))}
}

func orderExcluding(order policy.RuleOrder, excluded map[string]struct{}) policy.RuleOrder {
	filter := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, id := range in {
			if _, drop := excluded[strings.ToLower(id)]; !drop {
				out = append(out, id)
			}
		}
		return out
	}
	return policy.RuleOrder{
		BeforeSystemDefined: filter(order.BeforeSystemDefined),
		AfterSystemDefined:  filter(order.AfterSystemDefined),
	}
}
