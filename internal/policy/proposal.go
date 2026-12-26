package policy

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Supported proposal operation names matching privilege-broker.
const (
	OpCreate            = "create"
	OpUpdate            = "update"
	OpDelete            = "delete"
	OpReorder           = "reorder"
	OpPolicyBatch       = "policy_batch"
	OpTrafficListCreate = "traffic_list_create"
	OpTrafficListUpdate = "traffic_list_update"
	OpTrafficListDelete = "traffic_list_delete"
	// MaxBatchSteps bounds the number of steps in one policy_batch proposal.
	MaxBatchSteps = 20
	// MaxBatchProposalBytes bounds canonical JSON encoding of a policy_batch proposal at 32 KiB.
	MaxBatchProposalBytes = 32768
)

var (
	clientRefRegexp        = regexp.MustCompile(`^ref:[a-z0-9][a-z0-9_-]{0,59}$`)
	policyProposalKeys     = allowKeys("operation", "target", "policy_id", "before", "after", "order", "reason")
	reorderProposalKeys    = allowKeys("operation", "target", "order", "after_order", "reason")
	batchProposalKeys      = allowKeys("operation", "target", "before_order", "steps", "after_order", "reason")
	batchCreateStepKeys    = allowKeys("op", "client_ref", "after")
	batchChangeStepKeys    = allowKeys("op", "policy_id", "before", "after")
	listProposalKeys       = allowKeys("operation", "site_id", "list_id", "before", "after", "reason")
	ruleTargetKeys         = allowKeys("site_id", "source_zone", "destination_zone")
	ruleOrderKeys          = allowKeys("beforeSystemDefined", "afterSystemDefined")
	listWriteKeys          = allowKeys("name", "type", "items")
	listBeforeKeys         = allowKeys("id", "name", "type", "items")
	policyResponseOnlyKeys = []string{"id", "index", "metadata"}
)

// ParseClientRef validates a symbolic create-step placeholder (disjoint from UUIDs).
func ParseClientRef(s string) (string, error) {
	if !clientRefRegexp.MatchString(s) {
		return "", schemaErr("", "must match ref:[a-z0-9][a-z0-9_-]{0,59}")
	}
	return s, nil
}

// BatchStep is one ordered create, update, or delete step inside a policy_batch proposal.
type BatchStep struct {
	Op        string
	ClientRef string
	PolicyID  string
	Before    map[string]any
	After     map[string]any
}

// Proposal is the validated typed representation of any broker or direct mutation proposal.
type Proposal struct {
	Operation     string
	Target        RuleTarget
	SiteID        string
	PolicyID      string
	ListID        string
	Before        map[string]any
	After         map[string]any
	Order         RuleOrder
	AfterOrder    RuleOrder
	HasAfterOrder bool
	Steps         []BatchStep
	Reason        string
}

// IsPolicy reports whether p is a firewall policy create, update, or delete proposal.
func (p *Proposal) IsPolicy() bool {
	return p.Operation == OpCreate || p.Operation == OpUpdate || p.Operation == OpDelete
}

// IsReorder reports whether p is a firewall policy reorder proposal.
func (p *Proposal) IsReorder() bool {
	return p.Operation == OpReorder
}

// IsBatch reports whether p is a multi-step firewall policy batch proposal.
func (p *Proposal) IsBatch() bool {
	return p.Operation == OpPolicyBatch
}

// IsTrafficList reports whether p is a traffic matching list create, update, or delete proposal.
func (p *Proposal) IsTrafficList() bool {
	return p.Operation == OpTrafficListCreate || p.Operation == OpTrafficListUpdate || p.Operation == OpTrafficListDelete
}

// TargetID returns PolicyID for policy ops, ListID for traffic-list ops, or "" for reorder.
func (p *Proposal) TargetID() string {
	if p.IsTrafficList() {
		return p.ListID
	}
	if p.IsPolicy() {
		return p.PolicyID
	}
	return ""
}

// ToMap returns the proposal serialized into its broker-compatible JSON map.
func (p *Proposal) ToMap() map[string]any {
	orderMap := func(o RuleOrder) map[string]any {
		before := make([]any, len(o.BeforeSystemDefined))
		for i, id := range o.BeforeSystemDefined {
			before[i] = id
		}
		after := make([]any, len(o.AfterSystemDefined))
		for i, id := range o.AfterSystemDefined {
			after[i] = id
		}
		return map[string]any{
			"beforeSystemDefined": before,
			"afterSystemDefined":  after,
		}
	}
	targetMap := func(t RuleTarget) map[string]any {
		return map[string]any{
			"site_id":          t.SiteID,
			"source_zone":      t.SourceZone,
			"destination_zone": t.DestinationZone,
		}
	}
	if p.IsReorder() {
		return map[string]any{
			"operation":   p.Operation,
			"target":      targetMap(p.Target),
			"order":       orderMap(p.Order),
			"after_order": orderMap(p.AfterOrder),
			"reason":      p.Reason,
		}
	}
	if p.IsBatch() {
		steps := make([]any, 0, len(p.Steps))
		for _, step := range p.Steps {
			switch step.Op {
			case OpCreate:
				var ref any
				if step.ClientRef != "" {
					ref = step.ClientRef
				}
				var after any
				if step.After != nil {
					after = step.After
				}
				steps = append(steps, map[string]any{
					"op":         step.Op,
					"client_ref": ref,
					"after":      after,
				})
			case OpUpdate:
				var before, after any
				if step.Before != nil {
					before = step.Before
				}
				if step.After != nil {
					after = step.After
				}
				steps = append(steps, map[string]any{
					"op":        step.Op,
					"policy_id": step.PolicyID,
					"before":    before,
					"after":     after,
				})
			default:
				var before any
				if step.Before != nil {
					before = step.Before
				}
				steps = append(steps, map[string]any{
					"op":        step.Op,
					"policy_id": step.PolicyID,
					"before":    before,
					"after":     nil,
				})
			}
		}
		var afterOrder any
		if p.HasAfterOrder {
			afterOrder = orderMap(p.AfterOrder)
		}
		return map[string]any{
			"operation":    p.Operation,
			"target":       targetMap(p.Target),
			"before_order": orderMap(p.Order),
			"steps":        steps,
			"after_order":  afterOrder,
			"reason":       p.Reason,
		}
	}
	if p.IsTrafficList() {
		var listID, before, after any
		if p.ListID != "" {
			listID = p.ListID
		}
		if p.Before != nil {
			before = p.Before
		}
		if p.After != nil {
			after = p.After
		}
		return map[string]any{
			"operation": p.Operation,
			"site_id":   p.SiteID,
			"list_id":   listID,
			"before":    before,
			"after":     after,
			"reason":    p.Reason,
		}
	}
	var policyID, before, after any
	if p.PolicyID != "" {
		policyID = p.PolicyID
	}
	if p.Before != nil {
		before = p.Before
	}
	if p.After != nil {
		after = p.After
	}
	return map[string]any{
		"operation": p.Operation,
		"target":    targetMap(p.Target),
		"policy_id": policyID,
		"before":    before,
		"after":     after,
		"order":     orderMap(p.Order),
		"reason":    p.Reason,
	}
}

// ParseProposal strictly validates a proposal map matching Python PROPOSAL_ADAPTER
// (exact keys, known operation, valid UUIDs, unique RuleOrder, valid reorder permutation,
// and per-operation traffic-list shape). Errors report field paths without echoing values.
func ParseProposal(raw map[string]any) (*Proposal, error) {
	if raw == nil {
		return nil, schemaErr("", "proposal must be an object")
	}
	op, err := decodeStrictString(raw["operation"], "operation")
	if err != nil {
		return nil, err
	}
	switch op {
	case OpCreate, OpUpdate, OpDelete:
		return parsePolicyProposal(op, raw)
	case OpReorder:
		return parseReorderProposal(raw)
	case OpPolicyBatch:
		return parseBatchProposal(raw)
	case OpTrafficListCreate, OpTrafficListUpdate, OpTrafficListDelete:
		return parseTrafficListProposal(op, raw)
	default:
		return nil, schemaErr("operation", "unsupported proposal operation")
	}
}

func parseProposalReason(raw any) (string, error) {
	s, err := decodeStrictString(raw, "reason")
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(s)
	n := utf8.RuneCountInString(trimmed)
	if n < 1 || n > 500 {
		return "", schemaErr("reason", "must be 1 to 500 characters")
	}
	return trimmed, nil
}

func requireExactKeys(obj map[string]any, expected map[string]struct{}, path string) error {
	if err := rejectUnknownKeys(obj, expected, path); err != nil {
		return err
	}
	for k := range expected {
		if _, present := obj[k]; !present {
			return schemaErr(joinPath(path, k), "missing required field")
		}
	}
	return nil
}

func parseRuleTargetMap(raw any, path string) (RuleTarget, error) {
	obj, err := requireObject(raw, path)
	if err != nil {
		return RuleTarget{}, err
	}
	if err := requireExactKeys(obj, ruleTargetKeys, path); err != nil {
		return RuleTarget{}, err
	}
	siteID, err := parseUUIDField(obj["site_id"], path+".site_id")
	if err != nil {
		return RuleTarget{}, err
	}
	srcZone, err := parseUUIDField(obj["source_zone"], path+".source_zone")
	if err != nil {
		return RuleTarget{}, err
	}
	dstZone, err := parseUUIDField(obj["destination_zone"], path+".destination_zone")
	if err != nil {
		return RuleTarget{}, err
	}
	return RuleTarget{SiteID: siteID, SourceZone: srcZone, DestinationZone: dstZone}, nil
}

func parseRuleOrderMap(raw any, path string) (RuleOrder, error) {
	obj, err := requireObject(raw, path)
	if err != nil {
		return RuleOrder{}, err
	}
	if err := requireExactKeys(obj, ruleOrderKeys, path); err != nil {
		return RuleOrder{}, err
	}
	before, err := parseOrderSlice(obj["beforeSystemDefined"], path+".beforeSystemDefined")
	if err != nil {
		return RuleOrder{}, err
	}
	after, err := parseOrderSlice(obj["afterSystemDefined"], path+".afterSystemDefined")
	if err != nil {
		return RuleOrder{}, err
	}
	order := RuleOrder{BeforeSystemDefined: before, AfterSystemDefined: after}
	if err := order.VerifyUnique(); err != nil {
		return RuleOrder{}, schemaErr(path, err.Error())
	}
	return order, nil
}

func parseOrderSlice(raw any, path string) ([]string, error) {
	items, err := requireSlice(raw, path, 0, 2000)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(items))
	for i, item := range items {
		norm, err := parseUUIDField(item, joinPath(path, strconv.Itoa(i)))
		if err != nil {
			return nil, err
		}
		out = append(out, norm)
	}
	return out, nil
}

func parseUUIDField(raw any, path string) (string, error) {
	s, err := decodeStrictString(raw, path)
	if err != nil {
		return "", err
	}
	norm, err := ParseUUID(s)
	if err != nil {
		return "", schemaErr(path, err.Error())
	}
	return norm, nil
}

func parseOptionalUUIDField(raw any, path string) (string, error) {
	if raw == nil {
		return "", nil
	}
	return parseUUIDField(raw, path)
}

func parseOptionalObjectField(raw any, path string) (map[string]any, error) {
	if raw == nil {
		return nil, nil
	}
	return requireObject(raw, path)
}

func parsePolicyProposal(op string, raw map[string]any) (*Proposal, error) {
	if err := requireExactKeys(raw, policyProposalKeys, ""); err != nil {
		return nil, err
	}
	target, err := parseRuleTargetMap(raw["target"], "target")
	if err != nil {
		return nil, err
	}
	policyID, err := parseOptionalUUIDField(raw["policy_id"], "policy_id")
	if err != nil {
		return nil, err
	}
	before, err := parseOptionalObjectField(raw["before"], "before")
	if err != nil {
		return nil, err
	}
	after, err := parseOptionalObjectField(raw["after"], "after")
	if err != nil {
		return nil, err
	}
	order, err := parseRuleOrderMap(raw["order"], "order")
	if err != nil {
		return nil, err
	}
	reason, err := parseProposalReason(raw["reason"])
	if err != nil {
		return nil, err
	}
	return &Proposal{
		Operation: op,
		Target:    target,
		SiteID:    target.SiteID,
		PolicyID:  policyID,
		Before:    before,
		After:     after,
		Order:     order,
		Reason:    reason,
	}, nil
}

func parseReorderProposal(raw map[string]any) (*Proposal, error) {
	if err := requireExactKeys(raw, reorderProposalKeys, ""); err != nil {
		return nil, err
	}
	target, err := parseRuleTargetMap(raw["target"], "target")
	if err != nil {
		return nil, err
	}
	order, err := parseRuleOrderMap(raw["order"], "order")
	if err != nil {
		return nil, err
	}
	afterOrder, err := parseRuleOrderMap(raw["after_order"], "after_order")
	if err != nil {
		return nil, err
	}
	if err := ValidateReorder(order, afterOrder); err != nil {
		return nil, schemaErr("after_order", err.Error())
	}
	reason, err := parseProposalReason(raw["reason"])
	if err != nil {
		return nil, err
	}
	return &Proposal{
		Operation:  OpReorder,
		Target:     target,
		SiteID:     target.SiteID,
		Order:      order,
		AfterOrder: afterOrder,
		Reason:     reason,
	}, nil
}

func parseBatchProposal(raw map[string]any) (*Proposal, error) {
	if err := requireExactKeys(raw, batchProposalKeys, ""); err != nil {
		return nil, err
	}
	target, err := parseRuleTargetMap(raw["target"], "target")
	if err != nil {
		return nil, err
	}
	beforeOrder, err := parseRuleOrderMap(raw["before_order"], "before_order")
	if err != nil {
		return nil, err
	}
	beforeIDs := make(map[string]struct{}, len(beforeOrder.BeforeSystemDefined)+len(beforeOrder.AfterSystemDefined))
	for _, id := range beforeOrder.IDs() {
		beforeIDs[id] = struct{}{}
	}
	rawSteps, err := requireSlice(raw["steps"], "steps", 1, MaxBatchSteps)
	if err != nil {
		return nil, err
	}
	steps := make([]BatchStep, 0, len(rawSteps))
	seenRefs := make(map[string]struct{})
	seenPolicyIDs := make(map[string]struct{})
	deletedIDs := make(map[string]struct{})
	createdRefs := make([]string, 0)
	createCount := 0
	missingCreateRef := false

	for i, rawStep := range rawSteps {
		stepPath := joinPath("steps", strconv.Itoa(i))
		stepObj, err := requireObject(rawStep, stepPath)
		if err != nil {
			return nil, err
		}
		stepOp, err := decodeStrictString(stepObj["op"], stepPath+".op")
		if err != nil {
			return nil, err
		}
		switch stepOp {
		case OpCreate:
			if err := requireExactKeys(stepObj, batchCreateStepKeys, stepPath); err != nil {
				return nil, err
			}
			createCount++
			var clientRef string
			if stepObj["client_ref"] != nil {
				rawRef, err := decodeStrictString(stepObj["client_ref"], stepPath+".client_ref")
				if err != nil {
					return nil, err
				}
				clientRef, err = ParseClientRef(rawRef)
				if err != nil {
					return nil, schemaErr(stepPath+".client_ref", "must match ref:[a-z0-9][a-z0-9_-]{0,59}")
				}
				if _, dup := seenRefs[clientRef]; dup {
					return nil, schemaErr(stepPath+".client_ref", "duplicate client_ref in batch")
				}
				seenRefs[clientRef] = struct{}{}
				createdRefs = append(createdRefs, clientRef)
			} else {
				missingCreateRef = true
			}
			afterObj, err := requireObject(stepObj["after"], stepPath+".after")
			if err != nil {
				return nil, err
			}
			canonAfter, err := CanonicalPolicy(afterObj)
			if err != nil {
				return nil, schemaErr(stepPath+".after", err.Error())
			}
			if enabled, ok := canonAfter["enabled"].(bool); !ok || enabled {
				return nil, schemaErr(stepPath+".after.enabled", "created policy must start disabled")
			}
			if !bodyMatchesTarget(canonAfter, target) {
				return nil, schemaErr(stepPath+".after", "policy zones must match batch target")
			}
			steps = append(steps, BatchStep{
				Op:        OpCreate,
				ClientRef: clientRef,
				After:     afterObj,
			})
		case OpUpdate:
			if err := requireExactKeys(stepObj, batchChangeStepKeys, stepPath); err != nil {
				return nil, err
			}
			polID, err := parseBatchStepPolicyID(stepObj["policy_id"], stepPath+".policy_id", beforeIDs, seenPolicyIDs)
			if err != nil {
				return nil, err
			}
			beforeObj, err := parseBatchBeforeSnapshot(stepObj["before"], stepPath+".before", polID)
			if err != nil {
				return nil, err
			}
			afterObj, err := requireObject(stepObj["after"], stepPath+".after")
			if err != nil {
				return nil, err
			}
			canonAfter, err := CanonicalPolicy(afterObj)
			if err != nil {
				return nil, schemaErr(stepPath+".after", err.Error())
			}
			if !bodyMatchesTarget(canonAfter, target) {
				return nil, schemaErr(stepPath+".after", "policy zones must match batch target")
			}
			if isNoOpBatchUpdate(beforeObj, canonAfter) {
				return nil, schemaErr(stepPath+".after", "update does not change the policy")
			}
			steps = append(steps, BatchStep{
				Op:       OpUpdate,
				PolicyID: polID,
				Before:   beforeObj,
				After:    afterObj,
			})
		case OpDelete:
			if err := requireExactKeys(stepObj, batchChangeStepKeys, stepPath); err != nil {
				return nil, err
			}
			polID, err := parseBatchStepPolicyID(stepObj["policy_id"], stepPath+".policy_id", beforeIDs, seenPolicyIDs)
			if err != nil {
				return nil, err
			}
			beforeObj, err := parseBatchBeforeSnapshot(stepObj["before"], stepPath+".before", polID)
			if err != nil {
				return nil, err
			}
			if stepObj["after"] != nil {
				return nil, schemaErr(stepPath+".after", "delete step after must be null")
			}
			deletedIDs[polID] = struct{}{}
			steps = append(steps, BatchStep{
				Op:       OpDelete,
				PolicyID: polID,
				Before:   beforeObj,
			})
		default:
			return nil, schemaErr(stepPath+".op", "unsupported batch step operation")
		}
	}

	var (
		hasAfterOrder bool
		afterOrder    RuleOrder
	)
	if raw["after_order"] != nil {
		hasAfterOrder = true
		if missingCreateRef {
			return nil, schemaErr("steps", "create steps require client_ref when after_order is set")
		}
		afterOrder, err = parseBatchAfterOrderMap(raw["after_order"], "after_order")
		if err != nil {
			return nil, err
		}
		expected := make(map[string]struct{}, len(beforeIDs)-len(deletedIDs)+len(createdRefs))
		for id := range beforeIDs {
			if _, deleted := deletedIDs[id]; !deleted {
				expected[id] = struct{}{}
			}
		}
		for _, ref := range createdRefs {
			expected[ref] = struct{}{}
		}
		gotIDs := afterOrder.IDs()
		if len(gotIDs) != len(expected) {
			return nil, schemaErr("after_order", "must contain exactly surviving policies and created client_refs")
		}
		for _, entry := range gotIDs {
			if _, ok := expected[entry]; !ok {
				return nil, schemaErr("after_order", "must contain exactly surviving policies and created client_refs")
			}
		}
		if createCount == 0 {
			beforeWithoutDeletes := filterOrderExcluding(beforeOrder, deletedIDs)
			if afterOrder.Equal(beforeWithoutDeletes) {
				return nil, schemaErr("after_order", "must differ from before_order when no create steps exist")
			}
		}
	}

	reason, err := parseProposalReason(raw["reason"])
	if err != nil {
		return nil, err
	}
	proposal := &Proposal{
		Operation:     OpPolicyBatch,
		Target:        target,
		SiteID:        target.SiteID,
		Order:         beforeOrder,
		AfterOrder:    afterOrder,
		HasAfterOrder: hasAfterOrder,
		Steps:         steps,
		Reason:        reason,
	}
	canonical, err := CanonicalJSON(proposal.ToMap())
	if err != nil {
		return nil, schemaErr("", "policy batch cannot be canonicalized")
	}
	if len(canonical) > MaxBatchProposalBytes {
		return nil, schemaErr("", "policy batch exceeds the 32 KiB canonical JSON limit")
	}
	return proposal, nil
}

func parseBatchStepPolicyID(raw any, path string, beforeIDs, seen map[string]struct{}) (string, error) {
	polID, err := parseUUIDField(raw, path)
	if err != nil {
		return "", err
	}
	if _, exists := beforeIDs[polID]; !exists {
		return "", schemaErr(path, "policy_id must appear in before_order")
	}
	if _, dup := seen[polID]; dup {
		return "", schemaErr(path, "duplicate policy_id in batch")
	}
	seen[polID] = struct{}{}
	return polID, nil
}

func parseBatchBeforeSnapshot(raw any, path, policyID string) (map[string]any, error) {
	obj, err := requireObject(raw, path)
	if err != nil {
		return nil, err
	}
	beforeID, ok := obj["id"].(string)
	if !ok || !strings.EqualFold(beforeID, policyID) {
		return nil, schemaErr(path, "before snapshot id must match policy_id")
	}
	return obj, nil
}

func parseBatchAfterOrderMap(raw any, path string) (RuleOrder, error) {
	obj, err := requireObject(raw, path)
	if err != nil {
		return RuleOrder{}, err
	}
	if err := requireExactKeys(obj, ruleOrderKeys, path); err != nil {
		return RuleOrder{}, err
	}
	before, err := parseBatchOrderSlice(obj["beforeSystemDefined"], path+".beforeSystemDefined")
	if err != nil {
		return RuleOrder{}, err
	}
	after, err := parseBatchOrderSlice(obj["afterSystemDefined"], path+".afterSystemDefined")
	if err != nil {
		return RuleOrder{}, err
	}
	seen := make(map[string]struct{}, len(before)+len(after))
	for _, group := range [][]string{before, after} {
		for _, entry := range group {
			if _, dup := seen[entry]; dup {
				return RuleOrder{}, schemaErr(path, "after_order contains duplicate entries")
			}
			seen[entry] = struct{}{}
		}
	}
	return RuleOrder{BeforeSystemDefined: before, AfterSystemDefined: after}, nil
}

func parseBatchOrderSlice(raw any, path string) ([]string, error) {
	items, err := requireSlice(raw, path, 0, 2000)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(items))
	for i, item := range items {
		itemPath := joinPath(path, strconv.Itoa(i))
		s, err := decodeStrictString(item, itemPath)
		if err != nil {
			return nil, err
		}
		if norm, uerr := ParseUUID(s); uerr == nil && norm == s {
			out = append(out, s)
			continue
		}
		if ref, rerr := ParseClientRef(s); rerr == nil {
			out = append(out, ref)
			continue
		}
		return nil, schemaErr(itemPath, "must be a canonical lowercase UUID or client_ref")
	}
	return out, nil
}

func bodyMatchesTarget(canonBody map[string]any, target RuleTarget) bool {
	src, okS := canonBody["source"].(map[string]any)
	dst, okD := canonBody["destination"].(map[string]any)
	if !okS || !okD {
		return false
	}
	srcZone, okSZ := src["zoneId"].(string)
	dstZone, okDZ := dst["zoneId"].(string)
	return okSZ && okDZ && srcZone == target.SourceZone && dstZone == target.DestinationZone
}

func isNoOpBatchUpdate(beforeObj, canonAfter map[string]any) bool {
	stripped := make(map[string]any, len(beforeObj))
	for k, v := range beforeObj {
		stripped[k] = v
	}
	for _, k := range policyResponseOnlyKeys {
		delete(stripped, k)
	}
	canonBefore, err := CanonicalPolicy(stripped)
	if err != nil {
		return false
	}
	same, err := EqualNormalized(canonAfter, canonBefore)
	return err == nil && same
}

func filterOrderExcluding(order RuleOrder, excluded map[string]struct{}) RuleOrder {
	filter := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, id := range in {
			if _, drop := excluded[strings.ToLower(id)]; !drop {
				out = append(out, id)
			}
		}
		return out
	}
	return RuleOrder{
		BeforeSystemDefined: filter(order.BeforeSystemDefined),
		AfterSystemDefined:  filter(order.AfterSystemDefined),
	}
}

func parseTrafficListProposal(op string, raw map[string]any) (*Proposal, error) {
	if err := requireExactKeys(raw, listProposalKeys, ""); err != nil {
		return nil, err
	}
	siteID, err := parseUUIDField(raw["site_id"], "site_id")
	if err != nil {
		return nil, err
	}
	listID, err := parseOptionalUUIDField(raw["list_id"], "list_id")
	if err != nil {
		return nil, err
	}
	before, err := parseOptionalObjectField(raw["before"], "before")
	if err != nil {
		return nil, err
	}
	after, err := parseOptionalObjectField(raw["after"], "after")
	if err != nil {
		return nil, err
	}
	reason, err := parseProposalReason(raw["reason"])
	if err != nil {
		return nil, err
	}
	if op == OpTrafficListCreate {
		if listID != "" || before != nil {
			return nil, schemaErr("", "a created list has no ID or current state")
		}
		if after == nil || !hasExactKeys(after, listWriteKeys) {
			return nil, schemaErr("after", "a created list needs a name, type, and items")
		}
	} else {
		if listID == "" || before == nil {
			return nil, schemaErr("", "a changed list needs its current state")
		}
		beforeID, ok := before["id"].(string)
		if !hasExactKeys(before, listBeforeKeys) || !ok || !strings.EqualFold(beforeID, listID) {
			return nil, schemaErr("before", "the current state needs the ID, name, type, and items")
		}
		if op == OpTrafficListDelete {
			if after != nil {
				return nil, schemaErr("after", "a deleted list has no replacement")
			}
		} else {
			if after == nil || !hasExactKeys(after, listWriteKeys) {
				return nil, schemaErr("after", "a replacement needs a name, items, and the same type")
			}
			afterType, okA := after["type"].(string)
			beforeType, okB := before["type"].(string)
			if !okA || !okB || afterType != beforeType {
				return nil, schemaErr("after", "a replacement needs a name, items, and the same type")
			}
		}
	}
	return &Proposal{
		Operation: op,
		SiteID:    siteID,
		ListID:    listID,
		Before:    before,
		After:     after,
		Reason:    reason,
	}, nil
}

func hasExactKeys(obj map[string]any, expected map[string]struct{}) bool {
	if len(obj) != len(expected) {
		return false
	}
	for k := range expected {
		if _, ok := obj[k]; !ok {
			return false
		}
	}
	return true
}
