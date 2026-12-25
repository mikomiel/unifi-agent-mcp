package policy

import (
	"slices"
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
	OpTrafficListCreate = "traffic_list_create"
	OpTrafficListUpdate = "traffic_list_update"
	OpTrafficListDelete = "traffic_list_delete"
)

var (
	policyProposalKeys  = allowKeys("operation", "target", "policy_id", "before", "after", "order", "reason")
	reorderProposalKeys = allowKeys("operation", "target", "order", "after_order", "reason")
	listProposalKeys    = allowKeys("operation", "site_id", "list_id", "before", "after", "reason")
	ruleTargetKeys      = allowKeys("site_id", "source_zone", "destination_zone")
	ruleOrderKeys       = allowKeys("beforeSystemDefined", "afterSystemDefined")
	listWriteKeys       = allowKeys("name", "type", "items")
	listBeforeKeys      = allowKeys("id", "name", "type", "items")
)

// Proposal is the validated typed representation of any broker or direct mutation proposal.
type Proposal struct {
	Operation  string
	Target     RuleTarget
	SiteID     string
	PolicyID   string
	ListID     string
	Before     map[string]any
	After      map[string]any
	Order      RuleOrder
	AfterOrder RuleOrder
	Reason     string
}

// IsPolicy reports whether p is a firewall policy create, update, or delete proposal.
func (p *Proposal) IsPolicy() bool {
	return p.Operation == OpCreate || p.Operation == OpUpdate || p.Operation == OpDelete
}

// IsReorder reports whether p is a firewall policy reorder proposal.
func (p *Proposal) IsReorder() bool {
	return p.Operation == OpReorder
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
			if after == nil || !hasExactKeys(after, listWriteKeys) || after["type"] != before["type"] {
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

// OrderSliceContains reports whether target appears in ids (case-insensitive).
func OrderSliceContains(ids []string, target string) bool {
	return slices.ContainsFunc(ids, func(id string) bool {
		return strings.EqualFold(id, target)
	})
}
