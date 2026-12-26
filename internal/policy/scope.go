package policy

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// TargetRefusedCode matches UNIFI_TARGET_REFUSED across packages.
const TargetRefusedCode = "UNIFI_TARGET_REFUSED"

// ScopeError identifies an invalid scope field path without echoing caller values.
type ScopeError struct {
	Path   string
	Reason string
}

func (e *ScopeError) Error() string {
	if e.Path == "" {
		return e.Reason
	}
	return fmt.Sprintf("invalid at %s: %s", e.Path, e.Reason)
}

// TargetRefusedError reports an operation refused by scope or protected-ID rules.
type TargetRefusedError struct {
	Detail string
}

// Code returns the stable error code UNIFI_TARGET_REFUSED.
func (e *TargetRefusedError) Code() string { return TargetRefusedCode }

func (e *TargetRefusedError) Error() string {
	return TargetRefusedCode + ": " + e.Detail
}

// ParseUUID validates a strict canonical 36-character hyphenated UUID and returns it lowercase.
func ParseUUID(s string) (string, error) {
	if len(s) != 36 {
		return "", errors.New("must be a UUID")
	}
	for i := range len(s) {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return "", errors.New("must be a UUID")
			}
		default:
			c := s[i]
			isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
			if !isHex {
				return "", errors.New("must be a UUID")
			}
		}
	}
	return strings.ToLower(s), nil
}

// RuleTarget identifies one UniFi site and directed zone pair.
type RuleTarget struct {
	SiteID          string `json:"site_id"`
	SourceZone      string `json:"source_zone"`
	DestinationZone string `json:"destination_zone"`
}

// RuleOrder captures user-defined policy ordering around system-defined rules.
type RuleOrder struct {
	BeforeSystemDefined []string `json:"beforeSystemDefined"`
	AfterSystemDefined  []string `json:"afterSystemDefined"`
}

// IDs returns all policy IDs in evaluation order (non-nil slice).
func (o RuleOrder) IDs() []string {
	out := make([]string, 0, len(o.BeforeSystemDefined)+len(o.AfterSystemDefined))
	out = append(out, o.BeforeSystemDefined...)
	out = append(out, o.AfterSystemDefined...)
	return out
}

// VerifyUnique ensures no policy ID appears twice and every entry is a valid UUID.
func (o RuleOrder) VerifyUnique() error {
	if len(o.BeforeSystemDefined) > 2000 || len(o.AfterSystemDefined) > 2000 {
		return errors.New("firewall ordering exceeds 2000 rule IDs")
	}
	seen := make(map[string]struct{}, len(o.BeforeSystemDefined)+len(o.AfterSystemDefined))
	for _, group := range [][]string{o.BeforeSystemDefined, o.AfterSystemDefined} {
		for _, id := range group {
			norm, err := ParseUUID(id)
			if err != nil {
				return errors.New("firewall ordering contains an invalid rule ID")
			}
			if _, dup := seen[norm]; dup {
				return errors.New("firewall ordering contains duplicate rule IDs")
			}
			seen[norm] = struct{}{}
		}
	}
	return nil
}

// Without returns a copy of o with policyID removed (case-insensitive).
func (o RuleOrder) Without(policyID string) RuleOrder {
	target := strings.ToLower(policyID)
	before := make([]string, 0, len(o.BeforeSystemDefined))
	for _, id := range o.BeforeSystemDefined {
		if strings.ToLower(id) != target {
			before = append(before, id)
		}
	}
	after := make([]string, 0, len(o.AfterSystemDefined))
	for _, id := range o.AfterSystemDefined {
		if strings.ToLower(id) != target {
			after = append(after, id)
		}
	}
	return RuleOrder{BeforeSystemDefined: before, AfterSystemDefined: after}
}

// Equal reports whether two RuleOrders contain the same UUIDs (case-insensitive) in identical positions.
func (o RuleOrder) Equal(other RuleOrder) bool {
	return equalIDs(o.BeforeSystemDefined, other.BeforeSystemDefined) &&
		equalIDs(o.AfterSystemDefined, other.AfterSystemDefined)
}

func equalIDs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

// ValidateReorder validates that proposed is a non-empty changed permutation of current.
func ValidateReorder(current, proposed RuleOrder) error {
	if err := current.VerifyUnique(); err != nil {
		return err
	}
	if err := proposed.VerifyUnique(); err != nil {
		return err
	}
	curIDs, propIDs := current.IDs(), proposed.IDs()
	if len(curIDs) == 0 {
		return errors.New("reorder requires at least one user-defined policy")
	}
	if len(propIDs) != len(curIDs) {
		return errors.New("the new ordering must hold exactly the current policies")
	}
	curSet := make(map[string]struct{}, len(curIDs))
	for _, id := range curIDs {
		curSet[strings.ToLower(id)] = struct{}{}
	}
	for _, id := range propIDs {
		if _, ok := curSet[strings.ToLower(id)]; !ok {
			return errors.New("the new ordering must hold exactly the current policies")
		}
	}
	if current.Equal(proposed) {
		return errors.New("the new ordering must differ from the current one")
	}
	return nil
}

// PolicyScope holds the parsed allowlist and protected IDs from scope.json.
type PolicyScope struct {
	Targets               []RuleTarget
	ProtectedPolicyIDs    map[string]struct{}
	AllowReorder          bool
	TrafficListSites      []string
	TrafficListExceptions map[string]map[string]struct{}
}

// ScopeOptions controls Mode 2 (default) vs Mode 3 (--unsafe-direct-unscoped) enforcement.
type ScopeOptions struct {
	Unscoped bool
}

type rawScope struct {
	Targets               jsontext.Value `json:"targets"`
	ProtectedPolicyIDs    jsontext.Value `json:"protected_policy_ids"`
	AllowReorder          jsontext.Value `json:"allow_reorder"`
	TrafficListSites      jsontext.Value `json:"traffic_list_sites"`
	TrafficListExceptions jsontext.Value `json:"traffic_list_exceptions"`
}

// ParseScope strictly parses scope.json, rejecting unknown fields and explicit nulls
// while reporting only field paths (never caller-supplied values).
func ParseScope(data []byte) (*PolicyScope, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, &ScopeError{Reason: "scope file is empty"}
	}
	var raw rawScope
	if err := json.Unmarshal(data, &raw, json.RejectUnknownMembers(true)); err != nil {
		return nil, mapScopeDecodeError(err)
	}
	if isExplicitNull(raw.Targets) {
		return nil, &ScopeError{Path: "targets", Reason: "must be an array"}
	}
	scope := &PolicyScope{
		Targets:               make([]RuleTarget, 0),
		ProtectedPolicyIDs:    make(map[string]struct{}),
		TrafficListSites:      make([]string, 0),
		TrafficListExceptions: make(map[string]map[string]struct{}),
	}
	if len(raw.Targets) > 0 {
		var rawTargets []jsontext.Value
		if err := json.Unmarshal(raw.Targets, &rawTargets); err != nil {
			return nil, &ScopeError{Path: "targets", Reason: "must be an array"}
		}
		for i, item := range rawTargets {
			prefix := "targets." + strconv.Itoa(i)
			if isExplicitNull(item) {
				return nil, &ScopeError{Path: prefix, Reason: "must be an object"}
			}
			var rt RuleTarget
			if err := json.Unmarshal(item, &rt, json.RejectUnknownMembers(true)); err != nil {
				return nil, prefixScopeError(prefix, mapScopeDecodeError(err))
			}
			siteID, err := ParseUUID(rt.SiteID)
			if err != nil {
				return nil, &ScopeError{Path: prefix + ".site_id", Reason: err.Error()}
			}
			srcZone, err := ParseUUID(rt.SourceZone)
			if err != nil {
				return nil, &ScopeError{Path: prefix + ".source_zone", Reason: err.Error()}
			}
			dstZone, err := ParseUUID(rt.DestinationZone)
			if err != nil {
				return nil, &ScopeError{Path: prefix + ".destination_zone", Reason: err.Error()}
			}
			scope.Targets = append(scope.Targets, RuleTarget{
				SiteID:          siteID,
				SourceZone:      srcZone,
				DestinationZone: dstZone,
			})
		}
	}
	if len(raw.ProtectedPolicyIDs) > 0 {
		if isExplicitNull(raw.ProtectedPolicyIDs) {
			return nil, &ScopeError{Path: "protected_policy_ids", Reason: "must be an array"}
		}
		var ids []string
		if err := json.Unmarshal(raw.ProtectedPolicyIDs, &ids); err != nil {
			return nil, &ScopeError{Path: "protected_policy_ids", Reason: "must be an array of UUIDs"}
		}
		for i, id := range ids {
			norm, err := ParseUUID(id)
			if err != nil {
				return nil, &ScopeError{Path: "protected_policy_ids." + strconv.Itoa(i), Reason: err.Error()}
			}
			scope.ProtectedPolicyIDs[norm] = struct{}{}
		}
	}
	if len(raw.AllowReorder) > 0 {
		if isExplicitNull(raw.AllowReorder) {
			return nil, &ScopeError{Path: "allow_reorder", Reason: "must be a boolean"}
		}
		if err := json.Unmarshal(raw.AllowReorder, &scope.AllowReorder); err != nil {
			return nil, &ScopeError{Path: "allow_reorder", Reason: "must be a boolean"}
		}
	}
	if len(raw.TrafficListSites) > 0 {
		if isExplicitNull(raw.TrafficListSites) {
			return nil, &ScopeError{Path: "traffic_list_sites", Reason: "must be an array"}
		}
		var sites []string
		if err := json.Unmarshal(raw.TrafficListSites, &sites); err != nil {
			return nil, &ScopeError{Path: "traffic_list_sites", Reason: "must be an array of UUIDs"}
		}
		for i, id := range sites {
			norm, err := ParseUUID(id)
			if err != nil {
				return nil, &ScopeError{Path: "traffic_list_sites." + strconv.Itoa(i), Reason: err.Error()}
			}
			scope.TrafficListSites = append(scope.TrafficListSites, norm)
		}
	}
	if len(raw.TrafficListExceptions) > 0 {
		if isExplicitNull(raw.TrafficListExceptions) {
			return nil, &ScopeError{Path: "traffic_list_exceptions", Reason: "must be an object"}
		}
		dec := jsontext.NewDecoder(bytes.NewReader(raw.TrafficListExceptions))
		openTok, err := dec.ReadToken()
		if err != nil || openTok.Kind() != '{' {
			return nil, &ScopeError{Path: "traffic_list_exceptions", Reason: "must be an object"}
		}
		for dec.PeekKind() != '}' {
			keyTok, err := dec.ReadToken()
			if err != nil || keyTok.Kind() != '"' {
				return nil, &ScopeError{Path: "traffic_list_exceptions", Reason: "must be an object"}
			}
			normList, err := ParseUUID(keyTok.String())
			if err != nil {
				// Do not echo an arbitrary invalid map key in case it holds sensitive input.
				return nil, &ScopeError{Path: "traffic_list_exceptions", Reason: "keys must be UUIDs"}
			}
			if _, dup := scope.TrafficListExceptions[normList]; dup {
				return nil, &ScopeError{Path: "traffic_list_exceptions", Reason: "duplicate list ID"}
			}
			val, err := dec.ReadValue()
			if err != nil {
				return nil, &ScopeError{Path: "traffic_list_exceptions." + normList, Reason: "must be an array of UUIDs"}
			}
			if isExplicitNull(val) {
				return nil, &ScopeError{Path: "traffic_list_exceptions." + normList, Reason: "must be an array"}
			}
			var policyIDs []string
			if err := json.Unmarshal(val, &policyIDs); err != nil {
				return nil, &ScopeError{Path: "traffic_list_exceptions." + normList, Reason: "must be an array of UUIDs"}
			}
			set := make(map[string]struct{}, len(policyIDs))
			for i, pid := range policyIDs {
				normPID, err := ParseUUID(pid)
				if err != nil {
					return nil, &ScopeError{Path: "traffic_list_exceptions." + normList + "." + strconv.Itoa(i), Reason: err.Error()}
				}
				set[normPID] = struct{}{}
			}
			scope.TrafficListExceptions[normList] = set
		}
	}
	if len(scope.Targets) == 0 && len(scope.TrafficListSites) == 0 {
		return nil, &ScopeError{Reason: "a scope needs targets or traffic_list_sites"}
	}
	if scope.AllowReorder && len(scope.Targets) == 0 {
		return nil, &ScopeError{Path: "allow_reorder", Reason: "requires targets"}
	}
	return scope, nil
}

func isExplicitNull(raw jsontext.Value) bool {
	return len(raw) > 0 && bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func mapScopeDecodeError(err error) *ScopeError {
	if serr, ok := errors.AsType[*json.SemanticError](err); ok {
		if errors.Is(serr.Err, json.ErrUnknownName) {
			// Report only the parent object path so unknown key names cannot echo caller input.
			return &ScopeError{Path: pointerToPath(serr.JSONPointer.Parent()), Reason: "unknown field"}
		}
		return &ScopeError{Path: pointerToPath(serr.JSONPointer), Reason: "invalid value type"}
	}
	return &ScopeError{Reason: "invalid JSON"}
}

func prefixScopeError(prefix string, err *ScopeError) *ScopeError {
	if err.Path == "" {
		return &ScopeError{Path: prefix, Reason: err.Reason}
	}
	return &ScopeError{Path: prefix + "." + err.Path, Reason: err.Reason}
}

func pointerToPath(ptr jsontext.Pointer) string {
	return strings.Join(slices.Collect(ptr.Tokens()), ".")
}

func (s *PolicyScope) hasTarget(target RuleTarget) bool {
	norm := RuleTarget{
		SiteID:          strings.ToLower(target.SiteID),
		SourceZone:      strings.ToLower(target.SourceZone),
		DestinationZone: strings.ToLower(target.DestinationZone),
	}
	return slices.Contains(s.Targets, norm)
}

func (s *PolicyScope) isProtected(policyID string) bool {
	if policyID == "" {
		return false
	}
	_, ok := s.ProtectedPolicyIDs[strings.ToLower(policyID)]
	return ok
}

// CheckPolicy enforces zone-pair targeting and protected_policy_ids.
// Under ScopeOptions.Unscoped, targets are waived while protected_policy_ids from a provided scope stay enforced.
func CheckPolicy(scope *PolicyScope, opts ScopeOptions, target RuleTarget, policyID string) error {
	if scope != nil && scope.isProtected(policyID) {
		return &TargetRefusedError{Detail: "target is outside the configured firewall scope"}
	}
	if opts.Unscoped {
		return nil
	}
	if scope == nil || !scope.hasTarget(target) {
		return &TargetRefusedError{Detail: "target is outside the configured firewall scope"}
	}
	return nil
}

// CheckReorder enforces allow_reorder and zone-pair targeting.
// Under ScopeOptions.Unscoped with a provided scope, targets are waived while allow_reorder stays enforced.
func CheckReorder(scope *PolicyScope, opts ScopeOptions, target RuleTarget) error {
	if opts.Unscoped {
		if scope != nil && !scope.AllowReorder {
			return &TargetRefusedError{Detail: "reordering is outside the configured firewall scope"}
		}
		return nil
	}
	if scope == nil || !scope.AllowReorder || !scope.hasTarget(target) {
		return &TargetRefusedError{Detail: "reordering is outside the configured firewall scope"}
	}
	return nil
}

// CheckReorderPositions refuses moving any protected policy when a scope is provided.
func CheckReorderPositions(scope *PolicyScope, current, proposed RuleOrder) error {
	if scope == nil || len(scope.ProtectedPolicyIDs) == 0 {
		return nil
	}
	for _, pair := range [][2][]string{
		{current.BeforeSystemDefined, proposed.BeforeSystemDefined},
		{current.AfterSystemDefined, proposed.AfterSystemDefined},
	} {
		cur, prop := pair[0], pair[1]
		for i, id := range cur {
			if scope.isProtected(id) && (i >= len(prop) || strings.ToLower(prop[i]) != strings.ToLower(id)) {
				return &TargetRefusedError{Detail: "the ordering moves a protected policy"}
			}
		}
	}
	return nil
}

// CheckBatchReorderPositions enforces protected-policy pinning for a policy_batch after_order:
//  1. Every protected policy stays in the same partition (beforeSystemDefined vs afterSystemDefined).
//  2. Relative order among protected policies stays unchanged.
//  3. No surviving unprotected policy crosses a protected policy.
//  4. When there are zero create and zero delete steps, protected policies keep exact absolute indices.
//  5. In scoped mode (!opts.Unscoped), no created client_ref is placed ahead of a protected policy
//     in the same partition.
func CheckBatchReorderPositions(scope *PolicyScope, opts ScopeOptions, beforeOrder, afterOrder RuleOrder, createdRefs, deletedIDs []string) error {
	if scope == nil || len(scope.ProtectedPolicyIDs) == 0 {
		return nil
	}
	if len(createdRefs) == 0 && len(deletedIDs) == 0 {
		if err := CheckReorderPositions(scope, beforeOrder, afterOrder); err != nil {
			return err
		}
	}
	createdSet := make(map[string]struct{}, len(createdRefs))
	for _, ref := range createdRefs {
		createdSet[ref] = struct{}{}
	}
	deletedSet := make(map[string]struct{}, len(deletedIDs))
	for _, id := range deletedIDs {
		deletedSet[strings.ToLower(id)] = struct{}{}
	}
	type orderPos struct {
		part int
		idx  int
	}
	beforePos := make(map[string]orderPos, len(beforeOrder.BeforeSystemDefined)+len(beforeOrder.AfterSystemDefined))
	afterPos := make(map[string]orderPos, len(afterOrder.BeforeSystemDefined)+len(afterOrder.AfterSystemDefined))
	beforeProtected := [2][]string{}
	afterProtected := [2][]string{}
	survivingUnprotected := make([]string, 0)
	protectedIDs := make([]string, 0)

	for part, group := range [2][]string{beforeOrder.BeforeSystemDefined, beforeOrder.AfterSystemDefined} {
		for idx, id := range group {
			norm := strings.ToLower(id)
			beforePos[norm] = orderPos{part: part, idx: idx}
			if _, deleted := deletedSet[norm]; deleted {
				continue
			}
			if scope.isProtected(norm) {
				beforeProtected[part] = append(beforeProtected[part], norm)
				protectedIDs = append(protectedIDs, norm)
			} else {
				survivingUnprotected = append(survivingUnprotected, norm)
			}
		}
	}
	for part, group := range [2][]string{afterOrder.BeforeSystemDefined, afterOrder.AfterSystemDefined} {
		seenCreatedRef := false
		for idx, entry := range group {
			if _, isRef := createdSet[entry]; isRef {
				seenCreatedRef = true
				continue
			}
			norm := strings.ToLower(entry)
			afterPos[norm] = orderPos{part: part, idx: idx}
			if scope.isProtected(norm) {
				if !opts.Unscoped && seenCreatedRef {
					return &TargetRefusedError{Detail: "a created policy cannot be placed ahead of a protected policy"}
				}
				afterProtected[part] = append(afterProtected[part], norm)
			}
		}
	}
	for part := range 2 {
		if !slices.Equal(beforeProtected[part], afterProtected[part]) {
			return &TargetRefusedError{Detail: "the ordering moves a protected policy"}
		}
	}
	beforeLess := func(a, b orderPos) bool {
		return a.part < b.part || (a.part == b.part && a.idx < b.idx)
	}
	for _, prot := range protectedIDs {
		bp, okB := beforePos[prot]
		ap, okA := afterPos[prot]
		if !okB || !okA || bp.part != ap.part {
			return &TargetRefusedError{Detail: "the ordering moves a protected policy"}
		}
		for _, unprot := range survivingUnprotected {
			bu, okBU := beforePos[unprot]
			au, okAU := afterPos[unprot]
			if !okBU || !okAU {
				continue
			}
			if beforeLess(bu, bp) != beforeLess(au, ap) {
				return &TargetRefusedError{Detail: "the ordering moves a policy across a protected policy"}
			}
		}
	}
	return nil
}

// CheckListSite enforces traffic_list_sites unless ScopeOptions.Unscoped is set.
func CheckListSite(scope *PolicyScope, opts ScopeOptions, siteID string) error {
	if opts.Unscoped {
		return nil
	}
	norm := strings.ToLower(siteID)
	if scope == nil || !slices.Contains(scope.TrafficListSites, norm) {
		return &TargetRefusedError{Detail: "traffic matching lists of this site are outside the configured firewall scope"}
	}
	return nil
}

// IsListException reports whether policyID is accepted as an affected user of listID.
// When opts.Unscoped is true and scope is nil, traffic_list_exceptions is waived.
func IsListException(scope *PolicyScope, opts ScopeOptions, listID, policyID string) bool {
	if opts.Unscoped && scope == nil {
		return true
	}
	if scope == nil {
		return false
	}
	set, ok := scope.TrafficListExceptions[strings.ToLower(listID)]
	if !ok {
		return false
	}
	_, excepted := set[strings.ToLower(policyID)]
	return excepted
}
