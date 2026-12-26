// Package firewall implements shared UniFi firewall policy, ordering, and traffic-list
// operations used by both the Mode 2 broker executor and Mode 3 direct engine.
package firewall

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

// DefaultRuleIndex is the controller sentinel index for built-in default rules.
// Policies at this index are hard-blocked from mutation in every security mode.
const DefaultRuleIndex = 2147483647

var (
	writeFields = map[string]struct{}{
		"action": {}, "connectionStateFilter": {}, "description": {},
		"destination": {}, "enabled": {}, "ipProtocolScope": {},
		"ipsecFilter": {}, "loggingEnabled": {}, "name": {},
		"reportFlowEnabled": {}, "schedule": {}, "source": {},
	}
	responseFields = map[string]struct{}{
		"id": {}, "index": {}, "metadata": {},
	}
	requiredFields = []string{
		"action", "destination", "enabled", "ipProtocolScope",
		"loggingEnabled", "name", "source",
	}
	addressListsByVersion = map[string]map[string]struct{}{
		"IPV4":          {"IPV4_ADDRESSES": {}},
		"IPV6":          {"IPV6_ADDRESSES": {}},
		"IPV4_AND_IPV6": {"IPV4_ADDRESSES": {}, "IPV6_ADDRESSES": {}},
	}
)

// API is the narrow controller transport interface required by Controller.
type API interface {
	Get(ctx context.Context, path string, query url.Values) (map[string]any, error)
	Request(ctx context.Context, method, path string, query url.Values, body any) (map[string]any, error)
}

// Controller executes previews, drift re-checks, single writes, and read-back verification.
type Controller struct {
	api   API
	scope *policy.PolicyScope
	opts  policy.ScopeOptions
}

// NewController constructs a Controller backed by api and enforcing scope with opts.
func NewController(api API, scope *policy.PolicyScope, opts policy.ScopeOptions) *Controller {
	return &Controller{api: api, scope: scope, opts: opts}
}

// Unscoped reports whether the controller runs with ScopeOptions.Unscoped enabled.
func (c *Controller) Unscoped() bool { return c.opts.Unscoped }

func policyPath(siteID, policyID string) string {
	path := "/v1/sites/" + siteID + "/firewall/policies"
	if policyID == "" {
		return path
	}
	return path + "/" + policyID
}

func listPath(siteID, listID string) string {
	path := "/v1/sites/" + siteID + "/traffic-matching-lists"
	if listID == "" {
		return path
	}
	return path + "/" + listID
}

func zoneQuery(target policy.RuleTarget) url.Values {
	return url.Values{
		"sourceFirewallZoneId":      {target.SourceZone},
		"destinationFirewallZoneId": {target.DestinationZone},
	}
}

// Rule fetches a single firewall policy by site and policy UUID.
func (c *Controller) Rule(ctx context.Context, siteID, policyID string) (map[string]any, error) {
	return c.api.Get(ctx, policyPath(siteID, policyID), nil)
}

// TrafficList fetches and projects a single traffic matching list ({id, name, type, items}).
func (c *Controller) TrafficList(ctx context.Context, siteID, listID string) (map[string]any, error) {
	raw, err := c.api.Get(ctx, listPath(siteID, listID), nil)
	if err != nil {
		return nil, err
	}
	return policy.ListProjection(raw, listID)
}

// Order fetches the current user-defined policy ordering for one directed zone pair.
func (c *Controller) Order(ctx context.Context, target policy.RuleTarget) (policy.RuleOrder, error) {
	resp, err := c.api.Get(ctx, policyPath(target.SiteID, "")+"/ordering", zoneQuery(target))
	if err != nil {
		return policy.RuleOrder{}, err
	}
	raw, ok := resp["orderedFirewallPolicyIds"].(map[string]any)
	if !ok || raw == nil {
		return policy.RuleOrder{}, unifi.NewError(unifi.CodeResponseInvalid, "controller ordering was invalid")
	}
	before, err := uuidSlice(raw["beforeSystemDefined"])
	if err != nil {
		return policy.RuleOrder{}, unifi.NewError(unifi.CodeResponseInvalid, "controller ordering was invalid")
	}
	after, err := uuidSlice(raw["afterSystemDefined"])
	if err != nil {
		return policy.RuleOrder{}, unifi.NewError(unifi.CodeResponseInvalid, "controller ordering was invalid")
	}
	order := policy.RuleOrder{BeforeSystemDefined: before, AfterSystemDefined: after}
	if err := order.VerifyUnique(); err != nil {
		return policy.RuleOrder{}, unifi.NewError(unifi.CodeResponseInvalid, "controller ordering was invalid")
	}
	return order, nil
}

func uuidSlice(raw any) ([]string, error) {
	items, ok := raw.([]any)
	if !ok || items == nil || len(items) > 2000 {
		return nil, errors.New("invalid order slice")
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, errors.New("order entry not string")
		}
		norm, err := policy.ParseUUID(s)
		if err != nil {
			return nil, err
		}
		out = append(out, norm)
	}
	return out, nil
}

// CreatePreview validates a new disabled policy and returns its proposal.
func (c *Controller) CreatePreview(ctx context.Context, siteID string, fields map[string]any, reason string) (*policy.Proposal, error) {
	normSite, err := policy.ParseUUID(siteID)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "site_id must be a UUID")
	}
	after, err := policy.CreateRuleBody(fields)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, err.Error())
	}
	target, err := extractBodyTarget(normSite, after)
	if err != nil {
		return nil, err
	}
	if err := policy.CheckPolicy(c.scope, c.opts, target, ""); err != nil {
		return nil, targetRefused(err)
	}
	if err := c.checkReferences(ctx, normSite, after); err != nil {
		return nil, err
	}
	order, err := c.Order(ctx, target)
	if err != nil {
		return nil, err
	}
	return policy.ParseProposal(map[string]any{
		"operation": policy.OpCreate,
		"target":    targetToMap(target),
		"policy_id": nil,
		"before":    nil,
		"after":     after,
		"order":     orderToMap(order),
		"reason":    reason,
	})
}

// ChangePreview builds an update (when edit != nil) or delete (when edit == nil) proposal.
func (c *Controller) ChangePreview(ctx context.Context, siteID, policyID, reason string, edit map[string]any) (*policy.Proposal, error) {
	normSite, err := policy.ParseUUID(siteID)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "site_id must be a UUID")
	}
	normPol, err := policy.ParseUUID(policyID)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "policy_id must be a UUID")
	}
	before, err := c.Rule(ctx, normSite, normPol)
	if err != nil {
		return nil, err
	}
	target, err := userTarget(normSite, normPol, before)
	if err != nil {
		return nil, err
	}
	if err := policy.CheckPolicy(c.scope, c.opts, target, normPol); err != nil {
		return nil, targetRefused(err)
	}
	order, err := c.Order(ctx, target)
	if err != nil {
		return nil, err
	}
	if order.Without(normPol).Equal(order) {
		return nil, unifi.NewError(unifi.CodeTargetRefused, "policy is absent from the user-defined ordering")
	}
	if edit == nil {
		return policy.ParseProposal(map[string]any{
			"operation": policy.OpDelete,
			"target":    targetToMap(target),
			"policy_id": normPol,
			"before":    before,
			"after":     nil,
			"order":     orderToMap(order),
			"reason":    reason,
		})
	}
	current, err := supportedBody(before)
	if err != nil {
		return nil, err
	}
	after, err := policy.ApplyEdit(current, edit)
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
	if err := c.checkReferences(ctx, normSite, after); err != nil {
		return nil, err
	}
	return policy.ParseProposal(map[string]any{
		"operation": policy.OpUpdate,
		"target":    targetToMap(target),
		"policy_id": normPol,
		"before":    before,
		"after":     after,
		"order":     orderToMap(order),
		"reason":    reason,
	})
}

// ReorderPreview validates a policy ordering permutation while keeping protected rules pinned.
func (c *Controller) ReorderPreview(ctx context.Context, siteID, srcZone, dstZone string, afterOrder policy.RuleOrder, reason string) (*policy.Proposal, error) {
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
	target := policy.RuleTarget{SiteID: normSite, SourceZone: normSrc, DestinationZone: normDst}
	if err := policy.CheckReorder(c.scope, c.opts, target); err != nil {
		return nil, targetRefused(err)
	}
	order, err := c.Order(ctx, target)
	if err != nil {
		return nil, err
	}
	if err := policy.ValidateReorder(order, afterOrder); err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, err.Error())
	}
	if err := policy.CheckReorderPositions(c.scope, order, afterOrder); err != nil {
		return nil, targetRefused(err)
	}
	return policy.ParseProposal(map[string]any{
		"operation":   policy.OpReorder,
		"target":      targetToMap(target),
		"order":       orderToMap(order),
		"after_order": orderToMap(afterOrder),
		"reason":      reason,
	})
}

// ListCreatePreview validates a traffic matching list creation proposal.
func (c *Controller) ListCreatePreview(_ context.Context, siteID string, body map[string]any, reason string) (*policy.Proposal, error) {
	normSite, err := policy.ParseUUID(siteID)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "site_id must be a UUID")
	}
	if err := policy.CheckListSite(c.scope, c.opts, normSite); err != nil {
		return nil, targetRefused(err)
	}
	after, err := policy.CanonicalTrafficList(body)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, err.Error())
	}
	return policy.ParseProposal(map[string]any{
		"operation": policy.OpTrafficListCreate,
		"site_id":   normSite,
		"list_id":   nil,
		"before":    nil,
		"after":     after,
		"reason":    reason,
	})
}

// ListUpdatePreview validates a traffic matching list update proposal and scans all references.
func (c *Controller) ListUpdatePreview(ctx context.Context, siteID, listID string, body map[string]any, reason string) (*policy.Proposal, error) {
	normSite, err := policy.ParseUUID(siteID)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "site_id must be a UUID")
	}
	normList, err := policy.ParseUUID(listID)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "list_id must be a UUID")
	}
	if err := policy.CheckListSite(c.scope, c.opts, normSite); err != nil {
		return nil, targetRefused(err)
	}
	before, err := c.TrafficList(ctx, normSite, normList)
	if err != nil {
		return nil, err
	}
	if err := supportedList(before); err != nil {
		return nil, err
	}
	after, err := policy.CanonicalTrafficList(body)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, err.Error())
	}
	if err := checkListChange(before, after, unifi.CodeInputInvalid); err != nil {
		return nil, err
	}
	if err := c.checkListUsers(ctx, normSite, normList, false); err != nil {
		return nil, err
	}
	return policy.ParseProposal(map[string]any{
		"operation": policy.OpTrafficListUpdate,
		"site_id":   normSite,
		"list_id":   normList,
		"before":    before,
		"after":     after,
		"reason":    reason,
	})
}

// ListDeletePreview validates a traffic matching list deletion proposal and scans all references.
func (c *Controller) ListDeletePreview(ctx context.Context, siteID, listID, reason string) (*policy.Proposal, error) {
	normSite, err := policy.ParseUUID(siteID)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "site_id must be a UUID")
	}
	normList, err := policy.ParseUUID(listID)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "list_id must be a UUID")
	}
	if err := policy.CheckListSite(c.scope, c.opts, normSite); err != nil {
		return nil, targetRefused(err)
	}
	before, err := c.TrafficList(ctx, normSite, normList)
	if err != nil {
		return nil, err
	}
	if err := c.checkListUsers(ctx, normSite, normList, true); err != nil {
		return nil, err
	}
	return policy.ParseProposal(map[string]any{
		"operation": policy.OpTrafficListDelete,
		"site_id":   normSite,
		"list_id":   normList,
		"before":    before,
		"after":     nil,
		"reason":    reason,
	})
}

// Recheck validates proposal scope, invariants, hard blocks, references, and controller drift
// immediately before sending a single write.
func (c *Controller) Recheck(ctx context.Context, p *policy.Proposal) error {
	if p == nil {
		return unifi.NewError(unifi.CodeTargetRefused, "proposal is required")
	}
	if p.IsBatch() {
		return c.RecheckBatch(ctx, p)
	}
	if err := c.checkProposalScope(p); err != nil {
		return err
	}
	if p.IsReorder() {
		return c.recheckReorder(ctx, p)
	}
	if p.IsTrafficList() {
		return c.recheckList(ctx, p)
	}
	return c.recheckPolicy(ctx, p)
}

func (c *Controller) checkProposalScope(p *policy.Proposal) error {
	switch {
	case p.IsBatch():
		return c.checkBatchScope(p)
	case p.IsReorder():
		return targetRefused(policy.CheckReorder(c.scope, c.opts, p.Target))
	case p.IsTrafficList():
		return targetRefused(policy.CheckListSite(c.scope, c.opts, p.SiteID))
	default:
		return targetRefused(policy.CheckPolicy(c.scope, c.opts, p.Target, p.PolicyID))
	}
}

func (c *Controller) recheckReorder(ctx context.Context, p *policy.Proposal) error {
	if err := policy.ValidateReorder(p.Order, p.AfterOrder); err != nil {
		return unifi.NewError(unifi.CodeTargetRefused, "invalid reorder proposal")
	}
	if err := policy.CheckReorderPositions(c.scope, p.Order, p.AfterOrder); err != nil {
		return targetRefused(err)
	}
	current, err := c.Order(ctx, p.Target)
	if err != nil {
		return err
	}
	if !current.Equal(p.Order) {
		return unifi.NewError(unifi.CodePolicyChanged, "rule order changed since the approved preview")
	}
	return nil
}

func (c *Controller) recheckList(ctx context.Context, p *policy.Proposal) error {
	if p.Operation == policy.OpTrafficListCreate {
		if p.ListID != "" || p.Before != nil {
			return unifi.NewError(unifi.CodeTargetRefused, "invalid create proposal")
		}
		_, err := approvedList(p.After)
		return err
	}
	if p.ListID == "" || p.Before == nil {
		return unifi.NewError(unifi.CodeTargetRefused, "a current list is required")
	}
	current, err := c.TrafficList(ctx, p.SiteID, p.ListID)
	if err != nil {
		return err
	}
	if !canonicalEqual(current, p.Before) {
		return unifi.NewError(unifi.CodePolicyChanged, "list changed since the approved preview")
	}
	deleting := p.Operation == policy.OpTrafficListDelete
	if !deleting {
		after, err := approvedList(p.After)
		if err != nil {
			return err
		}
		if err := checkListChange(p.Before, after, unifi.CodeTargetRefused); err != nil {
			return err
		}
	} else if p.After != nil {
		return unifi.NewError(unifi.CodeTargetRefused, "delete must describe removal")
	}
	return c.checkListUsers(ctx, p.SiteID, p.ListID, deleting)
}

func (c *Controller) recheckPolicy(ctx context.Context, p *policy.Proposal) error {
	if p.Operation == policy.OpCreate {
		if p.PolicyID != "" || p.Before != nil {
			return unifi.NewError(unifi.CodeTargetRefused, "invalid create proposal")
		}
		body, err := approvedBody(p)
		if err != nil {
			return err
		}
		if enabled, ok := body["enabled"].(bool); !ok || enabled {
			return unifi.NewError(unifi.CodeTargetRefused, "a created rule must start disabled")
		}
		if err := c.checkReferences(ctx, p.Target.SiteID, body); err != nil {
			return err
		}
	} else {
		if p.PolicyID == "" || p.Before == nil {
			return unifi.NewError(unifi.CodeTargetRefused, "a current rule is required")
		}
		current, err := c.Rule(ctx, p.Target.SiteID, p.PolicyID)
		if err != nil {
			return err
		}
		target, err := userTarget(p.Target.SiteID, p.PolicyID, current)
		if err != nil {
			return err
		}
		if !canonicalEqual(current, p.Before) || target != p.Target {
			return unifi.NewError(unifi.CodePolicyChanged, "rule changed since the approved preview")
		}
		if p.Order.Without(p.PolicyID).Equal(p.Order) {
			return unifi.NewError(unifi.CodeTargetRefused, "approved ordering does not include the target")
		}
		if p.Operation == policy.OpUpdate {
			after, err := approvedBody(p)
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
			if err := c.checkReferences(ctx, p.Target.SiteID, after); err != nil {
				return err
			}
		} else if p.After != nil {
			return unifi.NewError(unifi.CodeTargetRefused, "delete must describe removal")
		}
	}
	order, err := c.Order(ctx, p.Target)
	if err != nil {
		return err
	}
	if !order.Equal(p.Order) {
		return unifi.NewError(unifi.CodePolicyChanged, "rule order changed since the approved preview")
	}
	return nil
}

// Send issues exactly one controller write request for p without retries or replays.
func (c *Controller) Send(ctx context.Context, p *policy.Proposal) (map[string]any, error) {
	unifi.MarkWriteAttempted(ctx)
	if p.IsReorder() {
		return c.api.Request(
			ctx,
			http.MethodPut,
			policyPath(p.Target.SiteID, "")+"/ordering",
			zoneQuery(p.Target),
			map[string]any{"orderedFirewallPolicyIds": orderToMap(p.AfterOrder)},
		)
	}
	if p.IsTrafficList() {
		var method string
		switch p.Operation {
		case policy.OpTrafficListCreate:
			method = http.MethodPost
		case policy.OpTrafficListUpdate:
			method = http.MethodPut
		case policy.OpTrafficListDelete:
			method = http.MethodDelete
		}
		return c.api.Request(ctx, method, listPath(p.SiteID, p.ListID), nil, p.After)
	}
	var method string
	switch p.Operation {
	case policy.OpCreate:
		method = http.MethodPost
	case policy.OpUpdate:
		method = http.MethodPut
	case policy.OpDelete:
		method = http.MethodDelete
	}
	return c.api.Request(ctx, method, policyPath(p.Target.SiteID, p.PolicyID), nil, p.After)
}

// ReadBack verifies through controller GET calls that the controller holds the exact approved state.
func (c *Controller) ReadBack(ctx context.Context, p *policy.Proposal, observedID string) (bool, error) {
	if p.IsReorder() {
		order, err := c.Order(ctx, p.Target)
		if err != nil {
			return false, err
		}
		return order.Equal(p.AfterOrder), nil
	}
	if p.IsTrafficList() {
		return c.readBackList(ctx, p, observedID)
	}
	return c.readBackPolicy(ctx, p, observedID)
}

func (c *Controller) readBackList(ctx context.Context, p *policy.Proposal, listID string) (bool, error) {
	if listID == "" {
		return false, nil
	}
	if p.Operation == policy.OpTrafficListDelete {
		_, err := c.TrafficList(ctx, p.SiteID, listID)
		if err == nil {
			return false, nil
		}
		if unifi.CodeOf(err) == unifi.CodeAPIUnsupported {
			return true, nil
		}
		return false, err
	}
	if p.After == nil {
		return false, nil
	}
	observed, err := c.TrafficList(ctx, p.SiteID, listID)
	if err != nil {
		return false, err
	}
	obsName, okON := observed["name"].(string)
	wantName, okWN := p.After["name"].(string)
	obsType, okOT := observed["type"].(string)
	wantType, okWT := p.After["type"].(string)
	if !okON || !okWN || !okOT || !okWT || obsName != wantName || obsType != wantType {
		return false, nil
	}
	return policy.EqualNormalized(
		policy.ListItemsNormalized(observed["items"]),
		policy.ListItemsNormalized(p.After["items"]),
	)
}

func (c *Controller) readBackPolicy(ctx context.Context, p *policy.Proposal, policyID string) (bool, error) {
	_, ok, err := c.readBackPolicyStep(ctx, p.Target, p.Order, p.Operation, policyID, p.After)
	return ok, err
}

func (c *Controller) readBackPolicyStep(ctx context.Context, target policy.RuleTarget, expectedOrder policy.RuleOrder, op, policyID string, after map[string]any) (policy.RuleOrder, bool, error) {
	obsOrder, err := c.Order(ctx, target)
	if err != nil {
		return policy.RuleOrder{}, false, err
	}
	if policyID == "" {
		return obsOrder, false, nil
	}
	if op == policy.OpDelete {
		if !obsOrder.Equal(expectedOrder.Without(policyID)) {
			return obsOrder, false, nil
		}
		_, err := c.Rule(ctx, target.SiteID, policyID)
		if err == nil {
			return obsOrder, false, nil
		}
		if unifi.CodeOf(err) == unifi.CodeAPIUnsupported {
			return obsOrder, true, nil
		}
		return obsOrder, false, err
	}
	if op == policy.OpCreate {
		if !obsOrder.Without(policyID).Equal(expectedOrder) || obsOrder.Equal(expectedOrder) {
			return obsOrder, false, nil
		}
	} else if !obsOrder.Equal(expectedOrder) {
		return obsOrder, false, nil
	}
	ok, err := c.policyMatchesBody(ctx, target, policyID, after)
	return obsOrder, ok, err
}

func (c *Controller) policyMatchesBody(ctx context.Context, target policy.RuleTarget, policyID string, after map[string]any) (bool, error) {
	if after == nil {
		return false, nil
	}
	observed, err := c.Rule(ctx, target.SiteID, policyID)
	if err != nil {
		return false, err
	}
	gotTarget, err := userTarget(target.SiteID, policyID, observed)
	if err != nil || gotTarget != target {
		return false, err
	}
	// Any omitted write field must be unset or equal a strict-type controller default.
	for k := range writeFields {
		if _, approved := after[k]; approved {
			continue
		}
		if !isUnsetOrDefault(k, observed[k]) {
			return false, nil
		}
	}
	projected := make(map[string]any, len(after))
	for k := range after {
		projected[k] = observed[k]
	}
	return policy.EqualNormalized(projected, after)
}

func (c *Controller) checkReferences(ctx context.Context, siteID string, body map[string]any) error {
	scopeMap, _ := body["ipProtocolScope"].(map[string]any)
	version, _ := scopeMap["ipVersion"].(string)
	refs, err := policy.ListReferences(body)
	if err != nil {
		return unifi.NewError(unifi.CodeRuleUnsupported, "rule references could not be inspected")
	}
	for _, ref := range refs {
		accepted := map[string]struct{}{"PORTS": {}}
		if ref.Kind == "ip" {
			accepted = addressListsByVersion[version]
		}
		found, err := c.api.Get(ctx, listPath(siteID, ref.ListID), nil)
		if err != nil {
			if unifi.CodeOf(err) == unifi.CodeAPIUnsupported {
				return unifi.NewError(unifi.CodeInputInvalid, "a referenced traffic matching list does not exist")
			}
			return err
		}
		listType, ok := found["type"].(string)
		if !ok {
			return unifi.NewError(unifi.CodeInputInvalid, "a referenced traffic matching list does not fit this selector")
		}
		if _, fit := accepted[listType]; !fit {
			return unifi.NewError(unifi.CodeInputInvalid, "a referenced traffic matching list does not fit this selector")
		}
	}
	return nil
}

func (c *Controller) checkListUsers(ctx context.Context, siteID, listID string, deleting bool) error {
	users, err := policy.ScanReferences(ctx, c.api, siteID, listID)
	if err != nil {
		return err
	}
	if deleting && len(users) > 0 {
		return unifi.NewError(unifi.CodeTrafficListReferenced, "a firewall policy still references the list")
	}
	for _, p := range users {
		// Hard-block: never permit changing a list referenced by a system-defined or default-index policy.
		if !isUserDefined(p) {
			return unifi.NewError(unifi.CodeTrafficListReferenced, "a system-defined policy references the list")
		}
		rawID, _ := p["id"].(string)
		polID, err := policy.ParseUUID(rawID)
		if err == nil && policy.IsListException(c.scope, c.opts, listID, polID) {
			continue
		}
		if err != nil {
			return unifi.NewError(unifi.CodeTrafficListReferenced, "a policy outside the configured firewall scope references the list")
		}
		target, terr := extractBodyTarget(siteID, p)
		if terr != nil {
			return unifi.NewError(unifi.CodeTrafficListReferenced, "a policy outside the configured firewall scope references the list")
		}
		if err := policy.CheckPolicy(c.scope, c.opts, target, polID); err != nil {
			return unifi.NewError(unifi.CodeTrafficListReferenced, "a policy outside the configured firewall scope references the list")
		}
	}
	return nil
}

func userTarget(siteID, policyID string, rule map[string]any) (policy.RuleTarget, error) {
	gotID, _ := rule["id"].(string)
	if strings.ToLower(gotID) != strings.ToLower(policyID) || !isUserDefined(rule) {
		return policy.RuleTarget{}, unifi.NewError(unifi.CodeTargetRefused, "only an admitted user-defined policy may change")
	}
	target, err := extractBodyTarget(siteID, rule)
	if err != nil {
		return policy.RuleTarget{}, unifi.NewError(unifi.CodeTargetRefused, "only an admitted user-defined policy may change")
	}
	return target, nil
}

func isUserDefined(rule map[string]any) bool {
	meta, ok := rule["metadata"].(map[string]any)
	if !ok || meta["origin"] != "USER_DEFINED" {
		return false
	}
	return !isDefaultIndex(rule["index"])
}

func isDefaultIndex(v any) bool {
	switch tv := v.(type) {
	case int:
		return tv == DefaultRuleIndex
	case int64:
		return tv == DefaultRuleIndex
	case float64:
		return tv == float64(DefaultRuleIndex)
	default:
		return false
	}
}

func isUnsetOrDefault(key string, val any) bool {
	if val == nil {
		return true
	}
	switch key {
	case "reportFlowEnabled":
		b, ok := val.(bool)
		return ok && b
	case "description":
		s, ok := val.(string)
		return ok && s == ""
	default:
		return false
	}
}

func extractBodyTarget(siteID string, body map[string]any) (policy.RuleTarget, error) {
	src, okS := body["source"].(map[string]any)
	dst, okD := body["destination"].(map[string]any)
	if !okS || !okD {
		return policy.RuleTarget{}, unifi.NewError(unifi.CodeRuleUnsupported, "rule zones are missing")
	}
	srcRaw, okSR := src["zoneId"].(string)
	dstRaw, okDR := dst["zoneId"].(string)
	if !okSR || !okDR {
		return policy.RuleTarget{}, unifi.NewError(unifi.CodeRuleUnsupported, "rule zones are missing")
	}
	srcZone, err := policy.ParseUUID(srcRaw)
	if err != nil {
		return policy.RuleTarget{}, unifi.NewError(unifi.CodeRuleUnsupported, "rule source zone is invalid")
	}
	dstZone, err := policy.ParseUUID(dstRaw)
	if err != nil {
		return policy.RuleTarget{}, unifi.NewError(unifi.CodeRuleUnsupported, "rule destination zone is invalid")
	}
	return policy.RuleTarget{SiteID: siteID, SourceZone: srcZone, DestinationZone: dstZone}, nil
}

func writeBody(rule map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(rule))
	for k, v := range rule {
		if _, resp := responseFields[k]; resp {
			continue
		}
		if _, writable := writeFields[k]; !writable {
			return nil, unifi.NewError(unifi.CodeRuleUnsupported, "controller rule is outside the supported replacement profile")
		}
		out[k] = v
	}
	for _, req := range requiredFields {
		if _, present := out[req]; !present {
			return nil, unifi.NewError(unifi.CodeRuleUnsupported, "controller rule is outside the supported replacement profile")
		}
	}
	return out, nil
}

func supportedBody(rule map[string]any) (map[string]any, error) {
	wb, err := writeBody(rule)
	if err != nil {
		return nil, err
	}
	canon, err := policy.CanonicalPolicy(wb)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeRuleUnsupported, "controller rule is outside the supported replacement profile")
	}
	return canon, nil
}

func approvedBody(p *policy.Proposal) (map[string]any, error) {
	return approvedBodyFor(p.Target, p.After)
}

func approvedBodyFor(expectedTarget policy.RuleTarget, after map[string]any) (map[string]any, error) {
	if after == nil {
		return nil, unifi.NewError(unifi.CodeTargetRefused, "the proposal carries no replacement body")
	}
	body, err := policy.CanonicalPolicy(after)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeRuleUnsupported, "the approved body is outside the supported profile")
	}
	if !canonicalEqual(body, after) {
		return nil, unifi.NewError(unifi.CodeTargetRefused, "the approved body is not canonical")
	}
	target, err := extractBodyTarget(expectedTarget.SiteID, body)
	if err != nil || target != expectedTarget {
		return nil, unifi.NewError(unifi.CodeTargetRefused, "the approved body leaves its zone pair")
	}
	return body, nil
}

func supportedList(current map[string]any) error {
	_, err := policy.CanonicalTrafficList(map[string]any{
		"name":  current["name"],
		"type":  current["type"],
		"items": current["items"],
	})
	if err != nil {
		return unifi.NewError(unifi.CodeRuleUnsupported, "controller traffic matching list is outside the supported profile")
	}
	return nil
}

func approvedList(after map[string]any) (map[string]any, error) {
	if after == nil {
		return nil, unifi.NewError(unifi.CodeTargetRefused, "the proposal carries no replacement body")
	}
	body, err := policy.CanonicalTrafficList(after)
	if err != nil {
		return nil, unifi.NewError(unifi.CodeRuleUnsupported, "the approved list is outside the supported profile")
	}
	if !canonicalEqual(body, after) {
		return nil, unifi.NewError(unifi.CodeTargetRefused, "the approved list is not canonical")
	}
	return body, nil
}

func checkListChange(before, after map[string]any, code string) error {
	bType, okB := before["type"].(string)
	aType, okA := after["type"].(string)
	if !okB || !okA || aType != bType {
		return unifi.NewError(code, "a traffic matching list cannot change its type")
	}
	sameItems, err := policy.EqualNormalized(
		policy.ListItemsNormalized(after["items"]),
		policy.ListItemsNormalized(before["items"]),
	)
	if err != nil {
		return unifi.NewError(code, "the traffic matching list could not be compared")
	}
	bName, okBN := before["name"].(string)
	aName, okAN := after["name"].(string)
	if !okBN || !okAN {
		return unifi.NewError(code, "the traffic matching list could not be compared")
	}
	if aName == bName && sameItems {
		return unifi.NewError(code, "the edit does not change the list")
	}
	return nil
}

func canonicalEqual(a, b any) bool {
	ca, errA := policy.CanonicalJSON(a)
	cb, errB := policy.CanonicalJSON(b)
	return errA == nil && errB == nil && bytes.Equal(ca, cb)
}

func targetRefused(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*policy.TargetRefusedError](err); ok {
		return unifi.NewError(unifi.CodeTargetRefused, strings.TrimPrefix(err.Error(), policy.TargetRefusedCode+": "))
	}
	return unifi.NewError(unifi.CodeTargetRefused, "target is outside the configured firewall scope")
}

func targetToMap(t policy.RuleTarget) map[string]any {
	return map[string]any{
		"site_id":          t.SiteID,
		"source_zone":      t.SourceZone,
		"destination_zone": t.DestinationZone,
	}
}

func orderToMap(o policy.RuleOrder) map[string]any {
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
