package policy

import (
	"context"
	"math"
	"net/url"
	"strconv"
	"strings"

	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

// MaxListItems bounds members in a traffic matching list write body.
const MaxListItems = 2000

// PolicyGetter is the narrow controller read interface required by ScanReferences.
type PolicyGetter interface {
	Get(ctx context.Context, path string, query url.Values) (map[string]any, error)
}

// CanonicalTrafficList validates a traffic matching list write body and returns its canonical map.
// IPv6 lists accept IP_ADDRESS and SUBNET only (no IP_ADDRESS_RANGE).
func CanonicalTrafficList(body map[string]any) (map[string]any, error) {
	if body == nil {
		return nil, schemaErr("", "traffic matching list body must be an object")
	}
	if err := rejectUnknownKeys(body, allowKeys("name", "type", "items"), ""); err != nil {
		return nil, err
	}
	name, err := parseName(body["name"], "name")
	if err != nil {
		return nil, err
	}
	listType, err := decodeStrictString(body["type"], "type")
	if err != nil {
		return nil, err
	}
	switch listType {
	case "PORTS", "IPV4_ADDRESSES", "IPV6_ADDRESSES":
	default:
		return nil, schemaErr("type", "unsupported traffic matching list type")
	}
	rawItems, err := requireSlice(body["items"], "items", 1, MaxListItems)
	if err != nil {
		return nil, err
	}
	items := make([]any, 0, len(rawItems))
	for i, rawItem := range rawItems {
		itemPath := joinPath("items", strconv.Itoa(i))
		if listType == "PORTS" {
			item, err := parsePortItem(rawItem, itemPath)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
			continue
		}
		item, isV6, err := parseIPItem(rawItem, itemPath)
		if err != nil {
			return nil, err
		}
		if item["type"] == "IP_ADDRESS_RANGE" && listType == "IPV6_ADDRESSES" {
			return nil, schemaErr(itemPath, "an IPv6 list does not take an address range")
		}
		wantV6 := listType == "IPV6_ADDRESSES"
		if isV6 != wantV6 {
			return nil, schemaErr(itemPath, "address family does not fit list type")
		}
		items = append(items, item)
	}
	if err := parseUniqueCanonicalObjects(items, "items"); err != nil {
		return nil, err
	}
	return map[string]any{
		"name":  name,
		"type":  listType,
		"items": items,
	}, nil
}

// ListProjection returns only {id, name, type, items} for a controller traffic matching list,
// failing with UNIFI_RULE_UNSUPPORTED if the object is outside the supported profile.
func ListProjection(raw map[string]any, listID string) (map[string]any, error) {
	normID, err := ParseUUID(listID)
	if err != nil || raw == nil {
		return nil, unifi.NewError(unifi.CodeRuleUnsupported, "controller traffic matching list is outside the supported profile")
	}
	id, okID := raw["id"].(string)
	name, okName := raw["name"].(string)
	listType, okType := raw["type"].(string)
	items, okItems := raw["items"].([]any)
	if !okID || !okName || !okType || !okItems || strings.ToLower(id) != normID {
		return nil, unifi.NewError(unifi.CodeRuleUnsupported, "controller traffic matching list is outside the supported profile")
	}
	return map[string]any{
		"id":    normID,
		"name":  name,
		"type":  listType,
		"items": items,
	}, nil
}

// ListItemsNormalized returns list items normalized in spelling and canonical order.
func ListItemsNormalized(items any) any {
	wrapper := Normalized(map[string]any{"items": items})
	if m, ok := wrapper.(map[string]any); ok {
		return m["items"]
	}
	return items
}

// ScanReferences returns every firewall policy in siteID that references listID at any depth,
// failing closed with UNIFI_SCAN_INCOMPLETE on any API error, missing/changing/oversized totalCount,
// unreadable policy, duplicate policy ID across pages, or mismatched page count.
func ScanReferences(ctx context.Context, api PolicyGetter, siteID, listID string) ([]map[string]any, error) {
	normSite, err := ParseUUID(siteID)
	if err != nil {
		return nil, scanIncomplete("invalid site ID")
	}
	normList, err := ParseUUID(listID)
	if err != nil {
		return nil, scanIncomplete("invalid list ID")
	}
	path := "/v1/sites/" + normSite + "/firewall/policies"
	policies := make([]map[string]any, 0)
	known := make(map[string]struct{})
	hasTotal := false
	total := 0
	for {
		q := url.Values{
			"offset": {strconv.Itoa(len(policies))},
			"limit":  {strconv.Itoa(unifi.PageLimit)},
		}
		page, err := api.Get(ctx, path, q)
		if err != nil {
			code := unifi.CodeOf(err)
			if code == "" {
				code = unifi.CodeUpstreamUnavailable
			}
			return nil, scanIncomplete(code)
		}
		count, ok := parseTotalCount(page["totalCount"])
		if !ok || count > unifi.MaxItemsPerFamily || (hasTotal && count != total) {
			return nil, scanIncomplete("the policy count is missing, changing, or too large")
		}
		hasTotal = true
		total = count
		members, ok := page["data"].([]any)
		if !ok {
			return nil, scanIncomplete("a page holds a policy that cannot be read")
		}
		for _, member := range members {
			obj, ok := member.(map[string]any)
			if !ok || obj == nil {
				return nil, scanIncomplete("a page holds a policy that cannot be read")
			}
			id, ok := obj["id"].(string)
			if !ok || id == "" {
				return nil, scanIncomplete("a page holds a policy that cannot be read")
			}
			normID := strings.ToLower(id)
			if _, dup := known[normID]; dup {
				return nil, scanIncomplete("a policy appeared on two pages")
			}
			known[normID] = struct{}{}
			policies = append(policies, obj)
		}
		if len(policies) == total {
			break
		}
		if len(members) == 0 || len(policies) > total {
			return nil, scanIncomplete("the pages do not add up to the policy count")
		}
	}
	matches := make([]map[string]any, 0)
	for _, p := range policies {
		if valueNamesList(p, normList) {
			matches = append(matches, p)
		}
	}
	return matches, nil
}

func scanIncomplete(detail string) error {
	return unifi.NewError(unifi.CodeScanIncomplete, "the firewall policy scan is incomplete: "+detail)
}

func parseTotalCount(raw any) (int, bool) {
	switch tv := raw.(type) {
	case int:
		return tv, tv >= 0
	case int64:
		if tv < 0 || tv > math.MaxInt32 {
			return 0, false
		}
		return int(tv), true
	case float64:
		// unifi.Client decodes JSON integers as int64; retain float64 support for callers passing floats.
		if math.IsNaN(tv) || math.IsInf(tv, 0) || tv < 0 || math.Trunc(tv) != tv || tv > float64(math.MaxInt32) {
			return 0, false
		}
		n := int64(tv)
		if n < 0 || n > math.MaxInt32 {
			return 0, false
		}
		return int(n), true
	default:
		return 0, false
	}
}

func valueNamesList(root any, listID string) bool {
	pending := []any{root}
	for len(pending) > 0 {
		item := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch tv := item.(type) {
		case map[string]any:
			for k, v := range tv {
				if k == "trafficMatchingListId" {
					if s, ok := v.(string); ok && strings.ToLower(s) == listID {
						return true
					}
				}
				pending = append(pending, v)
			}
		case []any:
			pending = append(pending, tv...)
		}
	}
	return false
}
