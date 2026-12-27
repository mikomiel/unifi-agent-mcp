package diagnostics

import (
	"context"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

var aclFilterKeys = map[string]struct{}{
	"type":                 {},
	"matchOpposite":        {},
	"ipAddressesOrSubnets": {},
	"macAddresses":         {},
	"networkId":            {},
	"networkIds":           {},
	"networkIdFilter":      {},
	"deviceIds":            {},
	"prefixLength":         {},
	"portFilter":           {},
	"portsFilter":          {},
	"ports":                {},
	"start":                {},
	"stop":                 {},
	"value":                {},
}

func safeACLValue(v any) (any, bool) {
	switch tv := v.(type) {
	case map[string]any:
		if tv == nil {
			return nil, false
		}
		out := make(map[string]any)
		truncated := false
		for k, item := range tv {
			if _, allowed := aclFilterKeys[k]; !allowed {
				continue
			}
			sanitized, childTrunc := safeACLValue(item)
			if k == "prefixLength" && item != nil && sanitized == nil {
				// Keep non-nil invalid values fail-closed instead of turning into nil (default 48).
				sanitized = false
			}
			out[k] = sanitized
			if childTrunc {
				truncated = true
			}
		}
		return out, truncated
	case []any:
		truncated := len(tv) > unifi.MaxSelectorItems
		limit := min(len(tv), unifi.MaxSelectorItems)
		out := make([]any, 0, limit)
		for _, item := range tv[:limit] {
			sanitized, childTrunc := safeACLValue(item)
			out = append(out, sanitized)
			if childTrunc {
				truncated = true
			}
		}
		return out, truncated
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return nil, false
		}
		return tv, false
	case string, int, int64, bool, nil:
		return tv, false
	default:
		return nil, false
	}
}

func setIfACLFilter(dst, src map[string]any, dstKey, srcKey string) bool {
	raw, ok := src[srcKey]
	if !ok || raw == nil {
		return false
	}
	san, truncated := safeACLValue(raw)
	switch sv := san.(type) {
	case map[string]any:
		if len(sv) > 0 {
			dst[dstKey] = sv
		}
	case []any:
		if len(sv) > 0 {
			dst[dstKey] = sv
		}
	case string:
		if sv != "" {
			dst[dstKey] = sv
		}
	case int, int64, bool:
		dst[dstKey] = sv
	}
	return truncated
}

func normalizeACLRule(raw map[string]any) (map[string]any, bool) {
	out := map[string]any{}
	setIfText(out, raw, "id", "id")
	setIfText(out, raw, "name", "name")
	setIfText(out, raw, "description", "description")
	setIfBool(out, raw, "enabled", "enabled")
	setIfInt(out, raw, "index", "index")
	setIfText(out, raw, "type", "type")
	setIfText(out, raw, "action", "action")

	truncated := false
	if setIfACLFilter(out, raw, "protocol_filter", "protocolFilter") {
		truncated = true
	}
	if s, ok := textVal(raw["networkIdFilter"]); ok {
		out["network_id_filter"] = s
	} else if rawNF, ok := raw["networkIdFilter"]; ok && rawNF != nil {
		san, tr := safeACLValue(rawNF)
		if tr {
			truncated = true
		}
		switch sv := san.(type) {
		case map[string]any:
			out["network_id_filter"] = sv
		case []any:
			out["network_id_filter"] = sv
		default:
			// Preserve a non-matching sentinel for present scalar/empty values so matching fails closed.
			out["network_id_filter"] = map[string]any{}
		}
	}
	if setIfACLFilter(out, raw, "source_filter", "sourceFilter") {
		truncated = true
	}
	if setIfACLFilter(out, raw, "destination_filter", "destinationFilter") {
		truncated = true
	}
	if setIfACLFilter(out, raw, "enforcing_device_filter", "enforcingDeviceFilter") {
		truncated = true
	}
	setIfMeta(out, raw)
	if truncated {
		out["truncated"] = true
	}
	return out, truncated
}

func parseEthernetMAC(v any) (net.HardwareAddr, bool) {
	s, ok := v.(string)
	if !ok || s == "" {
		return nil, false
	}
	mac, err := net.ParseMAC(s)
	if err != nil || len(mac) != 6 {
		return nil, false
	}
	return mac, true
}

func macPrefixMatches(clientMAC, ruleMAC net.HardwareAddr, prefixLen int64) bool {
	if len(clientMAC) != 6 || len(ruleMAC) != 6 || prefixLen < 1 || prefixLen > 48 {
		return false
	}
	for bit := int64(0); bit < prefixLen; bit++ {
		byteIdx := bit / 8
		mask := byte(1) << (7 - (bit % 8))
		if (clientMAC[byteIdx] & mask) != (ruleMAC[byteIdx] & mask) {
			return false
		}
	}
	return true
}

func aclNetworkFilterIDs(v any) []string {
	out := make([]string, 0)
	switch tv := v.(type) {
	case string:
		if tv != "" {
			out = append(out, tv)
		}
	case []any:
		for _, item := range tv {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	case map[string]any:
		for _, key := range []string{"networkId", "value"} {
			if s, ok := tv[key].(string); ok && s != "" {
				out = append(out, s)
			}
		}
		if items, ok := tv["networkIds"].([]any); ok {
			for _, item := range items {
				if s, ok := item.(string); ok && s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func aclsReferencingClient(client map[string]any, siteID string, acls []map[string]any) []map[string]any {
	_, clientIP, hasIP := clientTargets(client)
	clientMAC, hasMAC := parseEthernetMAC(client["mac_address"])
	var clientNetID string
	if netObj, ok := client["network"].(map[string]any); ok {
		clientNetID, _ = netObj["id"].(string)
	}

	refs := make([]map[string]any, 0)
	for _, rule := range acls {
		if nf, hasNF := rule["network_id_filter"]; hasNF {
			if clientNetID == "" {
				continue
			}
			netIDs := aclNetworkFilterIDs(nf)
			if !slices.ContainsFunc(netIDs, func(id string) bool {
				return strings.EqualFold(id, clientNetID)
			}) {
				continue
			}
		}
		if aclEndpointMatches(rule["source_filter"], clientIP, hasIP, clientMAC, hasMAC, clientNetID) ||
			aclEndpointMatches(rule["destination_filter"], clientIP, hasIP, clientMAC, hasMAC, clientNetID) {
			refs = append(refs, map[string]any{
				"site_id": siteID,
				"id":      rule["id"],
				"name":    rule["name"],
				"index":   rule["index"],
			})
		}
	}
	return refs
}

func aclEndpointMatches(filter any, clientIP netip.Addr, hasIP bool, clientMAC net.HardwareAddr, hasMAC bool, clientNetID string) bool {
	if filter == nil {
		return false
	}
	pending := []any{filter}
	for len(pending) > 0 {
		cur := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch tv := cur.(type) {
		case map[string]any:
			if rawIPs, ok := tv["ipAddressesOrSubnets"].([]any); ok && hasIP {
				for _, item := range rawIPs {
					if addr, ok := parseIP(item); ok && addr.BitLen() == clientIP.BitLen() && addr == clientIP {
						return true
					}
					if pfx, ok := parsePrefix(item); ok && pfx.Addr().BitLen() == clientIP.BitLen() && pfx.Contains(clientIP) {
						return true
					}
				}
			}
			if rawNets, ok := tv["networkIds"].([]any); ok && clientNetID != "" {
				for _, item := range rawNets {
					if s, ok := item.(string); ok && strings.EqualFold(s, clientNetID) {
						return true
					}
				}
			}
			if rawMACs, ok := tv["macAddresses"].([]any); ok && hasMAC {
				prefixLen := int64(48)
				validPrefix := true
				if rawPrefix, hasPrefix := tv["prefixLength"]; hasPrefix && rawPrefix != nil {
					n, ok := intVal(rawPrefix)
					if !ok || n < 1 || n > 48 {
						validPrefix = false
					} else {
						prefixLen = n
					}
				}
				if validPrefix {
					for _, item := range rawMACs {
						if ruleMAC, ok := parseEthernetMAC(item); ok && macPrefixMatches(clientMAC, ruleMAC, prefixLen) {
							return true
						}
					}
				}
			}
			for k, child := range tv {
				switch k {
				case "ipAddressesOrSubnets", "networkIds", "macAddresses", "deviceIds", "portFilter", "portsFilter", "ports":
					continue
				}
				switch child.(type) {
				case map[string]any, []any:
					pending = append(pending, child)
				}
			}
		case []any:
			pending = append(pending, tv...)
		}
	}
	return false
}

// BuildACLRules lists site switch ACL rules using a strict secret-free allowlist
// with optional site UUID and enabled filtering.
func BuildACLRules(ctx context.Context, api API, siteID string, enabled *bool) (map[string]any, error) {
	normSiteID, err := parseOptionalSiteID(siteID)
	if err != nil {
		return nil, err
	}
	info, sitesPage, err := sitePages(ctx, api)
	if err != nil {
		return nil, err
	}
	unavailable := map[string]struct{}{}
	truncated := sitesPage.Truncated
	sites := make([]map[string]any, 0, len(sitesPage.Items))
	totalMatching := 0

	for _, rawSite := range sitesPage.Items {
		site := normalizeSite(rawSite)
		curSiteID, ok := site["id"].(string)
		if !ok {
			if normSiteID == "" {
				unavailable["site_without_id"] = struct{}{}
			}
			continue
		}
		if normSiteID != "" && !strings.EqualFold(curSiteID, normSiteID) {
			continue
		}

		aclPage, err := optionalPage(ctx, api, sitePath(curSiteID, "acl-rules"), "acl_rules", unavailable)
		if err != nil {
			return nil, err
		}
		truncated = truncated || aclPage.Truncated

		matching := make([]map[string]any, 0, len(aclPage.Items))
		for _, rawRule := range aclPage.Items {
			rule, tr := normalizeACLRule(rawRule)
			if tr {
				truncated = true
			}
			if enabled != nil {
				got, ok := rule["enabled"].(bool)
				if !ok || got != *enabled {
					continue
				}
			}
			matching = append(matching, rule)
		}
		sortPolicyRefs(matching)
		site["acl_rules"] = matching
		site["totals"] = map[string]any{
			"acl_rules":          len(aclPage.Items),
			"matching_acl_rules": len(matching),
		}
		sites = append(sites, site)
		totalMatching += len(matching)
	}

	result := envelope(info, len(unavailable) > 0 || truncated, unavailable, truncated)
	result["sites"] = sites
	result["totals"] = map[string]any{
		"sites":     len(sites),
		"acl_rules": totalMatching,
	}
	return result, nil
}
