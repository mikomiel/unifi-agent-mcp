// Package diagnostics implements the curated read-only UniFi Network diagnostic builders
// returning secret-free unifi-read.v1 envelopes.
package diagnostics

import (
	"context"
	"maps"
	"math"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

// API is the narrow controller transport interface required by diagnostic builders.
// *unifi.Client satisfies this interface.
type API interface {
	Get(ctx context.Context, path string, query url.Values) (map[string]any, error)
	GetAll(ctx context.Context, path string, extraQuery url.Values) (unifi.PageResult, error)
	GetAllFiltered(ctx context.Context, path, filterExpr string) (unifi.PageResult, error)
}

var filterKeys = map[string]struct{}{
	"type":                      {},
	"matchOpposite":             {},
	"trafficMatchingListId":     {},
	"networkId":                 {},
	"networkIds":                {},
	"items":                     {},
	"domains":                   {},
	"protocol":                  {},
	"preset":                    {},
	"ipVersion":                 {},
	"allowReturnTraffic":        {},
	"ipAddressFilter":           {},
	"macAddressFilter":          {},
	"networkFilter":             {},
	"portFilter":                {},
	"domainFilter":              {},
	"applicationFilter":         {},
	"applicationCategoryFilter": {},
	"regionFilter":              {},
	"siteToSiteVpnTunnelFilter": {},
	"vpnServerFilter":           {},
	"protocolFilter":            {},
	"start":                     {},
	"stop":                      {},
	"value":                     {},
	"mode":                      {},
	"startTime":                 {},
	"stopTime":                  {},
	"days":                      {},
	"name":                      {},
	"macAddresses":              {},
	"vpnServerIds":              {},
	"regions":                   {},
	"applicationIds":            {},
	"applicationCategoryIds":    {},
	"siteToSiteVpnTunnelId":     {},
	"ipv6IidFilter":             {},
	"ipv6Iid":                   {},
	"protocolNumber":            {},
	"typenameFilter":            {},
	"repeatOnDays":              {},
	"date":                      {},
	"startDate":                 {},
	"stopDate":                  {},
	"timeFilter":                {},
}

func sitePath(siteID, suffix string) string {
	return "/v1/sites/" + url.PathEscape(siteID) + "/" + suffix
}

func sitePages(ctx context.Context, api API) (map[string]any, unifi.PageResult, error) {
	info, err := api.Get(ctx, "/v1/info", nil)
	if err != nil {
		return nil, unifi.PageResult{}, err
	}
	sites, err := api.GetAll(ctx, "/v1/sites", nil)
	if err != nil {
		return nil, unifi.PageResult{}, err
	}
	if len(sites.Items) == 0 {
		return nil, unifi.PageResult{}, unifi.NewError(unifi.CodeResponseInvalid, "controller returned no sites")
	}
	return info, sites, nil
}

func optionalPage(ctx context.Context, api API, path, relation string, unavailable map[string]struct{}) (unifi.PageResult, error) {
	page, err := api.GetAll(ctx, path, nil)
	if err != nil {
		if unifi.CodeOf(err) == unifi.CodeAPIUnsupported {
			unavailable[relation] = struct{}{}
			return unifi.PageResult{Items: make([]map[string]any, 0)}, nil
		}
		return unifi.PageResult{}, err
	}
	return page, nil
}

func envelope(info map[string]any, partial bool, unavailable map[string]struct{}, truncated bool) map[string]any {
	unavail := make([]string, 0, len(unavailable))
	for k := range unavailable {
		unavail = append(unavail, k)
	}
	slices.Sort(unavail)
	ctrl := map[string]any{}
	if ver, ok := textVal(info["applicationVersion"]); ok {
		ctrl["application_version"] = ver
	} else {
		ctrl["application_version"] = nil
	}
	return map[string]any{
		"schema":                unifi.APISchema,
		"observed_at":           time.Now().UTC().Format(time.RFC3339),
		"controller":            ctrl,
		"partial":               partial,
		"unavailable_relations": unavail,
		"truncated":             truncated,
	}
}

func textVal(v any) (string, bool) {
	s, ok := v.(string)
	if !ok || s == "" {
		return "", false
	}
	return s, true
}

func boolVal(v any) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func intVal(v any) (int64, bool) {
	switch tv := v.(type) {
	case int:
		return int64(tv), true
	case int64:
		return tv, true
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) || math.Trunc(tv) != tv ||
			tv < float64(math.MinInt32) || tv > float64(math.MaxInt32) {
			return 0, false
		}
		n := int64(tv)
		if n < math.MinInt32 || n > math.MaxInt32 {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}

func stringSlice(v any) []string {
	items, ok := v.([]any)
	if !ok {
		return make([]string, 0)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func metadataVal(raw any) map[string]any {
	obj, ok := raw.(map[string]any)
	if !ok || obj == nil {
		return nil
	}
	out := map[string]any{}
	if origin, ok := textVal(obj["origin"]); ok {
		out["origin"] = origin
	}
	rawCfg, hasCfg := obj["configurable"]
	if !hasCfg {
		rawCfg = obj["isConfigurable"]
	}
	if cfg, ok := boolVal(rawCfg); ok {
		out["configurable"] = cfg
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseIP(v any) (netip.Addr, bool) {
	s, ok := v.(string)
	if !ok || strings.ContainsRune(s, '%') {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr, true
}

func parsePrefix(v any) (netip.Prefix, bool) {
	s, ok := v.(string)
	if !ok || strings.ContainsRune(s, '%') {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

func setIfText(dst, src map[string]any, dstKey, srcKey string) {
	if v, ok := textVal(src[srcKey]); ok {
		dst[dstKey] = v
	}
}

func setIfBool(dst, src map[string]any, dstKey, srcKey string) {
	if v, ok := boolVal(src[srcKey]); ok {
		dst[dstKey] = v
	}
}

func setIfInt(dst, src map[string]any, dstKey, srcKey string) {
	if v, ok := intVal(src[srcKey]); ok {
		dst[dstKey] = v
	}
}

func setIfMeta(dst, src map[string]any) {
	if meta := metadataVal(src["metadata"]); meta != nil {
		dst["metadata"] = meta
	}
}

func normalizeSite(raw map[string]any) map[string]any {
	out := map[string]any{}
	setIfText(out, raw, "id", "id")
	setIfText(out, raw, "name", "name")
	setIfText(out, raw, "internal_reference", "internalReference")
	return out
}

func normalizeNetwork(raw map[string]any) map[string]any {
	out := map[string]any{}
	setIfText(out, raw, "id", "id")
	setIfText(out, raw, "name", "name")
	setIfInt(out, raw, "vlan_id", "vlanId")
	setIfBool(out, raw, "enabled", "enabled")
	setIfBool(out, raw, "default", "default")
	setIfText(out, raw, "management", "management")
	setIfText(out, raw, "zone_id", "zoneId")
	setIfText(out, raw, "managing_device_id", "deviceId")
	if ipv4, ok := raw["ipv4Configuration"].(map[string]any); ok && ipv4 != nil {
		if host, ok := parseIP(ipv4["hostIpAddress"]); ok {
			if prefixLen, ok := intVal(ipv4["prefixLength"]); ok && prefixLen >= 0 && prefixLen <= 128 && prefixLen <= int64(host.BitLen()) {
				out["ipv4_subnet"] = netip.PrefixFrom(host, int(prefixLen)).Masked().String()
			}
		}
		if extras := stringSlice(ipv4["additionalHostIpSubnets"]); len(extras) > 0 {
			out["additional_ipv4_subnets"] = extras
		}
	}
	setIfMeta(out, raw)
	return out
}

func normalizeZone(raw map[string]any) map[string]any {
	out := map[string]any{
		"network_ids": stringSlice(raw["networkIds"]),
	}
	if id, ok := textVal(raw["id"]); ok {
		out["id"] = id
	} else {
		out["id"] = nil
	}
	if name, ok := textVal(raw["name"]); ok {
		out["name"] = name
	} else {
		out["name"] = nil
	}
	if meta := metadataVal(raw["metadata"]); meta != nil {
		out["metadata"] = meta
	} else {
		out["metadata"] = map[string]any{}
	}
	return out
}

func normalizeDevice(raw map[string]any) map[string]any {
	out := map[string]any{}
	setIfText(out, raw, "id", "id")
	setIfText(out, raw, "name", "name")
	setIfText(out, raw, "model", "model")
	setIfText(out, raw, "mac_address", "macAddress")
	setIfText(out, raw, "ip_address", "ipAddress")
	setIfText(out, raw, "state", "state")
	setIfBool(out, raw, "supported", "supported")
	setIfText(out, raw, "firmware_version", "firmwareVersion")
	switch feat := raw["features"].(type) {
	case []any:
		if list := stringSlice(feat); len(list) > 0 {
			out["features"] = list
		}
	case map[string]any:
		names := make([]string, 0, len(feat))
		for k, v := range feat {
			if b, ok := boolVal(v); ok && b {
				names = append(names, k)
			}
		}
		if len(names) > 0 {
			slices.Sort(names)
			out["features"] = names
		}
	}
	if uplink, ok := raw["uplink"].(map[string]any); ok && uplink != nil {
		setIfText(out, uplink, "uplink_device_id", "deviceId")
	}
	if ifaces, ok := raw["interfaces"].(map[string]any); ok && ifaces != nil {
		if rawPorts, ok := ifaces["ports"].([]any); ok {
			ports := make([]map[string]any, 0, len(rawPorts))
			for _, item := range rawPorts {
				pm, ok := item.(map[string]any)
				if !ok || pm == nil {
					continue
				}
				port := map[string]any{}
				setIfInt(port, pm, "index", "idx")
				setIfText(port, pm, "state", "state")
				setIfText(port, pm, "connector", "connector")
				setIfInt(port, pm, "speed_mbps", "speedMbps")
				setIfInt(port, pm, "max_speed_mbps", "maxSpeedMbps")
				ports = append(ports, port)
			}
			if len(ports) > 0 {
				out["ports"] = ports
			}
		}
	}
	return out
}

func normalizeClient(raw map[string]any) map[string]any {
	out := map[string]any{}
	setIfText(out, raw, "id", "id")
	setIfText(out, raw, "name", "name")
	setIfText(out, raw, "type", "type")
	setIfText(out, raw, "mac_address", "macAddress")
	setIfText(out, raw, "ip_address", "ipAddress")
	setIfText(out, raw, "connected_at", "connectedAt")
	setIfText(out, raw, "uplink_device_id", "uplinkDeviceId")
	if access, ok := raw["access"].(map[string]any); ok && access != nil {
		setIfText(out, access, "access_type", "type")
		setIfBool(out, access, "authorized", "authorized")
	}
	return out
}

func mergeClientDetail(dst, detail map[string]any) {
	if extras := stringSlice(detail["ipv6Addresses"]); len(extras) > 0 {
		dst["ipv6_addresses"] = extras
	}
	setIfText(dst, detail, "last_seen_at", "lastSeenAt")
	setIfText(dst, detail, "hostname", "hostname")
	setIfText(dst, detail, "manufacturer", "manufacturer")
	setIfText(dst, detail, "os_name", "osName")
	// Fill core identity fields only if absent from the overview payload.
	for _, pair := range [][2]string{
		{"name", "name"},
		{"type", "type"},
		{"mac_address", "macAddress"},
		{"ip_address", "ipAddress"},
		{"connected_at", "connectedAt"},
		{"uplink_device_id", "uplinkDeviceId"},
	} {
		if _, exists := dst[pair[0]]; !exists {
			setIfText(dst, detail, pair[0], pair[1])
		}
	}
}

func safeFilter(v any) (any, bool) {
	switch tv := v.(type) {
	case map[string]any:
		if tv == nil {
			return nil, false
		}
		out := make(map[string]any)
		truncated := false
		for k, item := range tv {
			if _, allowed := filterKeys[k]; !allowed {
				continue
			}
			sanitized, childTrunc := safeFilter(item)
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
			sanitized, childTrunc := safeFilter(item)
			out = append(out, sanitized)
			if childTrunc {
				truncated = true
			}
		}
		return out, truncated
	case string, int, int64, bool, nil:
		return tv, false
	default:
		return nil, false
	}
}

func normalizeTrafficList(raw map[string]any) map[string]any {
	out := map[string]any{}
	setIfText(out, raw, "id", "id")
	setIfText(out, raw, "name", "name")
	setIfText(out, raw, "type", "type")
	if members, ok := raw["items"].([]any); ok {
		if len(members) > unifi.MaxSelectorItems {
			out["truncated"] = true
		}
		limit := min(len(members), unifi.MaxSelectorItems)
		items := make([]map[string]any, 0, limit)
		for _, member := range members[:limit] {
			itemObj, ok := member.(map[string]any)
			if !ok || itemObj == nil {
				continue
			}
			norm := map[string]any{}
			setIfText(norm, itemObj, "type", "type")
			setIfMatchingScalar(norm, itemObj, "value")
			setIfMatchingScalar(norm, itemObj, "start")
			setIfMatchingScalar(norm, itemObj, "stop")
			if len(norm) > 0 {
				items = append(items, norm)
			}
		}
		if len(items) > 0 {
			out["items"] = items
		}
	}
	return out
}

func setIfMatchingScalar(dst, src map[string]any, key string) {
	if s, ok := src[key].(string); ok {
		dst[key] = s
		return
	}
	if n, ok := intVal(src[key]); ok {
		dst[key] = n
	}
}

func normalizePolicy(raw map[string]any) map[string]any {
	srcMap, _ := raw["source"].(map[string]any)
	dstMap, _ := raw["destination"].(map[string]any)
	actVal, actTrunc := safeFilter(raw["action"])
	srcFilterVal, srcTrunc := safeFilter(srcMap["trafficFilter"])
	dstFilterVal, dstTrunc := safeFilter(dstMap["trafficFilter"])
	protoVal, protoTrunc := safeFilter(raw["ipProtocolScope"])
	schedVal, schedTrunc := safeFilter(raw["schedule"])

	out := map[string]any{}
	setIfText(out, raw, "id", "id")
	setIfText(out, raw, "name", "name")
	setIfText(out, raw, "description", "description")
	setIfBool(out, raw, "enabled", "enabled")
	setIfInt(out, raw, "index", "index")
	if m, ok := actVal.(map[string]any); ok && len(m) > 0 {
		out["action"] = m
	}
	srcOut := map[string]any{}
	if z, ok := textVal(srcMap["zoneId"]); ok {
		srcOut["zone_id"] = z
	}
	if m, ok := srcFilterVal.(map[string]any); ok && len(m) > 0 {
		srcOut["traffic_filter"] = m
	}
	if len(srcOut) > 0 {
		out["source"] = srcOut
	}
	dstOut := map[string]any{}
	if z, ok := textVal(dstMap["zoneId"]); ok {
		dstOut["zone_id"] = z
	}
	if m, ok := dstFilterVal.(map[string]any); ok && len(m) > 0 {
		dstOut["traffic_filter"] = m
	}
	if len(dstOut) > 0 {
		out["destination"] = dstOut
	}
	if m, ok := protoVal.(map[string]any); ok && len(m) > 0 {
		out["ip_protocol_scope"] = m
	}
	if states := stringSlice(raw["connectionStateFilter"]); len(states) > 0 {
		out["connection_states"] = states
	}
	setIfText(out, raw, "ipsec_filter", "ipsecFilter")
	setIfBool(out, raw, "logging_enabled", "loggingEnabled")
	setIfBool(out, raw, "report_flow_enabled", "reportFlowEnabled")
	if m, ok := schedVal.(map[string]any); ok && len(m) > 0 {
		out["schedule"] = m
	}
	setIfMeta(out, raw)
	if actTrunc || srcTrunc || dstTrunc || protoTrunc || schedTrunc {
		out["truncated"] = true
	}
	return out
}

var aclFilterKeys = map[string]struct{}{
	"type":                 {},
	"matchOpposite":        {},
	"ipAddressesOrSubnets": {},
	"macAddresses":         {},
	"networkIds":           {},
	"deviceIds":            {},
	"prefixLength":         {},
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
	case string, int, int64, bool, nil:
		return tv, false
	default:
		return nil, false
	}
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
	if protoVal, pTrunc := safeACLValue(raw["protocolFilter"]); protoVal != nil {
		if pTrunc {
			truncated = true
		}
		switch tv := protoVal.(type) {
		case []any:
			if len(tv) > 0 {
				out["protocol_filter"] = tv
			}
		case map[string]any:
			if len(tv) > 0 {
				out["protocol_filter"] = tv
			}
		}
	}
	for _, pair := range [][2]string{
		{"source_filter", "sourceFilter"},
		{"destination_filter", "destinationFilter"},
		{"enforcing_device_filter", "enforcingDeviceFilter"},
	} {
		if sanitized, fTrunc := safeACLValue(raw[pair[1]]); sanitized != nil {
			if fTrunc {
				truncated = true
			}
			if m, ok := sanitized.(map[string]any); ok && len(m) > 0 {
				out[pair[0]] = m
			}
		}
	}
	setIfMeta(out, raw)
	if truncated {
		out["truncated"] = true
	}
	return out, truncated
}

func cloneShallowMap(src map[string]any) map[string]any {
	return maps.Clone(src)
}
