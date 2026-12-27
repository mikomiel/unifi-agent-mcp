package diagnostics

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"math"
	"net/url"
	"slices"
	"strings"

	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

var allowedTrafficListTypes = map[string]struct{}{
	"PORTS":          {},
	"IPV4_ADDRESSES": {},
	"IPV6_ADDRESSES": {},
}

var unsupportedLegacyWriteSelectors = map[string]struct{}{
	"domainFilter":              {},
	"regionFilter":              {},
	"applicationFilter":         {},
	"applicationCategoryFilter": {},
	"siteToSiteVpnTunnelFilter": {},
	"ipv6IidFilter":             {},
	"typenameFilter":            {},
}

func parseOptionalSiteID(siteID string) (string, error) {
	if siteID == "" {
		return "", nil
	}
	norm, err := policy.ParseUUID(siteID)
	if err != nil {
		return "", unifi.NewError(unifi.CodeInputInvalid, "site_id must be a UUID")
	}
	return norm, nil
}

func sortByNameID(items []map[string]any) {
	slices.SortStableFunc(items, func(a, b map[string]any) int {
		an, _ := a["name"].(string)
		bn, _ := b["name"].(string)
		if c := cmp.Compare(strings.ToLower(an), strings.ToLower(bn)); c != 0 {
			return c
		}
		ai, _ := a["id"].(string)
		bi, _ := b["id"].(string)
		return cmp.Compare(ai, bi)
	})
}

func setIfTextAny(dst, src map[string]any, dstKey string, srcKeys ...string) {
	for _, k := range srcKeys {
		if v, ok := textVal(src[k]); ok {
			dst[dstKey] = v
			return
		}
	}
}

func setIfBoolAny(dst, src map[string]any, dstKey string, srcKeys ...string) {
	for _, k := range srcKeys {
		if v, ok := boolVal(src[k]); ok {
			dst[dstKey] = v
			return
		}
	}
}

func finiteFloatVal(v any) (float64, bool) {
	switch tv := v.(type) {
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, false
		}
		return tv, true
	case int64:
		return float64(tv), true
	case int:
		return float64(tv), true
	default:
		return 0, false
	}
}

func setIfFloatAny(dst, src map[string]any, dstKey string, srcKeys ...string) {
	for _, k := range srcKeys {
		if v, ok := finiteFloatVal(src[k]); ok {
			dst[dstKey] = v
			return
		}
	}
}

func setIfMetricNumberAny(dst, src map[string]any, dstKey string, srcKeys ...string) {
	for _, k := range srcKeys {
		switch tv := src[k].(type) {
		case int64:
			dst[dstKey] = tv
			return
		case int:
			dst[dstKey] = int64(tv)
			return
		case float64:
			if !math.IsNaN(tv) && !math.IsInf(tv, 0) {
				dst[dstKey] = tv
				return
			}
		}
	}
}

func setIfStringSliceAny(dst, src map[string]any, dstKey string, srcKeys ...string) {
	for _, k := range srcKeys {
		if list := stringSlice(src[k]); len(list) > 0 {
			dst[dstKey] = list
			return
		}
	}
}

func isUserDefinedPolicy(pol map[string]any) bool {
	meta, ok := pol["metadata"].(map[string]any)
	if !ok || meta == nil {
		return false
	}
	origin, ok := meta["origin"].(string)
	return ok && origin == "USER_DEFINED"
}

func policyOriginOf(pol map[string]any) any {
	if meta, ok := pol["metadata"].(map[string]any); ok && meta != nil {
		if origin, ok := textVal(meta["origin"]); ok {
			return origin
		}
	}
	return nil
}

func collectPolicyListRefs(raw, pol map[string]any) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0)
	visit := func(rawID string) {
		if rawID == "" {
			return
		}
		key := strings.ToLower(rawID)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	walkListIDs(pol, visit)
	walkListIDs(raw, visit)
	return out
}

func sortPolicyRefs(refs []map[string]any) {
	slices.SortStableFunc(refs, func(a, b map[string]any) int {
		ai, ok := a["index"].(int64)
		if !ok {
			ai = defaultSortIndex
		}
		bi, ok := b["index"].(int64)
		if !ok {
			bi = defaultSortIndex
		}
		if c := cmp.Compare(ai, bi); c != 0 {
			return c
		}
		an, _ := a["name"].(string)
		bn, _ := b["name"].(string)
		if c := cmp.Compare(strings.ToLower(an), strings.ToLower(bn)); c != 0 {
			return c
		}
		aid, _ := a["id"].(string)
		bid, _ := b["id"].(string)
		return cmp.Compare(aid, bid)
	})
}

// BuildTrafficMatchingLists lists site traffic matching lists with optional type filtering
// and reverse firewall policy reference resolution.
func BuildTrafficMatchingLists(ctx context.Context, api API, siteID, listType string, includeReferences bool) (map[string]any, error) {
	normSiteID, err := parseOptionalSiteID(siteID)
	if err != nil {
		return nil, err
	}
	normType := strings.ToUpper(strings.TrimSpace(listType))
	if normType != "" {
		if _, ok := allowedTrafficListTypes[normType]; !ok {
			return nil, unifi.NewError(unifi.CodeInputInvalid, "list_type must be PORTS, IPV4_ADDRESSES, or IPV6_ADDRESSES")
		}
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

		listsPage, err := optionalPage(ctx, api, sitePath(curSiteID, "traffic-matching-lists"), "traffic_matching_lists", unavailable)
		if err != nil {
			return nil, err
		}
		truncated = truncated || listsPage.Truncated

		refsByListID := map[string][]map[string]any{}
		if includeReferences {
			policiesPage, err := optionalPage(ctx, api, sitePath(curSiteID, "firewall/policies"), "firewall_policies", unavailable)
			if err != nil {
				return nil, err
			}
			truncated = truncated || policiesPage.Truncated
			for _, rawPol := range policiesPage.Items {
				pol := normalizePolicy(rawPol)
				if tr, ok := pol["truncated"].(bool); ok && tr {
					truncated = true
				}
				ref := map[string]any{
					"id":      pol["id"],
					"name":    pol["name"],
					"enabled": pol["enabled"],
					"index":   pol["index"],
					"origin":  policyOriginOf(pol),
				}
				for _, listKey := range collectPolicyListRefs(rawPol, pol) {
					refsByListID[listKey] = append(refsByListID[listKey], ref)
				}
			}
			for key := range refsByListID {
				sortPolicyRefs(refsByListID[key])
			}
		}

		matching := make([]map[string]any, 0, len(listsPage.Items))
		for _, rawList := range listsPage.Items {
			list := normalizeTrafficList(rawList)
			if tr, ok := list["truncated"].(bool); ok && tr {
				truncated = true
			}
			if normType != "" {
				got, _ := list["type"].(string)
				if !strings.EqualFold(got, normType) {
					continue
				}
			}
			if includeReferences {
				refs := make([]map[string]any, 0)
				if listID, ok := list["id"].(string); ok {
					if found, exists := refsByListID[strings.ToLower(listID)]; exists {
						refs = found
					}
				}
				list["referencing_policies"] = refs
				list["reference_count"] = int64(len(refs))
			}
			matching = append(matching, list)
		}
		sortByNameID(matching)
		site["traffic_matching_lists"] = matching
		site["totals"] = map[string]any{
			"lists":          len(listsPage.Items),
			"matching_lists": len(matching),
		}
		sites = append(sites, site)
		totalMatching += len(matching)
	}

	result := envelope(info, len(unavailable) > 0 || truncated, unavailable, truncated)
	result["sites"] = sites
	result["totals"] = map[string]any{
		"sites": len(sites),
		"lists": totalMatching,
	}
	return result, nil
}

func normalizeDevicePortsWithPoE(raw map[string]any) []map[string]any {
	ifaces, ok := raw["interfaces"].(map[string]any)
	if !ok || ifaces == nil {
		return nil
	}
	rawPorts, ok := ifaces["ports"].([]any)
	if !ok {
		return nil
	}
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
		setIfBoolAny(port, pm, "poe_enabled", "poe_enabled", "poeEnabled")
		setIfTextAny(port, pm, "poe_state", "poe_state", "poeState")
		setIfFloatAny(port, pm, "poe_power_watts", "poe_power_watts", "poePowerWatts")
		ports = append(ports, port)
	}
	if len(ports) == 0 {
		return nil
	}
	return ports
}

func applyDeviceStatistics(dst, stats map[string]any) {
	if stats == nil {
		return
	}
	setIfMetricNumberAny(dst, stats, "uptime_seconds", "uptimeSec", "uptimeSeconds")
	setIfFloatAny(dst, stats, "cpu_utilization_pct", "cpuUtilizationPct")
	setIfFloatAny(dst, stats, "memory_utilization_pct", "memoryUtilizationPct")
	setIfFloatAny(dst, stats, "load_average_1m", "loadAverage1Min", "loadAverage1m")
	setIfFloatAny(dst, stats, "load_average_5m", "loadAverage5Min", "loadAverage5m")
	setIfFloatAny(dst, stats, "load_average_15m", "loadAverage15Min", "loadAverage15m")
	setIfText(dst, stats, "last_heartbeat_at", "lastHeartbeatAt")
	if uplink, ok := stats["uplink"].(map[string]any); ok && uplink != nil {
		setIfMetricNumberAny(dst, uplink, "uplink_tx_rate_bps", "txRateBps")
		setIfMetricNumberAny(dst, uplink, "uplink_rx_rate_bps", "rxRateBps")
	}
	if _, exists := dst["uplink_tx_rate_bps"]; !exists {
		setIfMetricNumberAny(dst, stats, "uplink_tx_rate_bps", "txRateBps")
	}
	if _, exists := dst["uplink_rx_rate_bps"]; !exists {
		setIfMetricNumberAny(dst, stats, "uplink_rx_rate_bps", "rxRateBps")
	}
}

func fetchSiteDeviceHealth(ctx context.Context, api API, curSiteID string, unavailable map[string]struct{}) ([]map[string]any, int, bool, error) {
	devicesPage, err := optionalPage(ctx, api, sitePath(curSiteID, "devices"), "devices", unavailable)
	if err != nil {
		return nil, 0, false, err
	}

	ids := make([]string, len(devicesPage.Items))
	for i, rawDev := range devicesPage.Items {
		if id, ok := textVal(rawDev["id"]); ok {
			ids[i] = id
		}
	}

	details, detailPresent, err := unifi.FetchConcurrent(ctx, ids, unifi.MaxDetailConcurrency, func(ctx context.Context, id string) (map[string]any, error) {
		if id == "" {
			return nil, unifi.NewError(unifi.CodeAPIUnsupported, "missing device id")
		}
		return api.Get(ctx, sitePath(curSiteID, "devices/"+url.PathEscape(id)), nil)
	})
	if err != nil {
		return nil, 0, false, err
	}

	stats, statsPresent, err := unifi.FetchConcurrent(ctx, ids, unifi.MaxDetailConcurrency, func(ctx context.Context, id string) (map[string]any, error) {
		if id == "" {
			return nil, unifi.NewError(unifi.CodeAPIUnsupported, "missing device id")
		}
		return api.Get(ctx, sitePath(curSiteID, "devices/"+url.PathEscape(id)+"/statistics/latest"), nil)
	})
	if err != nil {
		return nil, 0, false, err
	}

	devices := make([]map[string]any, 0, len(devicesPage.Items))
	for i, overview := range devicesPage.Items {
		dev := normalizeDevice(overview)
		if ports := normalizeDevicePortsWithPoE(overview); len(ports) > 0 {
			dev["ports"] = ports
		}
		if detailPresent[i] {
			det := normalizeDevice(details[i])
			maps.Copy(dev, det)
			if ports := normalizeDevicePortsWithPoE(details[i]); len(ports) > 0 {
				dev["ports"] = ports
			}
		} else {
			unavailable["device_details"] = struct{}{}
		}
		if statsPresent[i] {
			applyDeviceStatistics(dev, stats[i])
		} else {
			unavailable["device_statistics"] = struct{}{}
		}
		devices = append(devices, dev)
	}
	return devices, len(devicesPage.Items), devicesPage.Truncated, nil
}

// BuildDeviceHealth returns allowlisted device health, PoE port state, and latest statistics
// using bounded concurrent detail and statistics fetches.
func BuildDeviceHealth(ctx context.Context, api API, siteID, state string) (map[string]any, error) {
	normSiteID, err := parseOptionalSiteID(siteID)
	if err != nil {
		return nil, err
	}
	normState := strings.ToUpper(strings.TrimSpace(state))

	info, sitesPage, err := sitePages(ctx, api)
	if err != nil {
		return nil, err
	}
	unavailable := map[string]struct{}{}
	truncated := sitesPage.Truncated
	sites := make([]map[string]any, 0, len(sitesPage.Items))
	totalDevices := 0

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

		devices, total, devTrunc, err := fetchSiteDeviceHealth(ctx, api, curSiteID, unavailable)
		if err != nil {
			return nil, err
		}
		truncated = truncated || devTrunc

		filtered := make([]map[string]any, 0, len(devices))
		for _, dev := range devices {
			if normState != "" {
				got, _ := dev["state"].(string)
				if !strings.EqualFold(got, normState) {
					continue
				}
			}
			filtered = append(filtered, dev)
		}
		sortByNameID(filtered)
		site["devices"] = filtered
		site["totals"] = map[string]any{
			"devices":          total,
			"matching_devices": len(filtered),
		}
		sites = append(sites, site)
		totalDevices += len(filtered)
	}

	result := envelope(info, len(unavailable) > 0 || truncated, unavailable, truncated)
	result["sites"] = sites
	result["totals"] = map[string]any{
		"sites":   len(sites),
		"devices": totalDevices,
	}
	return result, nil
}

func normalizeWAN(raw map[string]any) map[string]any {
	out := map[string]any{}
	setIfText(out, raw, "id", "id")
	setIfText(out, raw, "name", "name")
	setIfText(out, raw, "type", "type")
	setIfBool(out, raw, "enabled", "enabled")
	setIfTextAny(out, raw, "state", "state", "status")
	setIfText(out, raw, "role", "role")
	setIfTextAny(out, raw, "interface", "interface", "interfaceName")
	setIfText(out, raw, "ip_address", "ipAddress")
	setIfText(out, raw, "ipv6_address", "ipv6Address")
	setIfText(out, raw, "gateway", "gateway")
	setIfText(out, raw, "subnet", "subnet")
	setIfStringSliceAny(out, raw, "dns_servers", "dnsServers")
	setIfInt(out, raw, "failover_priority", "failoverPriority")
	setIfMeta(out, raw)
	return out
}

func normalizeVPNServer(raw map[string]any) map[string]any {
	out := map[string]any{}
	setIfText(out, raw, "id", "id")
	setIfText(out, raw, "name", "name")
	setIfText(out, raw, "type", "type")
	setIfBool(out, raw, "enabled", "enabled")
	setIfTextAny(out, raw, "state", "state", "status")
	setIfInt(out, raw, "port", "port")
	setIfTextAny(out, raw, "subnet", "subnet", "ipv4Subnet")
	setIfTextAny(out, raw, "interface", "interface", "interfaceName")
	setIfText(out, raw, "network_id", "networkId")
	setIfMeta(out, raw)
	return out
}

func normalizeSiteToSiteTunnel(raw map[string]any) map[string]any {
	out := map[string]any{}
	setIfText(out, raw, "id", "id")
	setIfText(out, raw, "name", "name")
	setIfText(out, raw, "type", "type")
	setIfBool(out, raw, "enabled", "enabled")
	setIfTextAny(out, raw, "state", "state", "status")
	setIfTextAny(out, raw, "local_ip", "localIp", "localIpAddress")
	setIfTextAny(out, raw, "remote_ip", "remoteIp", "remoteIpAddress")
	setIfText(out, raw, "remote_endpoint", "remoteEndpoint")
	setIfStringSliceAny(out, raw, "local_subnets", "localSubnets")
	setIfStringSliceAny(out, raw, "remote_subnets", "remoteSubnets")
	setIfTextAny(out, raw, "interface", "interface", "interfaceName")
	setIfMeta(out, raw)
	return out
}

// BuildWanVpnStatus returns secret-free WAN, VPN server, and site-to-site VPN tunnel summaries.
func BuildWanVpnStatus(ctx context.Context, api API, siteID string) (map[string]any, error) {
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
	totalWANs := 0
	totalVPNServers := 0
	totalTunnels := 0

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

		wansPage, err := optionalPage(ctx, api, sitePath(curSiteID, "wans"), "wans", unavailable)
		if err != nil {
			return nil, err
		}
		vpnServersPage, err := optionalPage(ctx, api, sitePath(curSiteID, "vpn/servers"), "vpn_servers", unavailable)
		if err != nil {
			return nil, err
		}
		tunnelsPage, err := optionalPage(ctx, api, sitePath(curSiteID, "vpn/site-to-site-tunnels"), "site_to_site_vpn_tunnels", unavailable)
		if err != nil {
			return nil, err
		}

		wans := make([]map[string]any, 0, len(wansPage.Items))
		for _, raw := range wansPage.Items {
			wans = append(wans, normalizeWAN(raw))
		}
		sortByNameID(wans)

		vpnServers := make([]map[string]any, 0, len(vpnServersPage.Items))
		for _, raw := range vpnServersPage.Items {
			vpnServers = append(vpnServers, normalizeVPNServer(raw))
		}
		sortByNameID(vpnServers)

		tunnels := make([]map[string]any, 0, len(tunnelsPage.Items))
		for _, raw := range tunnelsPage.Items {
			tunnels = append(tunnels, normalizeSiteToSiteTunnel(raw))
		}
		sortByNameID(tunnels)

		site["wans"] = wans
		site["vpn_servers"] = vpnServers
		site["site_to_site_vpn_tunnels"] = tunnels
		site["totals"] = map[string]any{
			"wans":                     len(wans),
			"vpn_servers":              len(vpnServers),
			"site_to_site_vpn_tunnels": len(tunnels),
		}
		sites = append(sites, site)
		totalWANs += len(wans)
		totalVPNServers += len(vpnServers)
		totalTunnels += len(tunnels)
		truncated = truncated || wansPage.Truncated || vpnServersPage.Truncated || tunnelsPage.Truncated
	}

	result := envelope(info, len(unavailable) > 0 || truncated, unavailable, truncated)
	result["sites"] = sites
	result["totals"] = map[string]any{
		"sites":                    len(sites),
		"wans":                     totalWANs,
		"vpn_servers":              totalVPNServers,
		"site_to_site_vpn_tunnels": totalTunnels,
	}
	return result, nil
}

func normalizeWiFiBroadcast(raw map[string]any) map[string]any {
	out := map[string]any{}
	setIfText(out, raw, "id", "id")
	setIfText(out, raw, "name", "name")
	setIfBool(out, raw, "enabled", "enabled")
	setIfText(out, raw, "type", "type")
	if proto, ok := textVal(raw["securityProtocol"]); ok {
		out["security_protocol"] = proto
	} else if secCfg, ok := raw["securityConfiguration"].(map[string]any); ok && secCfg != nil {
		setIfText(out, secCfg, "security_protocol", "type")
	}
	if netID, ok := textVal(raw["networkId"]); ok {
		out["network_id"] = netID
	} else if netCfg, ok := raw["network"].(map[string]any); ok && netCfg != nil {
		setIfText(out, netCfg, "network_id", "networkId")
	}
	setIfStringSliceAny(out, raw, "broadcasting_frequencies", "broadcastingFrequencies")
	setIfBool(out, raw, "hide_name", "hideName")
	setIfBoolAny(out, raw, "client_isolation", "clientIsolationEnabled", "clientIsolation")
	setIfMeta(out, raw)
	return out
}

func normalizeDNSPolicy(raw map[string]any) map[string]any {
	out := map[string]any{}
	setIfText(out, raw, "id", "id")
	setIfText(out, raw, "type", "type")
	setIfBool(out, raw, "enabled", "enabled")
	setIfText(out, raw, "domain", "domain")
	setIfText(out, raw, "target_domain", "targetDomain")
	setIfText(out, raw, "ip_address", "ipAddress")
	setIfText(out, raw, "ipv4_address", "ipv4Address")
	setIfText(out, raw, "ipv6_address", "ipv6Address")
	setIfInt(out, raw, "ttl_seconds", "ttlSeconds")
	setIfInt(out, raw, "priority", "priority")
	setIfInt(out, raw, "port", "port")
	setIfInt(out, raw, "weight", "weight")
	setIfMeta(out, raw)
	return out
}

func normalizeRADIUSProfile(raw map[string]any) map[string]any {
	out := map[string]any{}
	setIfText(out, raw, "id", "id")
	setIfText(out, raw, "name", "name")
	setIfMeta(out, raw)
	return out
}

func sortDNSPolicies(items []map[string]any) {
	slices.SortStableFunc(items, func(a, b map[string]any) int {
		ad, _ := a["domain"].(string)
		bd, _ := b["domain"].(string)
		if c := cmp.Compare(strings.ToLower(ad), strings.ToLower(bd)); c != 0 {
			return c
		}
		at, _ := a["type"].(string)
		bt, _ := b["type"].(string)
		if c := cmp.Compare(strings.ToLower(at), strings.ToLower(bt)); c != 0 {
			return c
		}
		ai, _ := a["id"].(string)
		bi, _ := b["id"].(string)
		return cmp.Compare(ai, bi)
	})
}

// BuildWifiAndDNS returns secret-free Wi-Fi broadcasts, DNS policies, and RADIUS profile metadata.
func BuildWifiAndDNS(ctx context.Context, api API, siteID string) (map[string]any, error) {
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
	totalWiFi := 0
	totalDNS := 0
	totalRADIUS := 0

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

		wifiPage, err := optionalPage(ctx, api, sitePath(curSiteID, "wifi/broadcasts"), "wifi_broadcasts", unavailable)
		if err != nil {
			return nil, err
		}
		dnsPage, err := optionalPage(ctx, api, sitePath(curSiteID, "dns/policies"), "dns_policies", unavailable)
		if err != nil {
			return nil, err
		}
		radiusPage, err := optionalPage(ctx, api, sitePath(curSiteID, "radius/profiles"), "radius_profiles", unavailable)
		if err != nil {
			return nil, err
		}

		wifiList := make([]map[string]any, 0, len(wifiPage.Items))
		for _, raw := range wifiPage.Items {
			wifiList = append(wifiList, normalizeWiFiBroadcast(raw))
		}
		sortByNameID(wifiList)

		dnsList := make([]map[string]any, 0, len(dnsPage.Items))
		for _, raw := range dnsPage.Items {
			dnsList = append(dnsList, normalizeDNSPolicy(raw))
		}
		sortDNSPolicies(dnsList)

		radiusList := make([]map[string]any, 0, len(radiusPage.Items))
		for _, raw := range radiusPage.Items {
			radiusList = append(radiusList, normalizeRADIUSProfile(raw))
		}
		sortByNameID(radiusList)

		site["wifi_broadcasts"] = wifiList
		site["dns_policies"] = dnsList
		site["radius_profiles"] = radiusList
		site["totals"] = map[string]any{
			"wifi_broadcasts": len(wifiList),
			"dns_policies":    len(dnsList),
			"radius_profiles": len(radiusList),
		}
		sites = append(sites, site)
		totalWiFi += len(wifiList)
		totalDNS += len(dnsList)
		totalRADIUS += len(radiusList)
		truncated = truncated || wifiPage.Truncated || dnsPage.Truncated || radiusPage.Truncated
	}

	result := envelope(info, len(unavailable) > 0 || truncated, unavailable, truncated)
	result["sites"] = sites
	result["totals"] = map[string]any{
		"sites":           len(sites),
		"wifi_broadcasts": totalWiFi,
		"dns_policies":    totalDNS,
		"radius_profiles": totalRADIUS,
	}
	return result, nil
}

func hasNonEmptyTrafficFilter(pol map[string]any, sideName string) bool {
	side, ok := pol[sideName].(map[string]any)
	if !ok || side == nil {
		return false
	}
	tf, ok := side["traffic_filter"].(map[string]any)
	return ok && len(tf) > 0
}

func policyActionType(pol map[string]any) string {
	act, ok := pol["action"].(map[string]any)
	if !ok || act == nil {
		return ""
	}
	t, _ := act["type"].(string)
	return t
}

func policyZoneID(pol map[string]any, sideName string) string {
	side, ok := pol[sideName].(map[string]any)
	if !ok || side == nil {
		return ""
	}
	z, _ := side["zone_id"].(string)
	return z
}

func findUnsupportedLegacySelectors(raw, pol map[string]any) []string {
	found := map[string]struct{}{}
	pending := []any{
		raw["source"],
		raw["destination"],
		raw["ipProtocolScope"],
		raw["action"],
		raw["schedule"],
		pol["source"],
		pol["destination"],
		pol["ip_protocol_scope"],
		pol["action"],
		pol["schedule"],
	}
	for len(pending) > 0 {
		cur := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch tv := cur.(type) {
		case map[string]any:
			for k, v := range tv {
				if _, bad := unsupportedLegacyWriteSelectors[k]; bad && v != nil {
					found[k] = struct{}{}
				}
				pending = append(pending, v)
			}
		case []any:
			pending = append(pending, tv...)
		}
	}
	if len(found) == 0 {
		return nil
	}
	out := make([]string, 0, len(found))
	for k := range found {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func auditSeverityRank(sev string) int {
	switch sev {
	case "high":
		return 0
	case "warning":
		return 1
	case "info":
		return 2
	default:
		return 3
	}
}

func newAuditFinding(severity, code, siteID, objectID, summary string) map[string]any {
	return map[string]any{
		"severity":  severity,
		"code":      code,
		"site_id":   siteID,
		"object_id": objectID,
		"summary":   summary,
	}
}

type firewallAuditResult struct {
	findings  []map[string]any
	policies  []map[string]any
	totals    map[string]any
	truncated bool
}

func auditSiteFirewall(ctx context.Context, api API, curSiteID string, unavailable map[string]struct{}) (firewallAuditResult, error) {
	siteUnavailable := map[string]struct{}{}
	zonesPage, err := optionalPage(ctx, api, sitePath(curSiteID, "firewall/zones"), "firewall_zones", siteUnavailable)
	if err != nil {
		return firewallAuditResult{}, err
	}
	policiesPage, err := api.GetAll(ctx, sitePath(curSiteID, "firewall/policies"), nil)
	if err != nil {
		return firewallAuditResult{}, err
	}
	listsPage, err := optionalPage(ctx, api, sitePath(curSiteID, "traffic-matching-lists"), "traffic_matching_lists", siteUnavailable)
	if err != nil {
		return firewallAuditResult{}, err
	}
	aclPage, err := optionalPage(ctx, api, sitePath(curSiteID, "acl-rules"), "acl_rules", siteUnavailable)
	if err != nil {
		return firewallAuditResult{}, err
	}
	maps.Copy(unavailable, siteUnavailable)

	_, listsUnavail := siteUnavailable["traffic_matching_lists"]
	_, zoneList := indexZones(zonesPage.Items)
	listsByID, listSlice, listsItemTrunc := indexTrafficLists(listsPage.Items)
	knownListIDs := make(map[string]struct{}, len(listsByID))
	for id := range listsByID {
		knownListIDs[strings.ToLower(id)] = struct{}{}
	}
	listsTrunc := listsPage.Truncated || listsItemTrunc
	polTrunc := policiesPage.Truncated

	type polEntry struct {
		id   string
		name string
	}
	nameGroups := map[string][]polEntry{}
	referencedListIDs := map[string]struct{}{}
	findings := make([]map[string]any, 0)
	policies := make([]map[string]any, 0, len(policiesPage.Items))

	for _, rawPol := range policiesPage.Items {
		pol := normalizePolicy(rawPol)
		policies = append(policies, pol)
		if tr, ok := pol["truncated"].(bool); ok && tr {
			polTrunc = true
		}
		polID, _ := pol["id"].(string)
		polName, _ := pol["name"].(string)
		userDefined := isUserDefinedPolicy(pol)
		enabled, hasEnabled := pol["enabled"].(bool)
		actionType := policyActionType(pol)

		if trimmed := strings.ToLower(strings.TrimSpace(polName)); trimmed != "" {
			nameGroups[trimmed] = append(nameGroups[trimmed], polEntry{id: polID, name: polName})
		}

		if userDefined {
			if hasEnabled && !enabled {
				summary := "user-defined policy is disabled"
				if polName != "" {
					summary = fmt.Sprintf("user-defined policy %q is disabled", polName)
				}
				findings = append(findings, newAuditFinding("info", "DISABLED_POLICY", curSiteID, polID, summary))
			}
			if hasEnabled && enabled && strings.EqualFold(actionType, "ALLOW") {
				if !hasNonEmptyTrafficFilter(pol, "source") && !hasNonEmptyTrafficFilter(pol, "destination") {
					summary := "enabled user-defined ALLOW policy has no source or destination traffic filter"
					if polName != "" {
						summary = fmt.Sprintf("enabled user-defined ALLOW policy %q has no source or destination traffic filter", polName)
					}
					findings = append(findings, newAuditFinding("high", "BROAD_ALLOW_RULE", curSiteID, polID, summary))
				}
				if logged, hasLogged := pol["logging_enabled"].(bool); hasLogged && !logged {
					srcZone := policyZoneID(pol, "source")
					dstZone := policyZoneID(pol, "destination")
					sameLocalZone := srcZone != "" && dstZone != "" && strings.EqualFold(srcZone, dstZone)
					if !sameLocalZone {
						summary := "enabled user-defined ALLOW policy has logging disabled"
						if polName != "" {
							summary = fmt.Sprintf("enabled user-defined ALLOW policy %q has logging disabled", polName)
						}
						findings = append(findings, newAuditFinding("warning", "ALLOW_WITHOUT_LOGGING", curSiteID, polID, summary))
					}
				}
			}
			if badSelectors := findUnsupportedLegacySelectors(rawPol, pol); len(badSelectors) > 0 {
				summary := "user-defined policy uses selectors outside legacy write profile: " + strings.Join(badSelectors, ", ")
				findings = append(findings, newAuditFinding("info", "UNSUPPORTED_WRITE_PROFILE", curSiteID, polID, summary))
			}
		}

		for _, listKey := range collectPolicyListRefs(rawPol, pol) {
			referencedListIDs[listKey] = struct{}{}
			if !listsUnavail && !listsTrunc {
				if _, exists := knownListIDs[listKey]; !exists {
					findings = append(findings, newAuditFinding(
						"high",
						"DANGLING_TRAFFIC_LIST_REF",
						curSiteID,
						polID,
						fmt.Sprintf("policy references missing traffic matching list %s", listKey),
					))
				}
			}
		}
	}

	for normName, entries := range nameGroups {
		if len(entries) <= 1 {
			continue
		}
		for _, entry := range entries {
			findings = append(findings, newAuditFinding(
				"warning",
				"DUPLICATE_POLICY_NAME",
				curSiteID,
				entry.id,
				fmt.Sprintf("policy shares normalized name %q with %d policies", normName, len(entries)),
			))
		}
	}

	if !polTrunc {
		for _, list := range listSlice {
			listID, ok := list["id"].(string)
			if !ok {
				continue
			}
			if _, used := referencedListIDs[strings.ToLower(listID)]; !used {
				listName, _ := list["name"].(string)
				summary := "traffic matching list is not referenced by any firewall policy"
				if listName != "" {
					summary = fmt.Sprintf("traffic matching list %q is not referenced by any firewall policy", listName)
				}
				findings = append(findings, newAuditFinding("info", "UNREFERENCED_TRAFFIC_LIST", curSiteID, listID, summary))
			}
		}
	}

	return firewallAuditResult{
		findings: findings,
		policies: policies,
		totals: map[string]any{
			"zones":                  len(zoneList),
			"policies":               len(policiesPage.Items),
			"traffic_matching_lists": len(listSlice),
			"acl_rules":              len(aclPage.Items),
		},
		truncated: zonesPage.Truncated || polTrunc || listsTrunc || aclPage.Truncated,
	}, nil
}

func sortAuditFindings(findings []map[string]any) {
	slices.SortStableFunc(findings, func(a, b map[string]any) int {
		as, _ := a["severity"].(string)
		bs, _ := b["severity"].(string)
		if c := cmp.Compare(auditSeverityRank(as), auditSeverityRank(bs)); c != 0 {
			return c
		}
		for _, field := range []string{"code", "site_id", "object_id", "summary"} {
			av, _ := a[field].(string)
			bv, _ := b[field].(string)
			if c := cmp.Compare(av, bv); c != 0 {
				return c
			}
		}
		return 0
	})
}

func summarizeAuditFindings(findings []map[string]any) map[string]any {
	var highCount, warnCount, infoCount int64
	for _, f := range findings {
		switch f["severity"] {
		case "high":
			highCount++
		case "warning":
			warnCount++
		case "info":
			infoCount++
		}
	}
	return map[string]any{
		"high":    highCount,
		"warning": warnCount,
		"info":    infoCount,
		"total":   int64(len(findings)),
	}
}

// BuildAuditFirewall runs a pure read-only static audit over site firewall policies,
// zones, traffic matching lists, and ACL rule presence.
// DUPLICATE_POLICY_NAME emits one finding per duplicate policy sharing a trimmed
// case-insensitive name within a site.
func BuildAuditFirewall(ctx context.Context, api API, siteID string) (map[string]any, error) {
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
	findings := make([]map[string]any, 0)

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

		res, err := auditSiteFirewall(ctx, api, curSiteID, unavailable)
		if err != nil {
			return nil, err
		}
		findings = append(findings, res.findings...)
		site["totals"] = res.totals
		sites = append(sites, site)
		truncated = truncated || res.truncated
	}

	sortAuditFindings(findings)
	result := envelope(info, len(unavailable) > 0 || truncated, unavailable, truncated)
	result["findings"] = findings
	result["summary"] = summarizeAuditFindings(findings)
	result["sites"] = sites
	return result, nil
}
