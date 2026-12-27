package diagnostics

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"strings"

	"github.com/mikomiel/unifi-agent-mcp/internal/firewall"
)

const (
	categoryFirewallHygiene     = "firewall_hygiene"
	categorySegmentationLogging = "segmentation_logging"
	categoryWiFiDNS             = "wifi_dns"
	categoryPhysicalDevices     = "physical_devices"
	categoryWANVPN              = "wan_vpn"

	highLoadThresholdPct = 85.0
)

var gatewayAuditCategories = []string{
	categoryFirewallHygiene,
	categorySegmentationLogging,
	categoryWiFiDNS,
	categoryPhysicalDevices,
	categoryWANVPN,
}

func firewallFindingCategory(code string) string {
	if code == "ALLOW_WITHOUT_LOGGING" {
		return categorySegmentationLogging
	}
	return categoryFirewallHygiene
}

func newCategoryFinding(severity, code, category, siteID, objectID, summary string) map[string]any {
	f := newAuditFinding(severity, code, siteID, objectID, summary)
	f["category"] = category
	return f
}

func buildCategorySummary(findings []map[string]any) map[string]any {
	type counts struct {
		high    int64
		warning int64
		info    int64
	}
	tally := make(map[string]*counts, len(gatewayAuditCategories))
	for _, cat := range gatewayAuditCategories {
		tally[cat] = &counts{}
	}
	for _, f := range findings {
		cat, _ := f["category"].(string)
		c, ok := tally[cat]
		if !ok {
			continue
		}
		switch f["severity"] {
		case "high":
			c.high++
		case "warning":
			c.warning++
		case "info":
			c.info++
		}
	}
	out := make(map[string]any, len(gatewayAuditCategories))
	for _, cat := range gatewayAuditCategories {
		c := tally[cat]
		status := "pass"
		switch {
		case c.high > 0:
			status = "high"
		case c.warning > 0:
			status = "warning"
		}
		out[cat] = map[string]any{
			"status":  status,
			"high":    c.high,
			"warning": c.warning,
			"info":    c.info,
		}
	}
	return out
}

type zonePairKey struct {
	src string
	dst string
}

type orderPosition struct {
	tier int
	idx  int
}

func hasRestrictiveSchedule(pol map[string]any) bool {
	sched, ok := pol["schedule"].(map[string]any)
	if !ok || len(sched) == 0 {
		return false
	}
	for _, key := range []string{"timeFilter", "startTime", "stopTime", "repeatOnDays", "days", "date", "startDate", "stopDate"} {
		if v, present := sched[key]; present && v != nil {
			switch tv := v.(type) {
			case string:
				if strings.TrimSpace(tv) != "" {
					return true
				}
			case []any:
				if len(tv) > 0 {
					return true
				}
			case map[string]any:
				if len(tv) > 0 {
					return true
				}
			default:
				return true
			}
		}
	}
	for _, key := range []string{"mode", "type"} {
		if v, ok := textVal(sched[key]); ok && !strings.EqualFold(strings.TrimSpace(v), "ALWAYS") {
			return true
		}
	}
	return false
}

func hasConnectionOrIPSecRestriction(pol map[string]any) bool {
	if states, ok := pol["connection_states"].([]string); ok && len(states) > 0 {
		return true
	}
	if ipsec, ok := textVal(pol["ipsec_filter"]); ok && strings.TrimSpace(ipsec) != "" {
		return true
	}
	return false
}

func isCatchAllPolicy(pol map[string]any) bool {
	enabled, ok := pol["enabled"].(bool)
	if !ok || !enabled {
		return false
	}
	act := strings.ToUpper(policyActionType(pol))
	if act != "ALLOW" && act != "BLOCK" && act != "REJECT" {
		return false
	}
	if hasNonEmptyTrafficFilter(pol, "source") || hasNonEmptyTrafficFilter(pol, "destination") {
		return false
	}
	if hasRestrictiveSchedule(pol) || hasConnectionOrIPSecRestriction(pol) {
		return false
	}
	return true
}

func actionShadows(prevAction, currAction string) bool {
	prev := strings.ToUpper(prevAction)
	curr := strings.ToUpper(currAction)
	if prev == "BLOCK" || prev == "REJECT" {
		return curr == "ALLOW" || curr == "BLOCK" || curr == "REJECT"
	}
	return prev == "ALLOW" && curr == "ALLOW"
}

func ipProtocolScopeCovers(prevScope, currScope map[string]any) bool {
	prevVer, _ := textVal(prevScope["ipVersion"])
	prevVer = strings.ToUpper(strings.TrimSpace(prevVer))
	currVer, _ := textVal(currScope["ipVersion"])
	currVer = strings.ToUpper(strings.TrimSpace(currVer))

	if prevVer != "" && prevVer != "IPV4_AND_IPV6" && prevVer != currVer {
		return false
	}
	prevProto, hasPrevProto := prevScope["protocolFilter"].(map[string]any)
	if !hasPrevProto || len(prevProto) == 0 {
		return true
	}
	currProto, hasCurrProto := currScope["protocolFilter"].(map[string]any)
	if !hasCurrProto || len(currProto) == 0 {
		return false
	}
	prevBytes, err := json.Marshal(prevProto, json.Deterministic(true))
	if err != nil {
		return false
	}
	currBytes, err := json.Marshal(currProto, json.Deterministic(true))
	if err != nil {
		return false
	}
	return string(prevBytes) == string(currBytes)
}

func indexOrderingPositions(ordering map[string]any) map[string]orderPosition {
	if ordering == nil {
		return nil
	}
	pos := map[string]orderPosition{}
	if before, ok := ordering["beforeSystemDefined"].([]string); ok {
		for i, id := range before {
			pos[strings.ToLower(id)] = orderPosition{tier: 0, idx: i}
		}
	}
	if after, ok := ordering["afterSystemDefined"].([]string); ok {
		for i, id := range after {
			pos[strings.ToLower(id)] = orderPosition{tier: 1, idx: i}
		}
	}
	if len(pos) == 0 {
		return nil
	}
	return pos
}

func policyPrecedes(prev, curr map[string]any, positions map[string]orderPosition) bool {
	prevID, _ := prev["id"].(string)
	currID, _ := curr["id"].(string)
	if positions != nil {
		pp, okP := positions[strings.ToLower(prevID)]
		cp, okC := positions[strings.ToLower(currID)]
		if okP && okC {
			if pp.tier != cp.tier {
				return pp.tier < cp.tier
			}
			return pp.idx < cp.idx
		}
		if okP || okC {
			return false
		}
	}
	prevIdx, okP := prev["index"].(int64)
	currIdx, okC := curr["index"].(int64)
	if !okP || !okC || prevIdx == firewall.DefaultRuleIndex {
		return false
	}
	return prevIdx < currIdx
}

func checkShadowedPolicies(ctx context.Context, api API, curSiteID string, policies []map[string]any, unavailable map[string]struct{}) ([]map[string]any, bool, error) {
	byPair := map[zonePairKey][]map[string]any{}
	for _, pol := range policies {
		enabled, ok := pol["enabled"].(bool)
		if !ok || !enabled {
			continue
		}
		src := strings.ToLower(policyZoneID(pol, "source"))
		dst := strings.ToLower(policyZoneID(pol, "destination"))
		if src == "" || dst == "" {
			continue
		}
		key := zonePairKey{src: src, dst: dst}
		byPair[key] = append(byPair[key], pol)
	}

	findings := make([]map[string]any, 0)
	truncated := false
	for pair, group := range byPair {
		hasCatchAll := false
		hasCandidate := false
		for _, pol := range group {
			if isCatchAllPolicy(pol) {
				hasCatchAll = true
			}
			if isUserDefinedPolicy(pol) {
				if idx, ok := pol["index"].(int64); !ok || idx != firewall.DefaultRuleIndex {
					hasCandidate = true
				}
			}
		}
		if len(group) < 2 || !hasCatchAll || !hasCandidate {
			continue
		}
		ordering, ordTrunc, err := optionalPolicyOrdering(ctx, api, curSiteID, pair.src, pair.dst, unavailable)
		if err != nil {
			return nil, false, err
		}
		truncated = truncated || ordTrunc
		positions := indexOrderingPositions(ordering)

		for _, curr := range group {
			if !isUserDefinedPolicy(curr) {
				continue
			}
			if idx, ok := curr["index"].(int64); ok && idx == firewall.DefaultRuleIndex {
				continue
			}
			currID, _ := curr["id"].(string)
			currName, _ := curr["name"].(string)
			currAction := policyActionType(curr)
			currScope, _ := curr["ip_protocol_scope"].(map[string]any)

			var shadower map[string]any
			for _, prev := range group {
				prevID, _ := prev["id"].(string)
				if prevID != "" && strings.EqualFold(prevID, currID) {
					continue
				}
				if !isCatchAllPolicy(prev) {
					continue
				}
				if !policyPrecedes(prev, curr, positions) {
					continue
				}
				if !actionShadows(policyActionType(prev), currAction) {
					continue
				}
				prevScope, _ := prev["ip_protocol_scope"].(map[string]any)
				if !ipProtocolScopeCovers(prevScope, currScope) {
					continue
				}
				if shadower == nil || policyPrecedes(prev, shadower, positions) {
					shadower = prev
				}
			}
			if shadower == nil {
				continue
			}
			shadID, _ := shadower["id"].(string)
			shadName, _ := shadower["name"].(string)
			shadRef := shadID
			if shadName != "" {
				shadRef = fmt.Sprintf("%q (%s)", shadName, shadID)
			}
			currRef := currID
			if currName != "" {
				currRef = fmt.Sprintf("%q", currName)
			}
			findings = append(findings, newCategoryFinding(
				"warning",
				"SHADOWED_POLICY",
				categoryFirewallHygiene,
				curSiteID,
				currID,
				fmt.Sprintf("user-defined policy %s is shadowed by earlier catch-all policy %s", currRef, shadRef),
			))
		}
	}
	return findings, truncated, nil
}

func checkDeviceFindings(curSiteID string, devices []map[string]any) []map[string]any {
	findings := make([]map[string]any, 0)
	for _, dev := range devices {
		devID, _ := dev["id"].(string)
		devName, _ := dev["name"].(string)
		label := devID
		if devName != "" {
			label = fmt.Sprintf("%q", devName)
		}

		if state, ok := textVal(dev["state"]); ok && !strings.EqualFold(state, "ONLINE") {
			findings = append(findings, newCategoryFinding(
				"high",
				"DEVICE_OFFLINE",
				categoryPhysicalDevices,
				curSiteID,
				devID,
				fmt.Sprintf("device %s state is %s", label, state),
			))
		}

		var hot []string
		if cpu, ok := finiteFloatVal(dev["cpu_utilization_pct"]); ok && cpu >= highLoadThresholdPct {
			hot = append(hot, fmt.Sprintf("cpu %.1f%%", cpu))
		}
		if mem, ok := finiteFloatVal(dev["memory_utilization_pct"]); ok && mem >= highLoadThresholdPct {
			hot = append(hot, fmt.Sprintf("memory %.1f%%", mem))
		}
		if len(hot) > 0 {
			findings = append(findings, newCategoryFinding(
				"warning",
				"HIGH_DEVICE_LOAD",
				categoryPhysicalDevices,
				curSiteID,
				devID,
				fmt.Sprintf("device %s high utilization: %s", label, strings.Join(hot, ", ")),
			))
		}

		ports, _ := dev["ports"].([]map[string]any)
		for _, port := range ports {
			state, _ := textVal(port["state"])
			if !strings.EqualFold(state, "UP") {
				continue
			}
			maxSpeed, okMax := intVal(port["max_speed_mbps"])
			speed, okSpd := intVal(port["speed_mbps"])
			if !okMax || maxSpeed < 1000 || !okSpd || speed <= 0 || speed >= 1000 {
				continue
			}
			objID := devID
			portLabel := "port"
			if idx, ok := intVal(port["index"]); ok {
				objID = fmt.Sprintf("%s:port:%d", devID, idx)
				portLabel = fmt.Sprintf("port %d", idx)
			}
			if conn, ok := textVal(port["connector"]); ok {
				portLabel = fmt.Sprintf("%s (%s)", portLabel, conn)
			}
			findings = append(findings, newCategoryFinding(
				"warning",
				"DEGRADED_LINK_SPEED",
				categoryPhysicalDevices,
				curSiteID,
				objID,
				fmt.Sprintf("device %s %s link is UP at %d Mbps (max %d Mbps)", label, portLabel, speed, maxSpeed),
			))
		}
	}
	return findings
}

func isWeakWiFiSecurity(proto string) bool {
	norm := strings.ToUpper(strings.TrimSpace(proto))
	if norm == "" || norm == "ENHANCED_OPEN" || norm == "OWE" {
		return false
	}
	if norm == "OPEN" || norm == "WEP" {
		return true
	}
	tokens := strings.FieldsFunc(norm, func(r rune) bool {
		return (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	})
	for i, tok := range tokens {
		if tok == "WEP" {
			return true
		}
		if tok == "OPEN" && (i == 0 || tokens[i-1] != "ENHANCED") {
			return true
		}
	}
	return false
}

func checkWiFiFindings(curSiteID string, broadcasts []map[string]any) []map[string]any {
	findings := make([]map[string]any, 0)
	for _, wifi := range broadcasts {
		enabled, ok := wifi["enabled"].(bool)
		if !ok || !enabled {
			continue
		}
		wifiID, _ := wifi["id"].(string)
		wifiName, _ := wifi["name"].(string)
		wifiType, _ := wifi["type"].(string)
		label := wifiID
		if wifiName != "" {
			label = fmt.Sprintf("%q", wifiName)
		}

		if proto, ok := textVal(wifi["security_protocol"]); ok && isWeakWiFiSecurity(proto) {
			findings = append(findings, newCategoryFinding(
				"high",
				"WEAK_WIFI_SECURITY",
				categoryWiFiDNS,
				curSiteID,
				wifiID,
				fmt.Sprintf("enabled Wi-Fi broadcast %s uses weak security protocol %s", label, proto),
			))
		}

		lowerType := strings.ToLower(wifiType)
		lowerName := strings.ToLower(wifiName)
		isGuest := strings.Contains(lowerType, "guest") ||
			strings.Contains(lowerType, "hotspot") ||
			strings.Contains(lowerName, "guest") ||
			strings.Contains(lowerName, "hotspot")
		if isGuest {
			if iso, hasIso := wifi["client_isolation"].(bool); hasIso && !iso {
				findings = append(findings, newCategoryFinding(
					"warning",
					"GUEST_WIFI_NO_ISOLATION",
					categoryWiFiDNS,
					curSiteID,
					wifiID,
					fmt.Sprintf("enabled guest Wi-Fi broadcast %s has client isolation disabled", label),
				))
			}
		}
	}
	return findings
}

func isHealthyWANState(state string) bool {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "UP", "CONNECTED", "ONLINE", "ACTIVE":
		return true
	default:
		return false
	}
}

func checkWANFindings(curSiteID string, wans []map[string]any) []map[string]any {
	findings := make([]map[string]any, 0)
	for _, wan := range wans {
		if enabled, hasEnabled := wan["enabled"].(bool); hasEnabled && !enabled {
			continue
		}
		state, ok := textVal(wan["state"])
		if !ok || isHealthyWANState(state) {
			continue
		}
		wanID, _ := wan["id"].(string)
		wanName, _ := wan["name"].(string)
		label := wanID
		if wanName != "" {
			label = fmt.Sprintf("%q", wanName)
		}
		findings = append(findings, newCategoryFinding(
			"high",
			"WAN_DEGRADED",
			categoryWANVPN,
			curSiteID,
			wanID,
			fmt.Sprintf("enabled WAN interface %s state is %s", label, state),
		))
	}
	return findings
}

// BuildGatewayAudit runs a composite read-only UniFi Gateway security and health audit
// combining firewall hygiene, policy shadowing, device health, Wi-Fi posture, and WAN state
// into a single secret-free unifi-read.v1 envelope without double-fetching site resources.
func BuildGatewayAudit(ctx context.Context, api API, siteID string) (map[string]any, error) {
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

		fwRes, err := auditSiteFirewall(ctx, api, curSiteID, unavailable)
		if err != nil {
			return nil, err
		}
		for _, f := range fwRes.findings {
			code, _ := f["code"].(string)
			tagged := cloneShallowMap(f)
			tagged["category"] = firewallFindingCategory(code)
			findings = append(findings, tagged)
		}

		shadowFindings, shadowTrunc, err := checkShadowedPolicies(ctx, api, curSiteID, fwRes.policies, unavailable)
		if err != nil {
			return nil, err
		}
		findings = append(findings, shadowFindings...)

		devices, devTotal, devTrunc, err := fetchSiteDeviceHealth(ctx, api, curSiteID, unavailable)
		if err != nil {
			return nil, err
		}
		findings = append(findings, checkDeviceFindings(curSiteID, devices)...)

		wansPage, err := optionalPage(ctx, api, sitePath(curSiteID, "wans"), "wans", unavailable)
		if err != nil {
			return nil, err
		}
		wans := make([]map[string]any, 0, len(wansPage.Items))
		for _, raw := range wansPage.Items {
			wans = append(wans, normalizeWAN(raw))
		}
		findings = append(findings, checkWANFindings(curSiteID, wans)...)

		wifiPage, err := optionalPage(ctx, api, sitePath(curSiteID, "wifi/broadcasts"), "wifi_broadcasts", unavailable)
		if err != nil {
			return nil, err
		}
		broadcasts := make([]map[string]any, 0, len(wifiPage.Items))
		for _, raw := range wifiPage.Items {
			broadcasts = append(broadcasts, normalizeWiFiBroadcast(raw))
		}
		findings = append(findings, checkWiFiFindings(curSiteID, broadcasts)...)

		totals := cloneShallowMap(fwRes.totals)
		totals["devices"] = devTotal
		totals["wans"] = len(wans)
		totals["wifi_broadcasts"] = len(broadcasts)
		site["totals"] = totals
		sites = append(sites, site)
		truncated = truncated || fwRes.truncated || shadowTrunc || devTrunc || wansPage.Truncated || wifiPage.Truncated
	}

	sortAuditFindings(findings)
	result := envelope(info, len(unavailable) > 0 || truncated, unavailable, truncated)
	result["findings"] = findings
	result["categories"] = buildCategorySummary(findings)
	result["summary"] = summarizeAuditFindings(findings)
	result["sites"] = sites
	return result, nil
}
