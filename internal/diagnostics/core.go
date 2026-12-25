package diagnostics

import (
	"cmp"
	"context"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/mikomiel/unifi-agent-mcp/internal/policy"
	"github.com/mikomiel/unifi-agent-mcp/internal/unifi"
)

const (
	defaultSortIndex = int64(1) << 31
	maxTraceMatches  = 20
)

func fetchNetworkDetails(ctx context.Context, api API, siteID string, page unifi.PageResult) ([]map[string]any, bool, error) {
	ids := make([]string, len(page.Items))
	for i, item := range page.Items {
		if id, ok := textVal(item["id"]); ok {
			ids[i] = id
		}
	}
	details, present, err := unifi.FetchConcurrent(ctx, ids, unifi.MaxDetailConcurrency, func(ctx context.Context, id string) (map[string]any, error) {
		if id == "" {
			return nil, unifi.NewError(unifi.CodeAPIUnsupported, "missing network id")
		}
		return api.Get(ctx, sitePath(siteID, "networks/"+url.PathEscape(id)), nil)
	})
	if err != nil {
		return nil, false, err
	}
	out := make([]map[string]any, len(page.Items))
	partial := page.Truncated
	for i, overview := range page.Items {
		raw := overview
		if ids[i] != "" {
			if present[i] {
				raw = details[i]
			} else {
				partial = true
			}
		}
		out[i] = normalizeNetwork(raw)
	}
	return out, partial, nil
}

func fetchDeviceDetails(ctx context.Context, api API, siteID string, page unifi.PageResult) ([]map[string]any, bool, error) {
	ids := make([]string, len(page.Items))
	for i, item := range page.Items {
		if id, ok := textVal(item["id"]); ok {
			ids[i] = id
		}
	}
	details, present, err := unifi.FetchConcurrent(ctx, ids, unifi.MaxDetailConcurrency, func(ctx context.Context, id string) (map[string]any, error) {
		if id == "" {
			return nil, unifi.NewError(unifi.CodeAPIUnsupported, "missing device id")
		}
		return api.Get(ctx, sitePath(siteID, "devices/"+url.PathEscape(id)), nil)
	})
	if err != nil {
		return nil, false, err
	}
	out := make([]map[string]any, len(page.Items))
	partial := page.Truncated
	for i, overview := range page.Items {
		raw := overview
		if ids[i] != "" {
			if present[i] {
				raw = details[i]
			} else {
				partial = true
			}
		}
		out[i] = normalizeDevice(raw)
	}
	return out, partial, nil
}

// BuildConfigMap maps UniFi sites, networks, zones, devices, uplinks, and port state.
func BuildConfigMap(ctx context.Context, api API) (map[string]any, error) {
	info, sitesPage, err := sitePages(ctx, api)
	if err != nil {
		return nil, err
	}
	unavailable := map[string]struct{}{}
	sites := make([]map[string]any, 0, len(sitesPage.Items))
	truncated := sitesPage.Truncated

	for _, rawSite := range sitesPage.Items {
		site := normalizeSite(rawSite)
		siteID, ok := site["id"].(string)
		if !ok {
			unavailable["site_without_id"] = struct{}{}
			continue
		}
		networksPage, err := optionalPage(ctx, api, sitePath(siteID, "networks"), "networks", unavailable)
		if err != nil {
			return nil, err
		}
		zonesPage, err := optionalPage(ctx, api, sitePath(siteID, "firewall/zones"), "firewall_zones", unavailable)
		if err != nil {
			return nil, err
		}
		devicesPage, err := optionalPage(ctx, api, sitePath(siteID, "devices"), "devices", unavailable)
		if err != nil {
			return nil, err
		}
		networks, netPartial, err := fetchNetworkDetails(ctx, api, siteID, networksPage)
		if err != nil {
			return nil, err
		}
		devices, devPartial, err := fetchDeviceDetails(ctx, api, siteID, devicesPage)
		if err != nil {
			return nil, err
		}
		zones := make([]map[string]any, len(zonesPage.Items))
		for i, raw := range zonesPage.Items {
			zones[i] = normalizeZone(raw)
		}
		site["networks"] = networks
		site["zones"] = zones
		site["devices"] = devices
		site["totals"] = map[string]any{
			"networks": networksPage.Total,
			"zones":    zonesPage.Total,
			"devices":  devicesPage.Total,
		}
		sites = append(sites, site)
		truncated = truncated || networksPage.Truncated || zonesPage.Truncated || devicesPage.Truncated
		if netPartial {
			unavailable["network_details"] = struct{}{}
		}
		if devPartial {
			unavailable["device_details"] = struct{}{}
		}
	}
	result := envelope(info, len(unavailable) > 0 || truncated, unavailable, truncated)
	result["sites"] = sites
	result["totals"] = map[string]any{"sites": len(sites)}
	return result, nil
}

func attachNetwork(client map[string]any, networks []map[string]any, zones map[string]map[string]any) {
	ip, ok := parseIP(client["ip_address"])
	if !ok {
		return
	}
	bestPrefixLen := -1
	var bestNet map[string]any
	for _, netObj := range networks {
		candidates := make([]any, 0, 1)
		if primary, ok := netObj["ipv4_subnet"]; ok {
			candidates = append(candidates, primary)
		}
		if extras, ok := netObj["additional_ipv4_subnets"].([]string); ok {
			for _, extra := range extras {
				candidates = append(candidates, extra)
			}
		}
		for _, cand := range candidates {
			pfx, ok := parsePrefix(cand)
			if !ok || pfx.Addr().BitLen() != ip.BitLen() || !pfx.Contains(ip) {
				continue
			}
			if pfx.Bits() > bestPrefixLen {
				bestPrefixLen = pfx.Bits()
				bestNet = netObj
			}
		}
	}
	if bestNet == nil {
		return
	}
	client["network"] = map[string]any{
		"id":      bestNet["id"],
		"name":    bestNet["name"],
		"vlan_id": bestNet["vlan_id"],
		"match":   "inferred_by_ip_subnet",
	}
	if zoneID, ok := bestNet["zone_id"].(string); ok {
		zone := zones[zoneID]
		client["zone"] = map[string]any{
			"id":   zoneID,
			"name": zone["name"],
		}
	}
}

func enrichClient(raw map[string]any, siteIdentity map[string]any, networks []map[string]any, zones, devices map[string]map[string]any) map[string]any {
	client := normalizeClient(raw)
	if uplinkID, ok := client["uplink_device_id"].(string); ok {
		dev := devices[uplinkID]
		client["attachment"] = map[string]any{
			"device_id":   uplinkID,
			"device_name": dev["name"],
		}
	}
	attachNetwork(client, networks, zones)
	client["site"] = siteIdentity
	return client
}

func siteIdentityOf(site map[string]any) map[string]any {
	return map[string]any{
		"id":                 site["id"],
		"name":               site["name"],
		"internal_reference": site["internal_reference"],
	}
}

// BuildActiveClients lists active clients with inferred network/zone attachment and pagination.
func BuildActiveClients(ctx context.Context, api API, query, networkID string, offset, limit int) (map[string]any, error) {
	if offset < 0 {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "offset must be at least 0")
	}
	if limit < 1 || limit > unifi.PageLimit {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "limit must be between 1 and 200")
	}
	info, sitesPage, err := sitePages(ctx, api)
	if err != nil {
		return nil, err
	}
	unavailable := map[string]struct{}{}
	upstreamTruncated := sitesPage.Truncated
	flattened := make([]map[string]any, 0)

	for _, rawSite := range sitesPage.Items {
		site := normalizeSite(rawSite)
		siteID, ok := site["id"].(string)
		if !ok {
			continue
		}
		networksPage, err := optionalPage(ctx, api, sitePath(siteID, "networks"), "networks", unavailable)
		if err != nil {
			return nil, err
		}
		zonesPage, err := optionalPage(ctx, api, sitePath(siteID, "firewall/zones"), "firewall_zones", unavailable)
		if err != nil {
			return nil, err
		}
		devicesPage, err := optionalPage(ctx, api, sitePath(siteID, "devices"), "devices", unavailable)
		if err != nil {
			return nil, err
		}
		clientsPage, err := api.GetAll(ctx, sitePath(siteID, "clients"), nil)
		if err != nil {
			return nil, err
		}
		networks, netPartial, err := fetchNetworkDetails(ctx, api, siteID, networksPage)
		if err != nil {
			return nil, err
		}
		zones := make(map[string]map[string]any, len(zonesPage.Items))
		for _, raw := range zonesPage.Items {
			z := normalizeZone(raw)
			if id, ok := z["id"].(string); ok {
				zones[id] = z
			}
		}
		devices := make(map[string]map[string]any, len(devicesPage.Items))
		for _, raw := range devicesPage.Items {
			d := normalizeDevice(raw)
			if id, ok := d["id"].(string); ok {
				devices[id] = d
			}
		}
		siteIDObj := siteIdentityOf(site)
		for _, raw := range clientsPage.Items {
			flattened = append(flattened, enrichClient(raw, siteIDObj, networks, zones, devices))
		}
		upstreamTruncated = upstreamTruncated || clientsPage.Truncated || networksPage.Truncated || zonesPage.Truncated || devicesPage.Truncated
		if netPartial {
			unavailable["network_details"] = struct{}{}
		}
	}

	needle := strings.ToLower(strings.TrimSpace(query))
	matching := make([]map[string]any, 0, len(flattened))
	for _, client := range flattened {
		if networkID != "" {
			netObj, _ := client["network"].(map[string]any)
			if got, _ := netObj["id"].(string); got != networkID {
				continue
			}
		}
		if needle != "" && !matchesClientQuery(client, needle) {
			continue
		}
		matching = append(matching, client)
	}
	selected := make([]map[string]any, 0)
	if offset < len(matching) {
		end := min(offset+limit, len(matching))
		selected = matching[offset:end]
	}
	partial := len(unavailable) > 0 || upstreamTruncated
	hasMore := offset < len(matching) && len(matching)-offset > limit
	truncated := upstreamTruncated || hasMore
	result := envelope(info, partial, unavailable, truncated)
	result["clients"] = selected
	result["totals"] = map[string]any{"matching": len(matching), "returned": len(selected)}
	result["pagination"] = map[string]any{"offset": offset, "limit": limit}
	return result, nil
}

func matchesClientQuery(client map[string]any, needle string) bool {
	for _, key := range []string{"id", "name", "mac_address", "ip_address"} {
		if s, ok := client[key].(string); ok && strings.Contains(strings.ToLower(s), needle) {
			return true
		}
	}
	return false
}

func resolvePolicy(pol map[string]any, zones, lists map[string]map[string]any) {
	for _, sideName := range []string{"source", "destination"} {
		side, ok := pol[sideName].(map[string]any)
		if !ok || side == nil {
			continue
		}
		if zoneID, ok := side["zone_id"].(string); ok {
			if z, found := zones[zoneID]; found {
				side["zone"] = z
			} else {
				side["zone"] = map[string]any{"id": zoneID, "missing": true}
			}
		}
	}
	listsByLower := make(map[string]map[string]any, len(lists))
	for id, obj := range lists {
		listsByLower[strings.ToLower(id)] = obj
	}
	refs := make([]map[string]any, 0)
	seen := map[string]struct{}{}
	walkListIDs(pol, func(rawID string) {
		key := strings.ToLower(rawID)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		if l, found := listsByLower[key]; found {
			refs = append(refs, l)
		} else {
			refs = append(refs, map[string]any{"id": rawID, "missing": true})
		}
	})
	if len(refs) > 0 {
		slices.SortFunc(refs, func(a, b map[string]any) int {
			ai, _ := a["id"].(string)
			bi, _ := b["id"].(string)
			return cmp.Compare(strings.ToLower(ai), strings.ToLower(bi))
		})
		pol["traffic_matching_lists"] = refs
	}
}

func walkListIDs(root any, visit func(string)) {
	pending := []any{root}
	for len(pending) > 0 {
		cur := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch tv := cur.(type) {
		case map[string]any:
			for k, v := range tv {
				if k == "trafficMatchingListId" {
					if s, ok := v.(string); ok {
						visit(s)
					}
					continue
				}
				pending = append(pending, v)
			}
		case []any:
			pending = append(pending, tv...)
		}
	}
}

func optionalPolicyOrdering(ctx context.Context, api API, siteID, srcZone, dstZone string, unavailable map[string]struct{}) (map[string]any, bool, error) {
	q := url.Values{
		"sourceFirewallZoneId":      {srcZone},
		"destinationFirewallZoneId": {dstZone},
	}
	payload, err := api.Get(ctx, sitePath(siteID, "firewall/policies/ordering"), q)
	if err != nil {
		if unifi.CodeOf(err) == unifi.CodeAPIUnsupported {
			unavailable["firewall_policy_ordering"] = struct{}{}
			return nil, false, nil
		}
		return nil, false, err
	}
	raw, ok := payload["orderedFirewallPolicyIds"].(map[string]any)
	if !ok || raw == nil {
		unavailable["firewall_policy_ordering"] = struct{}{}
		return nil, false, nil
	}
	beforeRaw, okB := raw["beforeSystemDefined"].([]any)
	afterRaw, okA := raw["afterSystemDefined"].([]any)
	if !okB || !okA {
		unavailable["firewall_policy_ordering"] = struct{}{}
		return nil, false, nil
	}
	before := stringSlice(beforeRaw)
	after := stringSlice(afterRaw)
	truncated := len(before) > unifi.MaxItemsPerFamily || len(after) > unifi.MaxItemsPerFamily
	if len(before) > unifi.MaxItemsPerFamily {
		before = before[:unifi.MaxItemsPerFamily]
	}
	if len(after) > unifi.MaxItemsPerFamily {
		after = after[:unifi.MaxItemsPerFamily]
	}
	return map[string]any{
		"beforeSystemDefined": before,
		"afterSystemDefined":  after,
	}, truncated, nil
}

func buildZoneFilterExpr(srcZone, dstZone string) string {
	switch {
	case srcZone != "" && dstZone != "":
		return "and(source.zoneId.eq('" + srcZone + "'),destination.zoneId.eq('" + dstZone + "'))"
	case srcZone != "":
		return "source.zoneId.eq('" + srcZone + "')"
	case dstZone != "":
		return "destination.zoneId.eq('" + dstZone + "')"
	default:
		return ""
	}
}

func sortPolicies(policies []map[string]any) {
	slices.SortFunc(policies, func(a, b map[string]any) int {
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
		return cmp.Compare(an, bn)
	})
}

// BuildFirewallPolicies lists firewall policies, zones, ordering, and resolved selectors.
// When zone filters are supplied, it sends ?filter= with automatic fallback and also filters locally.
func BuildFirewallPolicies(ctx context.Context, api API, enabled *bool, sourceZoneID, destinationZoneID string) (map[string]any, error) {
	var normSrc, normDst string
	if sourceZoneID != "" {
		var err error
		normSrc, err = policy.ParseUUID(sourceZoneID)
		if err != nil {
			return nil, unifi.NewError(unifi.CodeInputInvalid, "source_zone_id must be a UUID")
		}
	}
	if destinationZoneID != "" {
		var err error
		normDst, err = policy.ParseUUID(destinationZoneID)
		if err != nil {
			return nil, unifi.NewError(unifi.CodeInputInvalid, "destination_zone_id must be a UUID")
		}
	}

	info, sitesPage, err := sitePages(ctx, api)
	if err != nil {
		return nil, err
	}
	unavailable := map[string]struct{}{}
	sites := make([]map[string]any, 0, len(sitesPage.Items))
	truncated := sitesPage.Truncated
	filterExpr := buildZoneFilterExpr(normSrc, normDst)
	totalPolicies := 0

	for _, rawSite := range sitesPage.Items {
		site := normalizeSite(rawSite)
		siteID, ok := site["id"].(string)
		if !ok {
			continue
		}
		zonesPage, err := optionalPage(ctx, api, sitePath(siteID, "firewall/zones"), "firewall_zones", unavailable)
		if err != nil {
			return nil, err
		}
		policiesPage, err := api.GetAllFiltered(ctx, sitePath(siteID, "firewall/policies"), filterExpr)
		if err != nil {
			return nil, err
		}
		listsPage, err := optionalPage(ctx, api, sitePath(siteID, "traffic-matching-lists"), "traffic_matching_lists", unavailable)
		if err != nil {
			return nil, err
		}
		var ordering map[string]any
		orderingTruncated := false
		if normSrc != "" && normDst != "" {
			ordering, orderingTruncated, err = optionalPolicyOrdering(ctx, api, siteID, normSrc, normDst, unavailable)
			if err != nil {
				return nil, err
			}
		}
		zones, zoneList := indexZones(zonesPage.Items)
		lists, listSlice, listsTrunc := indexTrafficLists(listsPage.Items)

		policies := make([]map[string]any, 0, len(policiesPage.Items))
		polTrunc := false
		for _, raw := range policiesPage.Items {
			pol := normalizePolicy(raw)
			if enabled != nil {
				got, ok := pol["enabled"].(bool)
				if !ok || got != *enabled {
					continue
				}
			}
			if normSrc != "" {
				srcMap, _ := pol["source"].(map[string]any)
				if z, _ := srcMap["zone_id"].(string); !strings.EqualFold(z, normSrc) {
					continue
				}
			}
			if normDst != "" {
				dstMap, _ := pol["destination"].(map[string]any)
				if z, _ := dstMap["zone_id"].(string); !strings.EqualFold(z, normDst) {
					continue
				}
			}
			resolvePolicy(pol, zones, lists)
			if tr, ok := pol["truncated"].(bool); ok && tr {
				polTrunc = true
			}
			policies = append(policies, pol)
		}
		sortPolicies(policies)
		site["zones"] = zoneList
		site["traffic_matching_lists"] = listSlice
		if ordering != nil {
			site["ordering"] = ordering
		}
		site["policies"] = policies
		site["totals"] = map[string]any{
			"policies":          policiesPage.Total,
			"matching_policies": len(policies),
		}
		sites = append(sites, site)
		totalPolicies += len(policies)
		truncated = truncated || policiesPage.Truncated || zonesPage.Truncated || listsPage.Truncated || orderingTruncated || polTrunc || listsTrunc
	}
	result := envelope(info, len(unavailable) > 0 || truncated, unavailable, truncated)
	result["sites"] = sites
	result["totals"] = map[string]any{
		"sites":    len(sites),
		"policies": totalPolicies,
	}
	return result, nil
}

func indexZones(items []map[string]any) (map[string]map[string]any, []map[string]any) {
	byID := make(map[string]map[string]any, len(items))
	list := make([]map[string]any, 0, len(items))
	for _, raw := range items {
		z := normalizeZone(raw)
		if id, ok := z["id"].(string); ok {
			byID[id] = z
		}
		list = append(list, z)
	}
	return byID, list
}

func indexTrafficLists(items []map[string]any) (map[string]map[string]any, []map[string]any, bool) {
	byID := make(map[string]map[string]any, len(items))
	list := make([]map[string]any, 0, len(items))
	truncated := false
	for _, raw := range items {
		l := normalizeTrafficList(raw)
		if tr, ok := l["truncated"].(bool); ok && tr {
			truncated = true
		}
		if id, ok := l["id"].(string); ok {
			byID[id] = l
		}
		list = append(list, l)
	}
	return byID, list, truncated
}

// BuildEndpointTrace traces active endpoints in a single pass per site (no duplicate fetches),
// enriches top matches with bounded concurrent client details, and attaches policy and ACL references.
func BuildEndpointTrace(ctx context.Context, api API, identifier string) (map[string]any, error) {
	needle := strings.ToLower(strings.TrimSpace(identifier))
	if needle == "" {
		return nil, unifi.NewError(unifi.CodeInputInvalid, "identifier must not be empty")
	}
	info, sitesPage, err := sitePages(ctx, api)
	if err != nil {
		return nil, err
	}
	unavailable := map[string]struct{}{}
	upstreamTruncated := sitesPage.Truncated

	type siteTraceData struct {
		id       string
		policies []map[string]any
		aclRules []map[string]any
	}
	type rankedClient struct {
		rank   int
		name   string
		client map[string]any
		siteID string
	}

	candidates := make([]rankedClient, 0)
	siteData := make(map[string]siteTraceData, len(sitesPage.Items))

	for _, rawSite := range sitesPage.Items {
		site := normalizeSite(rawSite)
		siteID, ok := site["id"].(string)
		if !ok {
			continue
		}
		networksPage, err := optionalPage(ctx, api, sitePath(siteID, "networks"), "networks", unavailable)
		if err != nil {
			return nil, err
		}
		zonesPage, err := optionalPage(ctx, api, sitePath(siteID, "firewall/zones"), "firewall_zones", unavailable)
		if err != nil {
			return nil, err
		}
		devicesPage, err := optionalPage(ctx, api, sitePath(siteID, "devices"), "devices", unavailable)
		if err != nil {
			return nil, err
		}
		clientsPage, err := api.GetAll(ctx, sitePath(siteID, "clients"), nil)
		if err != nil {
			return nil, err
		}
		policiesPage, err := api.GetAll(ctx, sitePath(siteID, "firewall/policies"), nil)
		if err != nil {
			return nil, err
		}
		listsPage, err := optionalPage(ctx, api, sitePath(siteID, "traffic-matching-lists"), "traffic_matching_lists", unavailable)
		if err != nil {
			return nil, err
		}
		aclPage, err := optionalPage(ctx, api, sitePath(siteID, "acl-rules"), "acl_rules", unavailable)
		if err != nil {
			return nil, err
		}

		networks, netPartial, err := fetchNetworkDetails(ctx, api, siteID, networksPage)
		if err != nil {
			return nil, err
		}
		zones, _ := indexZones(zonesPage.Items)
		lists, _, listsTrunc := indexTrafficLists(listsPage.Items)
		devices := make(map[string]map[string]any, len(devicesPage.Items))
		for _, raw := range devicesPage.Items {
			d := normalizeDevice(raw)
			if id, ok := d["id"].(string); ok {
				devices[id] = d
			}
		}
		policies := make([]map[string]any, 0, len(policiesPage.Items))
		polTrunc := false
		for _, raw := range policiesPage.Items {
			pol := normalizePolicy(raw)
			resolvePolicy(pol, zones, lists)
			if tr, ok := pol["truncated"].(bool); ok && tr {
				polTrunc = true
			}
			policies = append(policies, pol)
		}
		sortPolicies(policies)

		acls := make([]map[string]any, 0, len(aclPage.Items))
		aclTrunc := false
		for _, raw := range aclPage.Items {
			norm, tr := normalizeACLRule(raw)
			if tr {
				aclTrunc = true
			}
			acls = append(acls, norm)
		}
		siteData[siteID] = siteTraceData{id: siteID, policies: policies, aclRules: acls}

		siteIDObj := siteIdentityOf(site)
		for _, raw := range clientsPage.Items {
			client := enrichClient(raw, siteIDObj, networks, zones, devices)
			rank, matched := rankTraceCandidate(client, needle)
			if !matched {
				continue
			}
			name, _ := client["name"].(string)
			candidates = append(candidates, rankedClient{rank: rank, name: name, client: client, siteID: siteID})
		}

		upstreamTruncated = upstreamTruncated ||
			networksPage.Truncated || zonesPage.Truncated || devicesPage.Truncated ||
			clientsPage.Truncated || policiesPage.Truncated || listsPage.Truncated ||
			aclPage.Truncated || listsTrunc || polTrunc || aclTrunc
		if netPartial {
			unavailable["network_details"] = struct{}{}
		}
	}

	slices.SortFunc(candidates, func(a, b rankedClient) int {
		if c := cmp.Compare(a.rank, b.rank); c != 0 {
			return c
		}
		return cmp.Compare(strings.ToLower(a.name), strings.ToLower(b.name))
	})
	limit := min(len(candidates), maxTraceMatches)
	top := candidates[:limit]

	// Enrich top matches with bounded concurrent client detail reads.
	detailIDs := make([]string, len(top))
	for i, item := range top {
		if id, ok := item.client["id"].(string); ok {
			detailIDs[i] = item.siteID + "|" + id
		}
	}
	details, present, err := unifi.FetchConcurrent(ctx, detailIDs, unifi.MaxDetailConcurrency, func(ctx context.Context, key string) (map[string]any, error) {
		siteID, clientID, ok := strings.Cut(key, "|")
		if !ok || clientID == "" {
			return nil, unifi.NewError(unifi.CodeAPIUnsupported, "missing client id")
		}
		return api.Get(ctx, sitePath(siteID, "clients/"+url.PathEscape(clientID)), nil)
	})
	if err != nil {
		return nil, err
	}

	matches := make([]map[string]any, len(top))
	detailMissing := false
	for i, item := range top {
		client := cloneShallowMap(item.client)
		if detailIDs[i] != "" {
			if present[i] {
				mergeClientDetail(client, details[i])
			} else {
				detailMissing = true
			}
		}
		sd := siteData[item.siteID]
		client["policy_references"] = policiesReferencingClient(client, sd.id, sd.policies)
		client["acl_references"] = aclsReferencingClient(client, sd.id, sd.aclRules)
		matches[i] = client
	}
	if detailMissing {
		unavailable["client_details"] = struct{}{}
	}

	result := envelope(info, len(unavailable) > 0 || upstreamTruncated, unavailable, len(candidates) > maxTraceMatches || upstreamTruncated)
	result["identifier"] = identifier
	result["matches"] = matches
	result["totals"] = map[string]any{
		"matching": len(candidates),
		"returned": len(matches),
	}
	return result, nil
}

func rankTraceCandidate(client map[string]any, needle string) (int, bool) {
	for _, key := range []string{"id", "mac_address", "ip_address"} {
		if s, ok := client[key].(string); ok && strings.ToLower(s) == needle {
			return 0, true
		}
	}
	if name, ok := client["name"].(string); ok && strings.ToLower(name) == needle {
		return 1, true
	}
	for _, key := range []string{"id", "mac_address", "ip_address", "name"} {
		if s, ok := client[key].(string); ok && strings.Contains(strings.ToLower(s), needle) {
			return 2, true
		}
	}
	return 0, false
}

func clientTargets(client map[string]any) (map[string]struct{}, netip.Addr, bool) {
	targets := map[string]struct{}{}
	for _, key := range []string{"mac_address", "ip_address"} {
		if s, ok := client[key].(string); ok && s != "" {
			targets[strings.ToLower(s)] = struct{}{}
		}
	}
	if netObj, ok := client["network"].(map[string]any); ok {
		if id, ok := netObj["id"].(string); ok && id != "" {
			targets[strings.ToLower(id)] = struct{}{}
		}
	}
	ip, hasIP := parseIP(client["ip_address"])
	return targets, ip, hasIP
}

func policiesReferencingClient(client map[string]any, siteID string, policies []map[string]any) []map[string]any {
	targets, clientIP, hasIP := clientTargets(client)
	zoneObj, _ := client["zone"].(map[string]any)
	zoneID, _ := zoneObj["id"].(string)
	refs := make([]map[string]any, 0)
	for _, pol := range policies {
		src, _ := pol["source"].(map[string]any)
		dst, _ := pol["destination"].(map[string]any)
		zoneMatch := zoneID != "" && (src["zone_id"] == zoneID || dst["zone_id"] == zoneID)
		selectorMatch := selectorMatches(src["traffic_filter"], targets, clientIP, hasIP) ||
			selectorMatches(dst["traffic_filter"], targets, clientIP, hasIP)
		listMatch := false
		if lists, ok := pol["traffic_matching_lists"].([]map[string]any); ok {
			for _, ml := range lists {
				if selectorMatches(ml["items"], targets, clientIP, hasIP) {
					listMatch = true
					break
				}
			}
		}
		if zoneMatch || selectorMatch || listMatch {
			refs = append(refs, map[string]any{
				"site_id": siteID,
				"id":      pol["id"],
				"name":    pol["name"],
				"index":   pol["index"],
			})
		}
	}
	return refs
}

func aclsReferencingClient(client map[string]any, siteID string, acls []map[string]any) []map[string]any {
	targets, clientIP, hasIP := clientTargets(client)
	refs := make([]map[string]any, 0)
	for _, rule := range acls {
		if aclEndpointMatches(rule["source_filter"], targets, clientIP, hasIP) ||
			aclEndpointMatches(rule["destination_filter"], targets, clientIP, hasIP) {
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

func aclEndpointMatches(raw any, targets map[string]struct{}, clientIP netip.Addr, hasIP bool) bool {
	obj, ok := raw.(map[string]any)
	if !ok || obj == nil {
		return false
	}
	if hasIP {
		if items, ok := obj["ipAddressesOrSubnets"].([]any); ok {
			for _, item := range items {
				if pfx, ok := parsePrefix(item); ok && pfx.Addr().BitLen() == clientIP.BitLen() && pfx.Contains(clientIP) {
					return true
				}
				if addr, ok := parseIP(item); ok && addr == clientIP {
					return true
				}
			}
		}
	}
	for _, field := range []string{"macAddresses", "networkIds"} {
		if items, ok := obj[field].([]any); ok {
			for _, item := range items {
				if s, ok := item.(string); ok {
					if _, matched := targets[strings.ToLower(s)]; matched {
						return true
					}
				}
			}
		}
	}
	return false
}

func selectorMatches(root any, targets map[string]struct{}, clientIP netip.Addr, hasIP bool) bool {
	pending := []any{root}
	for len(pending) > 0 {
		cur := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch tv := cur.(type) {
		case map[string]any:
			if hasIP {
				kind, _ := tv["type"].(string)
				switch kind {
				case "IP_ADDRESS":
					if addr, ok := parseIP(tv["value"]); ok && addr == clientIP {
						return true
					}
				case "SUBNET":
					if pfx, ok := parsePrefix(tv["value"]); ok && pfx.Addr().BitLen() == clientIP.BitLen() && pfx.Contains(clientIP) {
						return true
					}
				case "IP_ADDRESS_RANGE":
					start, okS := parseIP(tv["start"])
					stop, okE := parseIP(tv["stop"])
					if okS && okE && start.BitLen() == stop.BitLen() && start.BitLen() == clientIP.BitLen() &&
						start.Compare(clientIP) <= 0 && clientIP.Compare(stop) <= 0 {
						return true
					}
				}
			}
			for _, child := range tv {
				pending = append(pending, child)
			}
		case []map[string]any:
			for _, child := range tv {
				pending = append(pending, child)
			}
		case []any:
			pending = append(pending, tv...)
		case string:
			if _, ok := targets[strings.ToLower(tv)]; ok {
				return true
			}
			if hasIP {
				if addr, ok := parseIP(tv); ok && addr == clientIP {
					return true
				}
			}
		}
	}
	return false
}
