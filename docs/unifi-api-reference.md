# UniFi Network Integration API Reference

This document maps UniFi Agent MCP tools to official UniFi Network Integration API v1 endpoints, documents minimum-version degradation rules, and records real controller API quirks verified against `src/unifi_agent_mcp/`.

> **Version status**
> - **Shipped (v0.5.1):** 4 inspection tools + 8 broker-backed approval/status tools.
> - **Planned (Go v1, `#46` / `#48`):** 5 additional read-only diagnostic tools, `unifi_firewall_list_requests` (`#30`), extended v10.6+/v11.1 policy selectors, server-side `?filter=` fallback, and MCP 2026-07-28 `ToolAnnotations`.

For security modes and error codes, see [architecture.md](architecture.md). For Ubiquiti's official documentation, consult **UniFi Network → Integrations** on your controller or [Getting Started with the Official UniFi API](https://help.ui.com/hc/en-us/articles/30076656117655-Getting-Started-with-the-Official-UniFi-API).

## Base URL, Auth & Transport Rules

- **Base URL:** `UNIFI_NETWORK_URL` (for example `https://controller.example.test/proxy/network/integration`), HTTPS only, no embedded username, query string, or fragment.
- **Authentication:** `X-API-Key: <key>` header (Viewer key for inspection, Site Admin key only in `unifi-firewall-executor`).
- **Path guard:** every request path must start with `/v1/` and contain no `..` segments; anything else raises `UNIFI_API_UNSUPPORTED`.
- **No proxies, no redirects:** `ProxyHandler({})` and `_RejectRedirect` keep credentials on the single configured origin. Any `3xx` raises `UNIFI_UPSTREAM_UNAVAILABLE`.
- **Response size cap:** `MAX_RESPONSE_BYTES = 1,048,576` (1 MiB) per HTTP response; larger responses raise `UNIFI_RESPONSE_INVALID`.
- **Timeout:** `UNIFI_NETWORK_TIMEOUT_SECONDS` (`1`–`60` s, default `10` s).
- **Empty `DELETE` body:** handled safely as `{}` (UniFi returns HTTP `200`/`204` with empty body on delete).

## Tool-to-Endpoint Mapping

### Shipped Inspection Tools (v0.5.1)

All shipped inspection tools return the [`unifi-read.v1`](architecture.md#unifi-readv1-response-envelope) envelope.

| MCP Tool | Controller Integration API v1 Endpoints (`GET`) | Notes |
| --- | --- | --- |
| `unifi_config_map` | `/v1/info`<br>`/v1/sites`<br>`/v1/sites/{siteId}/networks` *(optional)*<br>`/v1/sites/{siteId}/networks/{networkId}` *(optional per-item)*<br>`/v1/sites/{siteId}/firewall/zones` *(optional)*<br>`/v1/sites/{siteId}/devices` *(optional)*<br>`/v1/sites/{siteId}/devices/{deviceId}` *(optional per-item)* | Maps sites, networks (with derived `ipv4_subnet`), zones, devices, uplinks, and switch port states. |
| `unifi_active_clients` | `/v1/info`<br>`/v1/sites`<br>`/v1/sites/{siteId}/networks` *(optional)* + `/{networkId}` *(optional)*<br>`/v1/sites/{siteId}/firewall/zones` *(optional)*<br>`/v1/sites/{siteId}/devices` *(optional)*<br>`/v1/sites/{siteId}/clients` | Client-side filter on `query` (`id`, `name`, `mac_address`, `ip_address`) and `network_id`; caller pagination `offset >= 0`, `1 <= limit <= 200` (default `100`). |
| `unifi_firewall_policies` | `/v1/info`<br>`/v1/sites`<br>`/v1/sites/{siteId}/firewall/zones` *(optional)*<br>`/v1/sites/{siteId}/firewall/policies`<br>`/v1/sites/{siteId}/traffic-matching-lists` *(optional)*<br>`/v1/sites/{siteId}/firewall/policies/ordering?sourceFirewallZoneId=...&destinationFirewallZoneId=...` *(optional, only when both zone IDs are passed)* | Resolves zone objects and referenced `traffic_matching_lists`; sorts policies by `(index, name)`; attaches `site.ordering` when both zone parameters are provided. |
| `unifi_trace_endpoint` | Combines `unifi_active_clients` + `unifi_firewall_policies` endpoint sets | Exact ID/MAC/IP matches ranked `0`, exact name `1`, substring `2`. Capped at `20` matched clients (`truncated: true` if exceeded). Attaches `policy_references` matching client zone, IP/subnet/range, MAC, network ID, or referenced traffic-matching-list items. |

### Shipped Approval & Status Tools (v0.5.1, Mode 2 Only)

MCP preview calls use **only `GET`** against the controller. Writes execute strictly inside `unifi-firewall-executor` after Ed25519 grant verification and `recheck()`.

| MCP Tool | Preview (`GET`, MCP) | Execution Write (Executor) | Post-Write Read-Back (Executor) |
| --- | --- | --- | --- |
| `unifi_firewall_create_request` | `GET .../traffic-matching-lists/{listId}` (for each ref)<br>`GET .../firewall/policies/ordering` | `POST /v1/sites/{siteId}/firewall/policies` (`enabled: false`) | `GET .../firewall/policies/ordering`<br>`GET .../firewall/policies/{id}` |
| `unifi_firewall_update_request` | `GET .../firewall/policies/{id}`<br>`GET .../firewall/policies/ordering`<br>`GET .../traffic-matching-lists/{listId}` (for each ref) | `PUT /v1/sites/{siteId}/firewall/policies/{id}` | `GET .../firewall/policies/ordering`<br>`GET .../firewall/policies/{id}` |
| `unifi_firewall_delete_request` | `GET .../firewall/policies/{id}`<br>`GET .../firewall/policies/ordering` | `DELETE /v1/sites/{siteId}/firewall/policies/{id}` | `GET .../firewall/policies/ordering`<br>`GET .../firewall/policies/{id}` (expects HTTP `404` / `UNIFI_API_UNSUPPORTED`) |
| `unifi_firewall_reorder_request` | `GET .../firewall/policies/ordering` | `PUT /v1/sites/{siteId}/firewall/policies/ordering?sourceFirewallZoneId=...&destinationFirewallZoneId=...` | `GET .../firewall/policies/ordering` (exact array equality) |
| `unifi_traffic_list_create_request` | Scope check only | `POST /v1/sites/{siteId}/traffic-matching-lists` | `GET .../traffic-matching-lists/{id}` |
| `unifi_traffic_list_update_request` | `GET .../traffic-matching-lists/{id}`<br>Full paginated `GET .../firewall/policies` scan | `PUT /v1/sites/{siteId}/traffic-matching-lists/{id}` | `GET .../traffic-matching-lists/{id}` |
| `unifi_traffic_list_delete_request` | `GET .../traffic-matching-lists/{id}`<br>Full paginated `GET .../firewall/policies` scan | `DELETE /v1/sites/{siteId}/traffic-matching-lists/{id}` | `GET .../traffic-matching-lists/{id}` (expects HTTP `404` / `UNIFI_API_UNSUPPORTED`) |
| `unifi_firewall_request_status` | Broker only — no controller call | N/A | N/A |

*(`...` abbreviates `/v1/sites/{siteId}`.)*

### Broker Endpoints (Not Controller API)

Do not confuse `privilege-broker` routes (`UNIFI_BROKER_URL`) with UniFi controller routes (`UNIFI_NETWORK_URL`):

| Caller | Method & Path | Status |
| --- | --- | --- |
| MCP requester | `POST /v1/unifi/requests` | Shipped (v0.5.1, `privilege-broker 0.4.0+`) |
| MCP requester | `GET /v1/unifi/requests/{requestId}` | Shipped (v0.5.1) |
| MCP requester | `GET /v1/unifi/requests` (list in-flight requests, `#30`) | **Planned (Go v1, `#48`)** — fail-closed `UNIFI_BROKER_UNSUPPORTED` on HTTP `404`/`405` from older brokers |
| Operator browser | `GET/POST /v1/unifi/requests/{requestId}/approval`, `POST .../denial` | Shipped (`privilege-broker`) |
| Executor | `GET /v1/unifi/work` (with `X-UniFi-Executor-Capabilities`) | Shipped (v0.5.1) |
| Executor | `GET /v1/unifi/requests/{requestId}/recovery` (with capabilities header) | Shipped (v0.5.1) |
| Executor | `POST /v1/unifi/requests/{requestId}/claim` (with capabilities header) | Shipped (v0.5.1) |
| Executor | `POST /v1/unifi/requests/{requestId}/result` | Shipped (v0.5.1) |

### Planned Diagnostic & Listing Tools (Go v1, `#46` / `#48`)

> **Planned — not present in v0.5.1.** All five diagnostic tools keep strict secret-free allowlists (no Wi-Fi PSKs, VPN secrets, or RADIUS secrets) and degrade gracefully with `partial: true` + `unavailable_relations` on older controllers.

| Planned Tool | Target API v11 Endpoints (`GET`, under `/v1/sites/{siteId}/`) | Planned Purpose |
| --- | --- | --- |
| `unifi_traffic_matching_lists` (`#31`) | `traffic-matching-lists` | Dedicated read-only inspection of traffic matching lists without fetching all firewall policies. |
| `unifi_device_health` | `devices`, `devices/{deviceId}`, `devices/{deviceId}/statistics/latest` | Diagnose device uptime, load, temperature, uplink errors, PoE budget, and port link flaps. |
| `unifi_wan_vpn_status` | `wans`, `vpn/servers`, `vpn/site-to-site-tunnels` | Inspect WAN link/failover health and VPN tunnel state with secrets stripped. |
| `unifi_wifi_and_dns` | `wifi/broadcasts`, `dns/policies`, `radius/profiles` | Inspect SSID-to-network/VLAN mappings, DNS settings, and RADIUS profile references with passphrases/PSKs/secrets strictly excluded. |
| `unifi_audit_firewall` | `firewall/policies`, `firewall/zones`, `firewall/policies/ordering`, `traffic-matching-lists`, `acl-rules` | Detect shadowed/disabled/over-broad rules, missing return/logging/flow settings, and switch ACL interactions. |
| `unifi_firewall_list_requests` (`#30`) | Broker `GET /v1/unifi/requests` | List pending/approved/recent broker requests with fail-closed `UNIFI_BROKER_UNSUPPORTED` on older brokers. |

Planned Go v1 refinements to existing read tools (`#46`):

- Server-side `?filter=` query parameter on `firewall/policies` with automatic client-side fallback if the controller rejects the filter.
- Single-pass `unifi_trace_endpoint` enriched with `clients/{clientId}` details and `acl-rules` references.
- MCP `2026-07-28` `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) on every tool.

## Minimum Controller Versions & Graceful Degradation

Exact endpoint availability depends on the installed UniFi Network application version (check **UniFi Network → Integrations** for your controller's OpenAPI specification).

| Feature Area | Controller Requirement | Behavior When Endpoint Returns HTTP `404` (`UNIFI_API_UNSUPPORTED`) |
| --- | --- | --- |
| Core info, sites, clients, firewall policies | Integration API v1 (UniFi Network 9.0+; modern zone-based firewall endpoints require zone-based firewall enabled) | Required — surfaces error directly (empty site list raises `UNIFI_RESPONSE_INVALID`). |
| Networks & network details | Integration API v1 | Degrades gracefully: `unavailable_relations` includes `networks` and/or `network_details`; `partial: true`. |
| Devices & device details | Integration API v1 | Degrades gracefully: `unavailable_relations` includes `devices` and/or `device_details`; `partial: true`. |
| Firewall zones | Zone-based firewall API (UniFi Network 9.0+) | Degrades gracefully: `unavailable_relations` includes `firewall_zones`; `partial: true`. |
| Traffic matching lists | Integration API traffic-matching-lists endpoints | Degrades gracefully on read: `unavailable_relations` includes `traffic_matching_lists`; `partial: true`. List approval tools fail directly. |
| Policy ordering | Integration API zone-pair ordering endpoint | Degrades gracefully on read: `unavailable_relations` includes `firewall_policy_ordering`; `partial: true` (also set when `orderedFirewallPolicyIds` is malformed). |
| Extended selectors (`IPV6_IID`, `REGION`, `APPLICATION`, etc.) | UniFi Network 10.6+ / 11.1+ | **v0.5.1:** inspection preserves allowlisted keys; writes/edits refuse with `UNIFI_RULE_UNSUPPORTED`. **Planned Go v1 (`#48`):** adds typed support. |
| Extended diagnostic endpoints (`acl-rules`, `wifi/broadcasts`, `dns/policies`, `wans`, `radius/profiles`, `devices/{deviceId}/statistics/latest`) | UniFi Network v11 Integration API | **Planned Go v1 (`#46`):** degrades gracefully via `partial: true` + `unavailable_relations`. |

`site_without_id` is also added to `unavailable_relations` if `/v1/sites` returns a site entry without an `id` string.

## Known UniFi Controller API Quirks

1. **`reportFlowEnabled` defaults to `true` when omitted or cleared.**
   UniFi controllers that support flow reporting set `reportFlowEnabled: true` when the field is omitted on create or cleared on update. Read-back explicitly allows `_CONTROLLER_DEFAULTS = {"reportFlowEnabled": True, "description": ""}` for omitted optional fields; any other unexpected value fails verification (`UNIFI_READBACK_UNVERIFIED`). To disable flow reporting, pass `"reportFlowEnabled": false` explicitly.

2. **Sentinel default-index `2147483647`.**
   Built-in catch-all/default policies report `index: 2147483647` (`_DEFAULT_RULE_INDEX = 2_147_483_647`). Even if a policy carries unexpected metadata, v0.5.1 never treats a `2147483647` policy as an admitted user-defined target and never allows a `traffic_list_exceptions` entry to cover it.

3. **IP-inferred client-to-network matching.**
   The Integration API `/clients` payload does not supply a direct `networkId` foreign key. `unifi_active_clients` and `unifi_trace_endpoint` infer attachment by longest-prefix match against each network's `ipv4_subnet` and `additional_ipv4_subnets`, tagging matched objects with `"match": "inferred_by_ip_subnet"`. Scoped IPv6 addresses containing `%` are skipped during parsing.

4. **Pagination bounds & strict incomplete-scan refusal (`UNIFI_SCAN_INCOMPLETE`).**
   - Shared reads (`get_all`) request `limit=200` (`PAGE_LIMIT`) up to `2,000` items (`MAX_ITEMS_PER_FAMILY`), setting `truncated: true` if `totalCount > 2,000`.
   - Nested selector arrays and inspection views of traffic-matching-list items are capped at `200` (`MAX_SELECTOR_ITEMS`); list write bodies allow up to `2,000` items (`MAX_LIST_ITEMS`).
   - Traffic-list reference scans (`scan_references()`) bypass `get_all` and fail closed with `UNIFI_SCAN_INCOMPLETE` if any page request fails, `totalCount` is missing/non-integer/boolean/`> 2,000`/changes between pages, any policy lacks a string `id`, any policy `id` repeats across pages, or the fetched count does not equal `totalCount`.

5. **No conditional writes / `ETag` on policies or lists.**
   The Integration API provides no `If-Match` / `ETag` / optimistic-concurrency header. The executor defends against drift with a fresh `recheck()` (and full-site reference scan for traffic list updates/deletes) immediately before sending the single write, but a concurrent change made *after* that final read cannot be detected server-side. See [skills/unifi-network/SKILL.md](../skills/unifi-network/SKILL.md#sequential-zone-pair-discipline).

6. **Closed selector subset (v0.5.1) vs planned extended selectors (Go v1, `#48`).**
   - **Shipped (v0.5.1):** write/edit proposals accept only:
     - Top-level fields: `name`, `description`, `enabled` (forced `false` on create), `loggingEnabled`, `reportFlowEnabled`, `action` (`ALLOW` + `allowReturnTraffic`, `BLOCK`, `REJECT`), `source`, `destination`, `ipProtocolScope` (`IPV4`, `IPV6`, `IPV4_AND_IPV6`; `NAMED_PROTOCOL`, `PRESET` `TCP_UDP`, `PROTOCOL_NUMBER` `0`–`255`), `connectionStateFilter` (`NEW`, `INVALID`, `ESTABLISHED`, `RELATED`), `ipsecFilter` (`MATCH_ENCRYPTED`, `MATCH_NOT_ENCRYPTED`), `schedule` (`EVERY_DAY`, `EVERY_WEEK`, `ONE_TIME_ONLY`, `CUSTOM`).
     - Traffic filters: `IP_ADDRESS` (and `SUBNET`, `IP_ADDRESS_RANGE`, or `TRAFFIC_MATCHING_LIST`), `NETWORK`, `MAC_ADDRESS` (source only), `PORT` (`PORT_NUMBER`, `PORT_NUMBER_RANGE`, or `TRAFFIC_MATCHING_LIST`), `VPN_SERVER`.
     - Existing rules holding `domainFilter`, `regionFilter`, `applicationFilter`, `applicationCategoryFilter`, `siteToSiteVpnTunnelFilter`, `ipv6IidFilter`, or ICMP `typenameFilter` are refused on edit with `UNIFI_RULE_UNSUPPORTED`.
     - Traffic matching lists: `PORTS` (`PORT_NUMBER`, `PORT_NUMBER_RANGE`), `IPV4_ADDRESSES` (`IP_ADDRESS`, `SUBNET`, `IP_ADDRESS_RANGE`), `IPV6_ADDRESSES` (`IP_ADDRESS`, `SUBNET` — no ranges). Scoped IPv6 (`%`), subnets with host bits, duplicates after canonicalization, and no-op edits are refused.
   - **Planned (Go v1, `#48`, v10.6+/v11.1):** adds `IPV6_IID`, `REGION`, `SITE_TO_SITE_VPN_TUNNEL`, `APPLICATION`, `APPLICATION_CATEGORY`, `DOMAIN`, ICMP/ICMPv6 `typenameFilter`, and explicit `null` `timeFilter`.

7. **Unordered vs ordered array comparison on read-back.**
   Controllers may reorder members inside set-like arrays without changing semantics. Read-back normalizes order only for `items`, `connectionStateFilter`, `networkIds`, `macAddresses`, `vpnServerIds`, and `repeatOnDays` (plus IP/CIDR/MAC spelling). Ordering arrays (`beforeSystemDefined`, `afterSystemDefined`) require **exact** position-for-position equality.

8. **Redirect refusal and 1 MiB response cap.**
   All `3xx` redirects are refused (`UNIFI_UPSTREAM_UNAVAILABLE`) so `X-API-Key` is never forwarded to another host or downgraded. Responses larger than `1,048,576` bytes raise `UNIFI_RESPONSE_INVALID`.

9. **Field-shape inconsistencies tolerated on inspection.**
   - `metadata.configurable` falls back to `metadata.isConfigurable`.
   - Device `features` may arrive as either a `string[]` list or a `{feature: boolean}` map; inspection normalizes both to a sorted `string[]`.
   - Self-signed leaf pinning (`UNIFI_NETWORK_PINNED_CERT_FILE`) sets `check_hostname = False` against the single pinned leaf certificate to support controllers whose default certificate lacks an IP SAN.
