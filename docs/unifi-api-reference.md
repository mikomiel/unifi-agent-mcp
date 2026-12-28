# UniFi Network Integration API Reference

This document maps UniFi Agent MCP v1 (Go) tools to official UniFi Network Integration API v1 endpoints, documents minimum-version degradation rules, and records controller API quirks verified against the Go codebase.

For security modes, bounds, and error codes, see [architecture.md](architecture.md). For Ubiquiti's official documentation, consult **UniFi Network → Integrations** on your controller or [Getting Started with the Official UniFi API](https://help.ui.com/hc/en-us/articles/30076656117655-Getting-Started-with-the-Official-UniFi-API).

## Base URL, Auth & Transport Rules

- **Base URL:** `UNIFI_NETWORK_URL` (for example `https://controller.example.test/proxy/network/integration`), HTTPS only, no embedded username, query string, or fragment.
- **Authentication:** `X-API-Key: <key>` header (Viewer key for inspection, Site Admin key only in `unifi-firewall-executor` or opt-in Mode 3).
- **Path guard:** every request path must start with `/v1/` and contain no `..`, `\`, `?`, `#`, or encoded traversal (`%2e`, `%2f`, `%5c`); anything else fails locally with `UNIFI_API_UNSUPPORTED`.
- **No proxies, no redirects:** HTTP proxies are disabled (`Proxy: nil`) and redirects return `UNIFI_UPSTREAM_UNAVAILABLE` so credentials stay on the single configured origin.
- **Connection pooling & concurrency:** one persistent `http.Transport` (TLS 1.2+, `MaxIdleConnsPerHost: 8`, HTTP/2 attempted) with bounded concurrent per-item detail fetches (max `4`).
- **Leaf certificate pinning:** when `UNIFI_NETWORK_PINNED_CERT_FILE` is set, exactly one unexpired PEM leaf `CERTIFICATE` block is accepted and matched by exact DER bytes.
- **Response size cap:** `1 MiB` (`1,048,576` bytes) per HTTP response; larger responses fail with `UNIFI_RESPONSE_INVALID`.
- **Timeout:** `UNIFI_NETWORK_TIMEOUT_SECONDS` (`1`–`60` s, default `10` s).
- **Empty `DELETE` body:** handled safely as `{}` (UniFi returns HTTP `200`/`204` with empty body on delete).

## Tool-to-Endpoint Mapping

### Read-Only Diagnostic Tools (11 tools, all modes)

All 11 diagnostic tools return the [`unifi-read.v1`](architecture.md#unifi-readv1-response-envelope) envelope with strict secret-free allowlists and declare MCP `ToolAnnotations`: `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true`.

| MCP Tool | Controller Integration API v1 Endpoints (`GET`) | Notes |
| --- | --- | --- |
| `unifi_config_map` | `/v1/info`<br>`/v1/sites`<br>`/v1/sites/{siteId}/networks` *(optional)*<br>`/v1/sites/{siteId}/networks/{networkId}` *(optional per-item, concurrent)*<br>`/v1/sites/{siteId}/firewall/zones` *(optional)*<br>`/v1/sites/{siteId}/devices` *(optional)*<br>`/v1/sites/{siteId}/devices/{deviceId}` *(optional per-item, concurrent)* | Maps sites, networks (with derived `ipv4_subnet`), zones, devices, uplinks, and switch port states. |
| `unifi_active_clients` | `/v1/info`<br>`/v1/sites`<br>`/v1/sites/{siteId}/networks` *(optional)* + `/{networkId}` *(optional, concurrent)*<br>`/v1/sites/{siteId}/firewall/zones` *(optional)*<br>`/v1/sites/{siteId}/devices` *(optional)*<br>`/v1/sites/{siteId}/clients` | Client-side filter on `query` (`id`, `name`, `mac_address`, `ip_address`) and `network_id`; caller pagination `offset >= 0`, `1 <= limit <= 200` (default `100`). |
| `unifi_firewall_policies` | `/v1/info`<br>`/v1/sites`<br>`/v1/sites/{siteId}/firewall/zones` *(optional)*<br>`/v1/sites/{siteId}/firewall/policies` *(attempts `?filter=` when zone IDs are passed; falls back to unfiltered on HTTP `400`/`404`)*<br>`/v1/sites/{siteId}/traffic-matching-lists` *(optional)*<br>`/v1/sites/{siteId}/firewall/policies/ordering?sourceFirewallZoneId=...&destinationFirewallZoneId=...` *(optional, only when both zone IDs are passed)* | Resolves zone objects and referenced `traffic_matching_lists`; filters locally after any server-side filter; sorts policies by `(index, name)`; attaches `site.ordering` when both zone parameters are provided. |
| `unifi_trace_endpoint` | Single-pass per site: `/v1/info`, `/v1/sites`, plus `networks`, `networks/{networkId}`, `firewall/zones`, `devices`, `clients`, `firewall/policies`, `traffic-matching-lists`, `acl-rules`, and `clients/{clientId}` *(top matches, concurrent)* | Exact ID/MAC/IP matches ranked `0`, exact name `1`, substring `2`. Capped at `20` matched clients (`truncated: true` if exceeded). Enriches matches with `ipv6_addresses`, `last_seen_at`, `hostname`, `manufacturer`, `os_name`, `policy_references`, and `acl_references`. |
| `unifi_traffic_matching_lists` | `/v1/info`<br>`/v1/sites`<br>`/v1/sites/{siteId}/traffic-matching-lists` *(optional)*<br>`/v1/sites/{siteId}/firewall/policies` *(optional, when `include_references` is `true`)* | Optional filters: `site_id` (UUID), `list_type` (`PORTS`, `IPV4_ADDRESSES`, `IPV6_ADDRESSES`), `include_references` (default `true`). Adds `referencing_policies` and `reference_count` when enabled. |
| `unifi_device_health` | `/v1/info`<br>`/v1/sites`<br>`/v1/sites/{siteId}/devices` *(optional)*<br>`/v1/sites/{siteId}/devices/{deviceId}` *(optional, concurrent)*<br>`/v1/sites/{siteId}/devices/{deviceId}/statistics/latest` *(optional, concurrent)* | Optional filters: `site_id` (UUID), `state` (case-insensitive). Exact implemented fields below. |
| `unifi_wan_vpn_status` | `/v1/info`<br>`/v1/sites`<br>`/v1/sites/{siteId}/wans` *(optional)*<br>`/v1/sites/{siteId}/vpn/servers` *(optional)*<br>`/v1/sites/{siteId}/vpn/site-to-site-tunnels` *(optional)* | Optional filter: `site_id` (UUID). Secret-free WAN, VPN server, and site-to-site VPN tunnel summaries. |
| `unifi_wifi_and_dns` | `/v1/info`<br>`/v1/sites`<br>`/v1/sites/{siteId}/wifi/broadcasts` *(optional)*<br>`/v1/sites/{siteId}/dns/policies` *(optional)*<br>`/v1/sites/{siteId}/radius/profiles` *(optional)* | Optional filter: `site_id` (UUID). Secret-free SSID metadata (`id`, `name`, `enabled`, `type`, `security_protocol`, `network_id`, `broadcasting_frequencies`, `hide_name`, `client_isolation`), DNS records, and RADIUS profile metadata (`id`, `name`, `metadata`). Passphrases, PSKs, and RADIUS secrets are excluded. |
| `unifi_audit_firewall` | `/v1/info`<br>`/v1/sites`<br>`/v1/sites/{siteId}/firewall/zones` *(optional)*<br>`/v1/sites/{siteId}/firewall/policies`<br>`/v1/sites/{siteId}/traffic-matching-lists` *(optional)*<br>`/v1/sites/{siteId}/acl-rules` *(optional)* | Optional filter: `site_id` (UUID). Pure read-only static audit returning sorted `findings`, `summary` (`high`, `warning`, `info`, `total`), and per-site totals (`zones`, `policies`, `traffic_matching_lists`, `acl_rules`). |
| `unifi_acl_rules` | `/v1/info`<br>`/v1/sites`<br>`/v1/sites/{siteId}/acl-rules` *(optional)* | Optional filters: `site_id` (UUID), `enabled` (boolean). Returns secret-free allowlisted switch ACL rules (`id`, `name`, `description`, `enabled`, `index`, `type`, `action`, `protocol_filter`, `network_id_filter`, `source_filter`, `destination_filter`, `enforcing_device_filter`, metadata, `truncated` if nested slices exceed `200`) and per-site/total counts. |
| `unifi_audit_gateway` | `/v1/info`<br>`/v1/sites`<br>Single-pass firewall audit inputs (`firewall/zones`, `firewall/policies`, `traffic-matching-lists`, `acl-rules`, plus `firewall/policies/ordering` when checking candidate shadowing)<br>`/v1/sites/{siteId}/devices` + `/{deviceId}` + `/statistics/latest` *(optional)*<br>`/v1/sites/{siteId}/wans` *(optional)*<br>`/v1/sites/{siteId}/wifi/broadcasts` *(optional)* | Optional filter: `site_id` (UUID). Composite read-only audit returning sorted `findings` (each tagged with `category`), `categories` (`{status, high, warning, info}`), `summary`, and `sites` totals (`devices`, `wans`, `wifi_broadcasts`, plus firewall totals). |

#### Exact `unifi_device_health` Fields

`internal/diagnostics/v11.go` returns only the following allowlisted fields (omitted when absent from the controller payload):

- **Device identity & state** (overview merged with `devices/{deviceId}`): `id`, `name`, `model`, `mac_address`, `ip_address`, `state`, `supported`, `firmware_version`, `features` (sorted `string[]`), `uplink_device_id`.
- **Port entries** (`ports[]`): `index`, `state`, `connector`, `speed_mbps`, `max_speed_mbps`, `poe_enabled`, `poe_state`, `poe_power_watts`.
- **Latest statistics** (merged from `devices/{deviceId}/statistics/latest`): `uptime_seconds`, `cpu_utilization_pct`, `memory_utilization_pct`, `load_average_1m`, `load_average_5m`, `load_average_15m`, `last_heartbeat_at`, `uplink_tx_rate_bps`, `uplink_rx_rate_bps`.

*(Fields such as temperature sensors, link-flap counters, uplink error counters, and aggregate PoE budget are not currently implemented.)*

#### Exact `unifi_audit_firewall` Finding Codes

`internal/diagnostics/v11.go` emits these 7 finding codes, sorted by severity (`high`, `warning`, `info`), `code`, `site_id`, `object_id`, and `summary`:

| Code | Severity | Condition |
| --- | --- | --- |
| `BROAD_ALLOW_RULE` | `high` | Enabled `USER_DEFINED` `ALLOW` policy has neither a non-empty source `traffic_filter` nor a non-empty destination `traffic_filter`. |
| `DANGLING_TRAFFIC_LIST_REF` | `high` | Policy references a traffic matching list UUID not present in the site's list inventory (skipped when `traffic_matching_lists` is unavailable or truncated). |
| `ALLOW_WITHOUT_LOGGING` | `warning` | Enabled `USER_DEFINED` `ALLOW` policy across distinct zones has `logging_enabled: false` (same-zone rules are skipped). |
| `DUPLICATE_POLICY_NAME` | `warning` | One finding per policy sharing a trimmed, case-insensitive name with another policy in the same site. |
| `DISABLED_POLICY` | `info` | `USER_DEFINED` policy has `enabled: false`. |
| `UNSUPPORTED_WRITE_PROFILE` | `info` | `USER_DEFINED` policy contains one of the extended selector keys (`domainFilter`, `regionFilter`, `applicationFilter`, `applicationCategoryFilter`, `siteToSiteVpnTunnelFilter`, `ipv6IidFilter`, `typenameFilter`). |
| `UNREFERENCED_TRAFFIC_LIST` | `info` | Traffic matching list is not referenced by any firewall policy (skipped when the policy scan is truncated). |

#### Exact `unifi_audit_gateway` Categories & Finding Codes

`internal/diagnostics/gateway_audit.go` groups findings across 5 categories (`firewall_hygiene`, `segmentation_logging`, `wifi_dns`, `physical_devices`, `wan_vpn`), each reporting `status` (`"pass"`, `"warning"`, or `"high"`), `high`, `warning`, and `info`. It includes all 7 `unifi_audit_firewall` codes (`ALLOW_WITHOUT_LOGGING` mapped to `segmentation_logging`; the other 6 mapped to `firewall_hygiene`) plus these 7 additional codes:

| Code | Severity | Category | Condition |
| --- | --- | --- | --- |
| `SHADOWED_POLICY` | `warning` | `firewall_hygiene` | Enabled `USER_DEFINED` policy (non-sentinel index) is preceded by an earlier enabled catch-all (`ALLOW`/`BLOCK`/`REJECT`) covering its IP/protocol scope in the same zone pair. |
| `DEVICE_OFFLINE` | `high` | `physical_devices` | Device `state` is not `ONLINE`. |
| `HIGH_DEVICE_LOAD` | `warning` | `physical_devices` | Device CPU or memory utilization is `>= 85.0%`. |
| `DEGRADED_LINK_SPEED` | `warning` | `physical_devices` | Port is `UP` below `1000` Mbps while `max_speed_mbps >= 1000`. |
| `WEAK_WIFI_SECURITY` | `high` | `wifi_dns` | Enabled Wi-Fi broadcast uses `OPEN` or `WEP` (excludes `ENHANCED_OPEN` / `OWE`). |
| `GUEST_WIFI_NO_ISOLATION` | `warning` | `wifi_dns` | Enabled guest/hotspot Wi-Fi broadcast has `client_isolation: false`. |
| `WAN_DEGRADED` | `high` | `wan_vpn` | Enabled WAN interface `state` is not `UP`, `CONNECTED`, `ONLINE`, or `ACTIVE`. |

### Optional Gateway OS SSH Tools (7 tools, not Controller API)

When `UNIFI_GATEWAY_SSH_HOST`, `UNIFI_GATEWAY_SSH_KEY_FILE`, and `UNIFI_GATEWAY_SSH_KNOWN_HOSTS_FILE` are configured (plus optional `UNIFI_GATEWAY_SSH_USER` default `root`, `UNIFI_GATEWAY_SSH_PORT` default `22`, `UNIFI_GATEWAY_SSH_TIMEOUT_SECONDS` default `20`), 7 zero-argument read-only tools return `unifi-gateway-os.v1` envelopes (`schema`, `observed_at`, `command_group`, `output`, `truncated`) over hardened OpenSSH (`StrictHostKeyChecking=yes`, zero runtime TOFU, `8,192`-byte truncation, `8,256`-byte refusal, sensitive-material refusal):

| MCP Tool | `command_group` | Fixed Read-Only Command(s) |
| --- | --- | --- |
| `unifi_device_info` | `device_info` | `uname -a`, `cat /etc/os-release` |
| `unifi_uptime` | `uptime` | `uptime`, `cat /proc/loadavg` |
| `unifi_memory_storage` | `memory_storage` | `free -m`, `df -h /`, `df -h /mnt/data 2>/dev/null \|\| true` |
| `unifi_network_interfaces` | `network_interfaces` | `ip -br addr show` |
| `unifi_routes` | `routes` | `ip route show`, `ip -6 route show 2>/dev/null \|\| true`, `ip rule show` |
| `unifi_wireguard_tunnels` | `wireguard_tunnels` | `ip -br addr show type wireguard` |
| `unifi_key_processes` | `key_processes` | Bounded `ps` / `awk` for `dnsmasq\|miniupnpd\|mongod\|ubios-udapi-server` (max 40 lines) |

### Mode 2 Approval, Status & Listing Tools (10 tools)

Preview calls use **only `GET`** against the controller. Writes execute strictly inside `unifi-firewall-executor` after Ed25519 grant verification and drift re-check.

- Proposal tools (`*_request`): `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: false`, `openWorldHint: true`.
- Read tools (`unifi_firewall_request_status`, `unifi_firewall_list_requests`): `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true`.

| MCP Tool | Preview (`GET`, MCP) | Execution Write (Executor) | Post-Write Read-Back (Executor) |
| --- | --- | --- | --- |
| `unifi_firewall_create_request` | `GET .../traffic-matching-lists/{listId}` (for each ref)<br>`GET .../firewall/policies/ordering` | `POST /v1/sites/{siteId}/firewall/policies` (`enabled: false`) | `GET .../firewall/policies/ordering`<br>`GET .../firewall/policies/{id}` |
| `unifi_firewall_update_request` | `GET .../firewall/policies/{id}`<br>`GET .../firewall/policies/ordering`<br>`GET .../traffic-matching-lists/{listId}` (for each ref) | `PUT /v1/sites/{siteId}/firewall/policies/{id}` | `GET .../firewall/policies/ordering`<br>`GET .../firewall/policies/{id}` |
| `unifi_firewall_delete_request` | `GET .../firewall/policies/{id}`<br>`GET .../firewall/policies/ordering` | `DELETE /v1/sites/{siteId}/firewall/policies/{id}` | `GET .../firewall/policies/ordering`<br>`GET .../firewall/policies/{id}` (expects HTTP `404` / `UNIFI_API_UNSUPPORTED`) |
| `unifi_firewall_reorder_request` | `GET .../firewall/policies/ordering` | `PUT /v1/sites/{siteId}/firewall/policies/ordering?sourceFirewallZoneId=...&destinationFirewallZoneId=...` | `GET .../firewall/policies/ordering` (exact array equality) |
| `unifi_firewall_batch_request` | `GET .../firewall/policies/ordering`<br>`GET .../firewall/policies/{id}` (per update/delete step)<br>`GET .../traffic-matching-lists/{listId}` (per ref) | Sequential `POST`/`PUT`/`DELETE` steps plus optional final `PUT .../ordering` (no retry/rollback) | Per-step read-back + final ordering read-back (skips redundant `PUT` via `skipped_already_matched`) |
| `unifi_traffic_list_create_request` | Scope check only | `POST /v1/sites/{siteId}/traffic-matching-lists` | `GET .../traffic-matching-lists/{id}` |
| `unifi_traffic_list_update_request` | `GET .../traffic-matching-lists/{id}`<br>Full paginated `GET .../firewall/policies` scan | `PUT /v1/sites/{siteId}/traffic-matching-lists/{id}` | `GET .../traffic-matching-lists/{id}` |
| `unifi_traffic_list_delete_request` | `GET .../traffic-matching-lists/{id}`<br>Full paginated `GET .../firewall/policies` scan | `DELETE /v1/sites/{siteId}/traffic-matching-lists/{id}` | `GET .../traffic-matching-lists/{id}` (expects HTTP `404` / `UNIFI_API_UNSUPPORTED`) |
| `unifi_firewall_request_status` | Broker `GET /v1/unifi/requests/{id}` only | N/A | N/A |
| `unifi_firewall_list_requests` | Broker `GET /v1/unifi/requests?limit=...&status=...` only | N/A | N/A (requires `privilege-broker 0.12.0+`; fails closed with `UNIFI_BROKER_UNSUPPORTED` on HTTP `404`/`405` from older brokers) |

*(`...` abbreviates `/v1/sites/{siteId}`.)*

### Mode 3 Direct Mutation Tools (8 tools, opt-in only)

When launched with both `--unsafe-direct-writes` and `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK`, the server exposes these 8 tools alongside the 11 diagnostic tools (`19` total; `26` with optional Gateway OS SSH). All 8 declare `ToolAnnotations`: `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true`. Single-operation tools perform the same preview, drift re-check, single write (no replay), and single-pass read-back as Mode 2; `unifi_firewall_batch_direct` runs the shared sequential batch engine with per-step read-back and panic recovery. All 8 emit `unifi.direct.outcome` JSON to `stderr`:

- `unifi_firewall_create_direct`
- `unifi_firewall_update_direct`
- `unifi_firewall_delete_direct`
- `unifi_firewall_reorder_direct`
- `unifi_firewall_batch_direct`
- `unifi_traffic_list_create_direct`
- `unifi_traffic_list_update_direct`
- `unifi_traffic_list_delete_direct`

### Broker Endpoints (Not Controller API)

Do not confuse `privilege-broker` routes (`UNIFI_BROKER_URL`) with UniFi controller routes (`UNIFI_NETWORK_URL`):

| Caller | Method & Path | Notes |
| --- | --- | --- |
| MCP requester | `POST /v1/unifi/requests` | `privilege-broker 0.4.0+` |
| MCP requester | `GET /v1/unifi/requests/{requestId}` | Returns allowlisted status and execution result |
| MCP requester | `GET /v1/unifi/requests` | Bounded summary list (`limit` `1`–`100`, default `20`); `policy_batch` results carry compact counts only (ID lists and `steps` live on `GET /v1/unifi/requests/{requestId}`); requires `privilege-broker 0.12.0+`; fails closed with `UNIFI_BROKER_UNSUPPORTED` on older brokers (`HTTP 404`/`405`) |
| Operator browser | `GET/POST /v1/unifi/requests/{requestId}/approval`, `POST .../denial` | Served by `privilege-broker` |
| Executor | `GET /v1/unifi/work` (with `X-UniFi-Executor-Capabilities`) | Returns up to `20` IDs each for `request_ids` and `recover_ids` |
| Executor | `GET /v1/unifi/requests/{requestId}/recovery` (with capabilities header) | Read-only reconciliation proposal fetch |
| Executor | `POST /v1/unifi/requests/{requestId}/claim` (with capabilities header) | Returns signed grant (`<= 90` s) and proposal |
| Executor | `POST /v1/unifi/requests/{requestId}/result` | Reports `succeeded`, `refused`, or `uncertain` |

## Minimum Controller Versions & Graceful Degradation

Exact endpoint availability depends on the installed UniFi Network application version (check **UniFi Network → Integrations** for your controller's OpenAPI specification).

| Feature Area | Controller Requirement | Behavior When Endpoint Returns HTTP `404` (`UNIFI_API_UNSUPPORTED`) |
| --- | --- | --- |
| Core info, sites, clients, firewall policies | Integration API v1 (UniFi Network 9.0+; zone-based firewall enabled) | Required — surfaces error directly (empty site list raises `UNIFI_RESPONSE_INVALID`). |
| Networks & network details | Integration API v1 | Degrades gracefully: `unavailable_relations` includes `networks` and/or `network_details`; `partial: true`. |
| Devices & device details | Integration API v1 | Degrades gracefully: `unavailable_relations` includes `devices` and/or `device_details`; `partial: true`. |
| Client details & device statistics | Integration API v1 / v11 | Degrades gracefully: `unavailable_relations` includes `client_details` and/or `device_statistics`; `partial: true`. |
| Firewall zones | Zone-based firewall API (UniFi Network 9.0+) | Degrades gracefully: `unavailable_relations` includes `firewall_zones`; `partial: true`. |
| Traffic matching lists | Integration API traffic-matching-lists endpoints | Degrades gracefully on read: `unavailable_relations` includes `traffic_matching_lists`; `partial: true`. List mutation tools fail directly. |
| Policy ordering | Integration API zone-pair ordering endpoint | Degrades gracefully on read: `unavailable_relations` includes `firewall_policy_ordering`; `partial: true` (also set when `orderedFirewallPolicyIds` is malformed). |
| Extended selectors (`IPV6_IID`, `REGION`, `APPLICATION`, etc.) | UniFi Network 10.6+ / 11.1+ | Shipped in Go v1 for both inspection allowlists and typed write/edit validation. |
| Extended diagnostic endpoints (`acl-rules`, `wifi/broadcasts`, `dns/policies`, `wans`, `vpn/servers`, `vpn/site-to-site-tunnels`, `radius/profiles`) | UniFi Network v11 Integration API | Degrades gracefully with `partial: true` and relation name (`acl_rules`, `wifi_broadcasts`, `dns_policies`, `wans`, `vpn_servers`, `site_to_site_vpn_tunnels`, `radius_profiles`) in `unavailable_relations`. |

`site_without_id` is also added to `unavailable_relations` if `/v1/sites` returns a site entry without an `id` string.

## Known UniFi Controller API Quirks

1. **`reportFlowEnabled` defaults to `true` when omitted or cleared.**
   UniFi controllers that support flow reporting set `reportFlowEnabled: true` when the field is omitted on create or cleared on update. Read-back explicitly tolerates `reportFlowEnabled: true` and `description: ""` as controller defaults for omitted optional fields; any other unexpected value fails verification (`UNIFI_READBACK_UNVERIFIED`). To disable flow reporting, pass `"reportFlowEnabled": false` explicitly.

2. **Sentinel default-index `2147483647`.**
   Built-in catch-all/default policies report `index: 2147483647`. Even if a policy carries unexpected metadata, Go v1 hard-blocks mutations against any `2147483647` policy across Modes 1, 2, and 3 (including `--unsafe-direct-unscoped`) and never allows `traffic_list_exceptions` to cover it.

3. **IP-inferred client-to-network matching.**
   The Integration API `/clients` payload does not supply a direct `networkId` foreign key. `unifi_active_clients` and `unifi_trace_endpoint` infer attachment by longest-prefix match against each network's `ipv4_subnet` and `additional_ipv4_subnets`, tagging matched objects with `"match": "inferred_by_ip_subnet"`. Scoped IPv6 addresses containing `%` are skipped during parsing.

4. **Pagination bounds & strict incomplete-scan refusal (`UNIFI_SCAN_INCOMPLETE`).**
   - Shared reads request `limit=200` up to `2,000` items per API family, setting `truncated: true` if `totalCount > 2,000`.
   - Nested selector arrays and inspection views of traffic-matching-list items are capped at `200`; list write bodies allow up to `2,000` items.
   - Traffic-list reference scans (`internal/policy/traffic_list.go`) fail closed with `UNIFI_SCAN_INCOMPLETE` if any page request fails, `totalCount` is missing/non-integer/boolean/`> 2,000`/changes between pages, any policy lacks a string `id`, any policy `id` repeats across pages, or the fetched count does not equal `totalCount`.

5. **No conditional writes / `ETag` on policies or lists.**
   The Integration API provides no `If-Match` / `ETag` header. Both the Mode 2 executor and Mode 3 direct engine defend against drift with a fresh `Recheck` (and full-site reference scan for traffic list updates/deletes) immediately before sending the single write, but a concurrent change made *after* that final read cannot be detected server-side. See [skills/unifi-network/SKILL.md](../skills/unifi-network/SKILL.md#sequential-zone-pair-discipline).

6. **Extended selector support (shipped in Go v1).**
   - Top-level fields: `name`, `description`, `enabled` (forced `false` on create), `loggingEnabled`, `reportFlowEnabled`, `action` (`ALLOW` + `allowReturnTraffic`, `BLOCK`, `REJECT`), `source`, `destination`, `ipProtocolScope` (`IPV4`, `IPV6`, `IPV4_AND_IPV6`; `NAMED_PROTOCOL`, `PRESET` `TCP_UDP`, `PROTOCOL_NUMBER` `0`–`255`), `connectionStateFilter` (`NEW`, `INVALID`, `ESTABLISHED`, `RELATED`), `ipsecFilter` (`MATCH_ENCRYPTED`, `MATCH_NOT_ENCRYPTED`), `schedule` (`EVERY_DAY`, `EVERY_WEEK`, `ONE_TIME_ONLY`, `CUSTOM`, including explicit `null` `timeFilter`).
   - Core traffic filters: `IP_ADDRESS` (and `SUBNET`, `IP_ADDRESS_RANGE`, or `TRAFFIC_MATCHING_LIST`), `NETWORK`, `MAC_ADDRESS` (source only), `PORT` (`PORT_NUMBER`, `PORT_NUMBER_RANGE`, or `TRAFFIC_MATCHING_LIST`), `VPN_SERVER`.
   - Extended UniFi `10.6+`/`11.1+` selectors (shipped in v1): `IPV6_IID`, `REGION`, `SITE_TO_SITE_VPN_TUNNEL`, `APPLICATION`, `APPLICATION_CATEGORY`, `DOMAIN`, and ICMP/ICMPv6 `typenameFilter`.
   - Traffic matching lists: `PORTS` (`PORT_NUMBER`, `PORT_NUMBER_RANGE`), `IPV4_ADDRESSES` (`IP_ADDRESS`, `SUBNET`, `IP_ADDRESS_RANGE`), `IPV6_ADDRESSES` (`IP_ADDRESS`, `SUBNET` — no ranges). Scoped IPv6 (`%`), subnets with host bits, duplicates after canonicalization, and no-op edits are refused.

7. **Unordered vs ordered array comparison on read-back.**
   Controllers may reorder members inside set-like arrays without changing semantics. Read-back normalizes order for `items`, `connectionStateFilter`, `networkIds`, `macAddresses`, `vpnServerIds`, `repeatOnDays`, `regions`, `applicationIds`, `applicationCategoryIds`, `domains`, and `siteToSiteVpnTunnelIds` (plus IP/CIDR/MAC spelling). Ordering arrays (`beforeSystemDefined`, `afterSystemDefined`) require **exact** position-for-position equality.

8. **Redirect refusal and 1 MiB response cap.**
   All `3xx` redirects are refused (`UNIFI_UPSTREAM_UNAVAILABLE`) so `X-API-Key` is never forwarded to another host or downgraded. Responses larger than `1,048,576` bytes fail with `UNIFI_RESPONSE_INVALID`.

9. **Field-shape inconsistencies tolerated on inspection.**
   - `metadata.configurable` falls back to `metadata.isConfigurable`.
   - Device `features` may arrive as either a `string[]` list or a `{feature: boolean}` map; inspection normalizes both to a sorted `string[]`.
   - Self-signed leaf pinning (`UNIFI_NETWORK_PINNED_CERT_FILE`) verifies exact DER bytes and validity window (`NotBefore`..`NotAfter`) against the single pinned leaf certificate, supporting controllers whose default certificate lacks an IP SAN.
