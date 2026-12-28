---
name: unifi-network
description: Inspect UniFi Network sites, clients, devices, traffic matching lists, and firewall policies safely, and propose operator-approved firewall changes without causing policy drift or blind retries. Use when diagnosing UniFi connectivity, Wi-Fi, VPN, DNS, switch ACL, traffic-list, or firewall issues, or when preparing UniFi firewall change requests.
---

# UniFi Network Operations Skill

Operate UniFi Network through `unifi-agent-mcp` (Go v1) with read-first diagnostics, least privilege, and sequential, verifiable firewall changes.

## Security Modes (Know Which Mode You Are In)

| Mode | Write Capability | What You Should Do |
| --- | --- | --- |
| **Mode 1: Read-Only** (default) | None — 11 curated inspection tools (`unifi_config_map`, `unifi_active_clients`, `unifi_firewall_policies`, `unifi_trace_endpoint`, `unifi_traffic_matching_lists`, `unifi_device_health`, `unifi_wan_vpn_status`, `unifi_wifi_and_dns`, `unifi_audit_firewall`, `unifi_acl_rules`, `unifi_audit_gateway`), or 18 with optional Gateway OS SSH | Diagnose and present recommended changes as exact proposals for the operator to apply manually. |
| **Mode 2: Passkey 2FA via `privilege-broker`** (recommended) | 21 tools total (`11` read + `10` broker-backed: `unifi_firewall_{create,update,delete,reorder,batch}_request`, `unifi_traffic_list_{create,update,delete}_request`, `unifi_firewall_request_status`, `unifi_firewall_list_requests`; `28` with SSH; read token = `11` / `18`) → operator passkey approval → `unifi-firewall-executor` | Submit scoped proposals, hand the operator a clear summary + `approval_url`, and track status via `unifi_firewall_request_status`. Note: `unifi_firewall_batch_request` and `unifi_firewall_list_requests` require `privilege-broker 0.12.0+` (`unifi_firewall_list_requests` fails closed with `UNIFI_BROKER_UNSUPPORTED` on older brokers). |
| **Mode 3: Unsafe Direct** (opt-in, not recommended for production/homelab) | 19 tools total (`11` read + `8` `*_direct` tools: `unifi_firewall_{create,update,delete,reorder,batch}_direct`, `unifi_traffic_list_{create,update,delete}_direct`; `26` with SSH) via `--unsafe-direct-writes` + `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK` (optional `--unsafe-direct-unscoped`) with structured `unifi.direct.outcome` audit logging | Treat every mutation as high risk; still inspect first, start created rules disabled, and verify post-write read-back. |

**Hard-blocked in every mode:** `SYSTEM_DEFINED` rules, default-index (`2147483647`) rules, VLAN/network deletion, firewall zone deletion, device unadoption, and Wi-Fi passphrase/PSK disclosure.

## Diagnostic Decision Tree

Start read-only. Never propose a change before checking live state and checking `partial` / `truncated` / `unavailable_relations` in the `unifi-read.v1` envelope.

1. **Single endpoint connectivity ("why can't host X reach Y?"):**
   - Call `unifi_trace_endpoint(identifier)` with the client's IP, MAC, ID, or hostname.
   - Check `attachment.device_name`, `network` (note `match: "inferred_by_ip_subnet"`), `zone`, and `policy_references`.
   - If policy order matters, call `unifi_firewall_policies(source_zone_id=..., destination_zone_id=...)` to inspect `site.ordering`.
2. **Site topology, VLANs, switch ports, or AP/gateway uplinks:**
   - Call `unifi_config_map()`.
   - For device health and PoE port telemetry, call `unifi_device_health(site_id=..., state=...)`, which returns uptime (`uptime_seconds`), CPU/memory utilization (`cpu_utilization_pct`, `memory_utilization_pct`), load averages (`load_average_1m`, `load_average_5m`, `load_average_15m`), heartbeat (`last_heartbeat_at`), uplink tx/rx rates (`uplink_tx_rate_bps`, `uplink_rx_rate_bps`), and PoE port state (`poe_enabled`, `poe_state`, `poe_power_watts`).
3. **Active client discovery / IP or subnet lookup:**
   - Call `unifi_active_clients(query=..., network_id=..., offset=0, limit=100)`.
   - Remember `limit` must be `1`–`200`; check `truncated` before assuming results are complete.
4. **Firewall rules & rule-evaluation order:**
   - Call `unifi_firewall_policies(enabled=..., source_zone_id=..., destination_zone_id=...)`.
   - Always pass **both** `source_zone_id` and `destination_zone_id` when evaluating precedence so `site.ordering` (`beforeSystemDefined` / `afterSystemDefined`) is returned.
   - For static rule-hygiene audits, call `unifi_audit_firewall(site_id=...)`, which emits 7 finding codes:
     - `high`: `BROAD_ALLOW_RULE`, `DANGLING_TRAFFIC_LIST_REF`
     - `warning`: `ALLOW_WITHOUT_LOGGING`, `DUPLICATE_POLICY_NAME`
     - `info`: `DISABLED_POLICY`, `UNSUPPORTED_WRITE_PROFILE`, `UNREFERENCED_TRAFFIC_LIST`
   - For a full five-category gateway posture and health audit (`firewall_hygiene`, `segmentation_logging`, `wifi_dns`, `physical_devices`, `wan_vpn`), call `unifi_audit_gateway(site_id=...)`, which combines all 7 firewall codes (`ALLOW_WITHOUT_LOGGING` under `segmentation_logging`) plus 7 gateway codes:
     - `high`: `DEVICE_OFFLINE`, `WEAK_WIFI_SECURITY`, `WAN_DEGRADED`
     - `warning`: `SHADOWED_POLICY`, `HIGH_DEVICE_LOAD`, `DEGRADED_LINK_SPEED`, `GUEST_WIFI_NO_ISOLATION`
5. **Traffic matching lists (port/IP groups shared across rules):**
   - Call `unifi_traffic_matching_lists(site_id=..., list_type=..., include_references=...)` for direct list inspection and reverse policy reference counts (`referencing_policies`, `reference_count`).
   - Watch for `truncated: true` on lists with `> 200` items.
6. **Wi-Fi / SSID-to-VLAN / DNS issues:**
   - Call `unifi_wifi_and_dns(site_id=...)` (secret-free: no PSKs or RADIUS secrets; returns Wi-Fi broadcasts, DNS policies, and RADIUS profile metadata).
7. **WAN failover or VPN tunnel issues:**
   - Call `unifi_wan_vpn_status(site_id=...)` (secret-free; returns WANs, VPN servers, and site-to-site VPN tunnels).
8. **Switch ACLs:**
   - Call `unifi_acl_rules(site_id=..., enabled=...)` for read-only, secret-free inspection of switch ACL rules (and check `acl_references` in `unifi_trace_endpoint` or `site.totals.acl_rules` in `unifi_audit_firewall()`).
   - Switch ACL edits are outside the shipped toolset; ask the operator to modify individual ACL rules in the UniFi Web UI.
9. **Checking pending/completed approval requests:**
   - Call `unifi_firewall_request_status(request_id)` for a known UUID.
   - For listing in-flight requests across the queue, use `unifi_firewall_list_requests` (requires `privilege-broker 0.12.0+`; fails closed with `UNIFI_BROKER_UNSUPPORTED` on older brokers).
10. **Optional Gateway OS SSH runtime checks (only when registered):**
    - When `UNIFI_GATEWAY_SSH_*` is configured (strict `known_hosts` pinning, zero runtime TOFU), 7 zero-argument read-only tools return `unifi-gateway-os.v1` envelopes: `unifi_device_info`, `unifi_uptime`, `unifi_memory_storage`, `unifi_network_interfaces`, `unifi_routes`, `unifi_wireguard_tunnels`, and `unifi_key_processes`.
    - Cross-check live WireGuard peers, routes, load, and storage against controller API findings; note `truncated: true` if output hit `8,192` bytes.

If `partial: true` or `truncated: true` is returned, **state explicitly** which `unavailable_relations` or bounds limited your conclusion.

## Built-in MCP Prompts

`unifi-agent-mcp` registers 9 read-first prompts in Modes 1 and 3 (`10` in Mode 2 with `recover-uncertain-request`):

- Existing core workflows: `audit-firewall`, `trace-client`, `device-health-check`, `plan-firewall-change`, plus `recover-uncertain-request` (Mode 2 only).
- Gateway audit workflows: `audit-gateway`, `audit-vpn-isolation`, `audit-wifi-and-physical`, `audit-iot-segmentation`, `plan-mode2-migration`.

## Safe Firewall Change Workflow

For a coordinated single-zone-pair change (`1`–`20` `create`/`update`/`delete` steps plus optional `after_order`, within `32 KiB` canonical JSON), prefer **`unifi_firewall_batch_request`** (or **`unifi_firewall_batch_direct`** in Mode 3) so one passkey approval binds the whole batch: `create` steps still start with `enabled: false`, use `ref:`-prefixed `client_ref` placeholders when referenced in `after_order`, and redundant ordering writes are skipped (`skipped_already_matched`). For simple single-step changes or enabling a rule after creation, follow this four-step sequence:

1. **Inspect** — Call `unifi_config_map()` and `unifi_firewall_policies(source_zone_id=..., destination_zone_id=...)` to verify exact zone UUIDs, existing rules, `site.ordering`, and any traffic matching list UUIDs.
2. **Create disabled** — Call `unifi_firewall_create_request` (or `unifi_firewall_create_direct` in Mode 3). Created rules **always start with `enabled: false`**. Wait for operator approval (Mode 2) and verify `succeeded` / `UNIFI_VERIFIED` with `observed_policy_id`.
3. **Reorder** — If position matters, re-read `site.ordering` (now including the new UUID), then call `unifi_firewall_reorder_request` (or `unifi_firewall_reorder_direct` in Mode 3) with the **complete** permutation of `beforeSystemDefined` and `afterSystemDefined`. Do not move any protected policy. Wait for `succeeded` / `UNIFI_VERIFIED`.
4. **Enable** — Call `unifi_firewall_update_request` (or `unifi_firewall_update_direct` in Mode 3) setting `{"enabled": true}` on the verified `observed_policy_id`. Wait for `succeeded` / `UNIFI_VERIFIED`.

### Key Controller Gotchas to Respect

- **`reportFlowEnabled`:** UniFi defaults omitted or cleared `reportFlowEnabled` to `true`. Set `"reportFlowEnabled": false` explicitly when disabling flow reporting.
- **No-op edits & type changes:** Edits and list updates must actually change canonical state. Traffic matching list `type` (`PORTS`, `IPV4_ADDRESSES`, `IPV6_ADDRESSES`) cannot change, and `IPV6_ADDRESSES` does not accept `IP_ADDRESS_RANGE`.
- **32 KiB proposal bound:** Large traffic matching list updates carry both `before` and `after` in canonical JSON; keep proposals under `32,768` bytes.
- **Extended v10.6+/v11.1+ selectors (Go v1):** Policy validation supports `IPV6_IID`, `REGION`, `SITE_TO_SITE_VPN_TUNNEL`, `APPLICATION`, `APPLICATION_CATEGORY`, `DOMAIN`, ICMP/ICMPv6 `typenameFilter`, and nullable `timeFilter` on schedules. Check `UNSUPPORTED_WRITE_PROFILE` findings from `unifi_audit_firewall()` when interoperating with older legacy write profiles.

## Sequential Zone-Pair Discipline

**NEVER submit concurrent `create`, `update`, `delete`, or `reorder` requests in the same zone pair.**

The UniFi Integration API has no `ETag` or conditional write. Every policy proposal captures the zone pair's exact `beforeSystemDefined` and `afterSystemDefined` arrays at preview time, and `unifi-firewall-executor` refuses to write if `order` changed before execution. Submitting two `create` requests back-to-back guarantees the second one fails post-approval with `UNIFI_POLICY_CHANGED` as soon as the first one lands.

**Rule:** One in-flight change per zone pair at a time. Wait until `unifi_firewall_request_status` reports a terminal outcome (`succeeded`, `refused`, or `uncertain`) before preparing the next proposal in that zone pair.

## Recovery Rules

### On `UNIFI_POLICY_CHANGED`

1. Nothing was written.
2. Re-read live state (`unifi_firewall_policies` with both zone IDs, or the traffic matching list).
3. Verify no other request for the same zone pair or list is still pending/approved.
4. Submit **one** fresh proposal built from the current snapshot.

### On `UNIFI_READBACK_UNVERIFIED` (`state: "uncertain"`)

1. **NEVER blindly re-submit the request.** The write may already have succeeded on the controller.
2. Record `request_id`, `operation`, and `observed_policy_id` / `observed_list_id` (if present).
3. Inspect live controller state read-only (`unifi_firewall_policies` with both zone IDs; for a lost `create`, search by `name`, `description`, and selectors).
4. If the change **is** already present and matches intent, treat it as applied and do not resubmit. If it is genuinely absent, report the finding and ask the operator before submitting a fresh proposal.

### On `UNIFI_BATCH_PARTIAL_UNCERTAIN` (`state: "uncertain"`)

1. **Zero automatic retry or rollback occurred.** Never re-submit the original full batch.
2. Read `result.batch` from `unifi_firewall_request_status(request_id)` (full ID lists and `steps` live on the single-request status route, not the compact list summary): `created_policy_ids`, `updated_policy_ids`, and `deleted_policy_ids` contain verified-only UUIDs, while `steps[i].status` marks `"verified"`, `"uncertain"`, or `"not_attempted"`.
3. Inspect live controller state read-only (`unifi_firewall_policies` with both zone IDs; for an uncertain `create` with `policy_id: null`, search by `name`, `description`, and selectors).
4. Submit **one** fresh minimal follow-up proposal covering only the remaining unapplied steps (or a single `reorder`/cleanup `delete`) built from the live snapshot.

### On `UNIFI_SCAN_INCOMPLETE` or `UNIFI_TRAFFIC_LIST_REFERENCED`

- `UNIFI_SCAN_INCOMPLETE`: Nothing was written; a policy page failed, drifted, or exceeded `2,000` rules during the site-wide reference scan. Pause concurrent edits and retry after the controller stabilizes.
- `UNIFI_TRAFFIC_LIST_REFERENCED`: Nothing was written; a rule still references the list (cannot delete while referenced, and cannot update while used by a `SYSTEM_DEFINED`, sentinel-index `2147483647`, protected, or out-of-scope policy without a matching `traffic_list_exceptions` entry).

### On Rate Limits (`UNIFI_RATE_LIMITED` / `UNIFI_BROKER_RATE_LIMITED`)

- Back off immediately; avoid repeated `unifi_trace_endpoint` calls.
- Broker HTTP `429` surfaces as `UNIFI_BROKER_RATE_LIMITED` (with no response-body leakage). Check for pending requests waiting on approval (max `10` undecided requests per requester identity).

## Presenting Passkey Approval Links to Operators

When a `*_request` tool returns `{request_id, status: "pending", approval_url}`, never write only a bare URL. Give the operator a compact, scannable approval card:

```text
Approval required: <operation> (<target summary>)
- Site / Zone pair: <site name/UUID> | <source zone> -> <destination zone>
- Policy / List ID: <UUID or "new (starts disabled)">
- Key change: <action, protocol, src/dst, ports, enabled/reportFlowEnabled, list diff, or policy_batch step counts and whether after_order is included>
- Reason: <exact reason sent>
- Request ID: <request_id>
- Approve (passkey): <approval_url>
- Window: 5 min to decide; after approval the executor has 90s to pick up and apply.
```

After giving the link:
- Remind the operator that **no controller change has happened yet**.
- Do not submit another change in the same zone pair until this `request_id` finishes.
- Once the operator confirms approval, check `unifi_firewall_request_status(request_id)` and report both `status` (approval) and `execution_state` / `result` (`UNIFI_VERIFIED`, `refused`, or `uncertain`) separately.

## Related Documentation

- [README.md](../../README.md) — installation, configuration, and tool summary.
- [docs/architecture.md](../../docs/architecture.md) — trust boundaries, diagrams, `unifi-read.v1`, bounds, and error codes.
- [docs/unifi-api-reference.md](../../docs/unifi-api-reference.md) — endpoint mapping, degradation rules, and controller quirks.
- [docs/runbooks.md](../../docs/runbooks.md) — rotation, `uncertain` recovery, drift, and rate-limit runbooks.
- [docs/deployment.md](../../docs/deployment.md) — split-privilege `systemd` deployment guide.
