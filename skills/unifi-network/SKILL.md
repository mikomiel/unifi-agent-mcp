---
name: unifi-network
description: Inspect UniFi Network sites, clients, devices, traffic matching lists, and firewall policies safely, and propose operator-approved firewall changes without causing policy drift or blind retries. Use when diagnosing UniFi connectivity, Wi-Fi, VPN, DNS, switch ACL, traffic-list, or firewall issues, or when preparing UniFi firewall change requests.
---

# UniFi Network Operations Skill

Operate UniFi Network through `unifi-agent-mcp` with read-first diagnostics, least privilege, and sequential, verifiable firewall changes.

> **Shipped vs Planned:** Tools marked *(planned Go v1)* are tracked for the upcoming Go v1 release (`#46` / `#47` / `#48`) and are **not** available in Python `v0.5.1`. If a planned tool is absent from the session tool list, fall back to the listed v0.5.1 tool.

## Security Modes (Know Which Mode You Are In)

| Mode | Write Capability | What You Should Do |
| --- | --- | --- |
| **Mode 1: Read-Only** (default, v0.5.1) | None (only inspection tools visible) | Diagnose and present recommended changes as exact proposals for the operator to apply manually. |
| **Mode 2: Passkey 2FA via `privilege-broker`** (recommended, v0.5.1) | Typed `*_request` tools → operator passkey approval → `unifi-firewall-executor` | Submit scoped proposals, hand the operator a clear summary + `approval_url`, and track status via `unifi_firewall_request_status`. |
| **Mode 3: Unsafe Direct / YOLO** *(planned Go v1, `#47`)* | Direct writes (double opt-in, not recommended) | Treat every mutation as high risk; still follow inspect → create disabled → reorder → enable, and verify post-write read-back. |

**Hard-blocked in every mode:** `SYSTEM_DEFINED` rules, default-index (`2147483647`) rules, VLAN/network deletion, firewall zone deletion, device unadoption, and Wi-Fi passphrase/PSK disclosure.

## Diagnostic Decision Tree

Start read-only. Never propose a change before checking live state and checking `partial` / `truncated` / `unavailable_relations` in the `unifi-read.v1` envelope.

1. **Single endpoint connectivity ("why can't host X reach Y?"):**
   - Call `unifi_trace_endpoint(identifier)` with the client's IP, MAC, ID, or hostname.
   - Check `attachment.device_name`, `network` (note `match: "inferred_by_ip_subnet"`), `zone`, and `policy_references`.
   - If policy order matters, call `unifi_firewall_policies(source_zone_id=..., destination_zone_id=...)` to inspect `site.ordering`.
2. **Site topology, VLANs, switch ports, or AP/gateway uplinks:**
   - Call `unifi_config_map()`.
   - For deep load/PoE/temp/link-flap telemetry: call `unifi_device_health` *(planned Go v1)*; on v0.5.1, inspect `devices[].state` and `devices[].ports[]` from `unifi_config_map()`.
3. **Active client discovery / IP or subnet lookup:**
   - Call `unifi_active_clients(query=..., network_id=..., offset=0, limit=100)`.
   - Remember `limit` must be `1`–`200`; check `truncated` before assuming results are complete.
4. **Firewall rules & rule-evaluation order:**
   - Call `unifi_firewall_policies(enabled=..., source_zone_id=..., destination_zone_id=...)`.
   - Always pass **both** `source_zone_id` and `destination_zone_id` when evaluating precedence so `site.ordering` (`beforeSystemDefined` / `afterSystemDefined`) is returned.
   - For rule-hygiene audits (shadowed/over-broad rules, flow-reporting gaps): call `unifi_audit_firewall` *(planned Go v1)*; on v0.5.1, review sorted `policies` and `report_flow_enabled`.
5. **Traffic matching lists (port/IP groups shared across rules):**
   - Call `unifi_traffic_matching_lists` *(planned Go v1)*; on v0.5.1, read `site.traffic_matching_lists` from `unifi_firewall_policies()`.
   - Watch for `truncated: true` on lists with `> 200` items.
6. **Wi-Fi / SSID-to-VLAN / DNS issues:**
   - Call `unifi_wifi_and_dns` *(planned Go v1)* (secret-free: no PSKs or RADIUS secrets).
   - On v0.5.1, check `networks` and `devices` via `unifi_config_map()` and note any Wi-Fi/DNS data unavailable via v0.5.1 APIs.
7. **WAN failover or VPN tunnel issues:**
   - Call `unifi_wan_vpn_status` *(planned Go v1)* (secret-free).
   - On v0.5.1, inspect gateway devices via `unifi_config_map()` and VPN-referencing rules via `unifi_firewall_policies()`.
8. **Switch ACLs:**
   - Check switch ACL references in `unifi_trace_endpoint` / `unifi_audit_firewall` *(planned Go v1)*. On v0.5.1, note switch ACL endpoints are outside the shipped toolset and ask the operator to verify ACLs in the UniFi Web UI.
9. **Checking pending/completed approval requests:**
   - Call `unifi_firewall_request_status(request_id)` for a known UUID.
   - For listing in-flight requests across the queue, use `unifi_firewall_list_requests` *(planned Go v1; returns `UNIFI_BROKER_UNSUPPORTED` on older brokers)*.

If `partial: true` or `truncated: true` is returned, **state explicitly** which `unavailable_relations` or bounds limited your conclusion.

## Safe Firewall Change Workflow

Always follow this four-step sequence for a new rule:

1. **Inspect** — Call `unifi_config_map()` and `unifi_firewall_policies(source_zone_id=..., destination_zone_id=...)` to verify exact zone UUIDs, existing rules, `site.ordering`, and any traffic matching list UUIDs.
2. **Create disabled** — Call `unifi_firewall_create_request`. Created rules **always start with `enabled: false`**. Wait for operator approval and verify `succeeded` / `UNIFI_VERIFIED` with `observed_policy_id`.
3. **Reorder** — If position matters, re-read `site.ordering` (now including the new UUID), then call `unifi_firewall_reorder_request` with the **complete** permutation of `beforeSystemDefined` and `afterSystemDefined`. Do not move any protected policy. Wait for `succeeded` / `UNIFI_VERIFIED`.
4. **Enable** — Call `unifi_firewall_update_request` setting `{"enabled": true}` on the verified `observed_policy_id`. Wait for `succeeded` / `UNIFI_VERIFIED`.

### Key Controller Gotchas to Respect

- **`reportFlowEnabled`:** UniFi defaults omitted or cleared `reportFlowEnabled` to `true`. Set `"reportFlowEnabled": false` explicitly when disabling flow reporting.
- **No-op edits & type changes:** Edits and list updates must actually change canonical state. Traffic matching list `type` (`PORTS`, `IPV4_ADDRESSES`, `IPV6_ADDRESSES`) cannot change, and `IPV6_ADDRESSES` does not accept `IP_ADDRESS_RANGE`.
- **32 KiB proposal bound:** Large traffic matching list updates carry both `before` and `after` in canonical JSON; keep proposals under `32,768` bytes.
- **Closed selector subset (v0.5.1):** Do not try to edit rules holding domain, region, application, site-to-site VPN tunnel, IPv6 IID, or ICMP type filters (refused with `UNIFI_RULE_UNSUPPORTED` in v0.5.1).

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

### On `UNIFI_SCAN_INCOMPLETE` or `UNIFI_TRAFFIC_LIST_REFERENCED`

- `UNIFI_SCAN_INCOMPLETE`: Nothing was written; a policy page failed, drifted, or exceeded `2,000` rules during the site-wide reference scan. Pause concurrent edits and retry after the controller stabilizes.
- `UNIFI_TRAFFIC_LIST_REFERENCED`: Nothing was written; a rule still references the list (cannot delete while referenced, and cannot update while used by a `SYSTEM_DEFINED`, sentinel-index `2147483647`, protected, or out-of-scope policy without a matching `traffic_list_exceptions` entry).

### On Rate Limits (`UNIFI_RATE_LIMITED` / Broker HTTP `429`)

- Back off immediately; avoid repeated `unifi_trace_endpoint` calls.
- In v0.5.1, broker HTTP `429` surfaces as `UNIFI_BROKER_UNAVAILABLE` (planned `UNIFI_BROKER_RATE_LIMITED` in Go v1). Check for pending requests waiting on approval (max `10` undecided requests per requester identity).

## Presenting Passkey Approval Links to Operators

When a `*_request` tool returns `{request_id, status: "pending", approval_url}`, never write only a bare URL. Give the operator a compact, scannable approval card:

```text
Approval required: <operation> (<target summary>)
- Site / Zone pair: <site name/UUID> | <source zone> -> <destination zone>
- Policy / List ID: <UUID or "new (starts disabled)">
- Key change: <action, protocol, src/dst, ports, enabled/reportFlowEnabled, or list diff>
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
