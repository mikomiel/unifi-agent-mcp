# Operational Runbooks

Day-2 rotation, recovery, and triage procedures for `unifi-agent-mcp` and `unifi-firewall-executor` v1 (Go static binaries; see [deployment.md](deployment.md) and [architecture.md](architecture.md)).

All paths, hostnames (`controller.example.test`, `broker.example.test`), and IP addresses (`198.51.100.*`, `203.0.113.*`) below are synthetic placeholders. Substitute your host's configured values.

---

## 1. Rotate the Controller Leaf Certificate Pin (`UNIFI_NETWORK_PINNED_CERT_FILE`)

> **Important constraint:** Both `unifi-agent-mcp` and `unifi-firewall-executor` require **exactly one** unexpired `-----BEGIN CERTIFICATE-----` block in `UNIFI_NETWORK_PINNED_CERT_FILE`. Putting both old and new leaf certificates in the same file causes startup failure (exit code `2`) with `UNIFI_TLS_FAILED`.

Because UniFi serves one active leaf certificate at a time, plan a short, controlled swap window (typically < 10 seconds of failed polls, zero dropped requests because approved broker requests remain queued for their `90` s pickup window):

### Pre-flight

1. Export the new leaf certificate PEM from the controller **after** generating/installing it (or stage it from your CA, or fetch it interactively with `sudo unifi-agent-mcp pin-cert --url https://controller.example.test --out /etc/unifi-agent-mcp/controller-cert.pem.new`) and save it beside the current pin as `/etc/unifi-agent-mcp/controller-cert.pem.new` (`root:root 0644`).
2. Verify it contains **one** certificate block and inspect its validity dates and SHA-256 fingerprint:

   ```sh
   grep -c 'BEGIN CERTIFICATE' /etc/unifi-agent-mcp/controller-cert.pem.new   # must print 1
   openssl x509 -in /etc/unifi-agent-mcp/controller-cert.pem.new -noout -subject -dates -fingerprint -sha256
   ```

3. Back up the current pin for instant rollback:

   ```sh
   sudo cp -p /etc/unifi-agent-mcp/controller-cert.pem /etc/unifi-agent-mcp/controller-cert.pem.prev
   ```

4. Ensure no broker requests are actively executing (`unifi_firewall_request_status`, `unifi_firewall_list_requests` if supported by your broker, or recent `unifi.executor.outcome` journal entries).

### Switchover

1. Activate the new certificate on the UniFi controller (`controller.example.test`).
2. Verify the live served certificate matches the staged file's fingerprint:

   ```sh
   openssl s_client -connect controller.example.test:443 -servername controller.example.test </dev/null 2>/dev/null \
     | openssl x509 -noout -fingerprint -sha256
   ```

3. Atomically replace the pin and restart both services:

   ```sh
   sudo mv /etc/unifi-agent-mcp/controller-cert.pem.new /etc/unifi-agent-mcp/controller-cert.pem
   sudo systemctl restart unifi-firewall-mcp.service unifi-firewall-executor.service
   ```

4. Verify `GET /health` returns `200`, run `unifi_config_map` (and optionally `doctor --json` for each service via `sudo systemd-run --wait --pipe --collect` using the unit's own environment and credentials, per [deployment.md](deployment.md#step-7-smoke-test-and-canary-verification)), and check executor logs show no `UNIFI_TLS_FAILED`:

   ```sh
   curl -fsS http://127.0.0.1:8958/health
   sudo journalctl -u unifi-firewall-executor.service -n 20 --no-pager
   ```

5. Remove `/etc/unifi-agent-mcp/controller-cert.pem.prev` only after verification succeeds.

### Rollback

```sh
sudo cp -p /etc/unifi-agent-mcp/controller-cert.pem.prev /etc/unifi-agent-mcp/controller-cert.pem
sudo systemctl restart unifi-firewall-mcp.service unifi-firewall-executor.service
```

*(Rollback also requires reverting the controller certificate if it was already swapped.)*

*Tip:* If your controller uses a certificate signed by a trusted internal/public CA with a valid DNS/IP SAN, omit `UNIFI_NETWORK_PINNED_CERT_FILE` altogether to use the system trust store for zero-downtime leaf renewals.

---

## 2. Rotate Viewer and Site-Admin Write API Keys

Remember: **never** set both `UNIFI_NETWORK_API_KEY` and `UNIFI_NETWORK_API_KEY_FILE` (or `UNIFI_NETWORK_WRITE_KEY` and `UNIFI_NETWORK_WRITE_KEY_FILE`) at the same time — startup fails with exit code `2`.

### Rotate Viewer Key (`viewer.key`, `unifi-firewall-mcp`)

1. On the UniFi controller, create a **new** read-only Viewer API key (keep the old key active during cutover).
2. Back up and atomically write the new single-line key (keep mode `0600 root:root` when using `systemd` `LoadCredential=`, or `0640 root:unifi-firewall-mcp` when read directly via `EnvironmentFile=`):

   ```sh
   sudo cp -p /etc/unifi-agent-mcp/viewer.key /etc/unifi-agent-mcp/viewer.key.prev
   sudo install -o root -g root -m 0600 /path/to/new-viewer.key /etc/unifi-agent-mcp/viewer.key.new
   sudo mv /etc/unifi-agent-mcp/viewer.key.new /etc/unifi-agent-mcp/viewer.key
   ```

3. Restart `unifi-firewall-mcp.service` (re-reads `LoadCredential=`).
4. Verify inspection succeeds (`unifi_config_map`) with zero `UNIFI_AUTH_FAILED` errors.
5. Revoke the **old** Viewer API key on the controller and delete `viewer.key.prev`.

### Rotate Site-Admin Write Key (`write.key`, `unifi-firewall-executor`)

1. Confirm no approved requests are mid-flight.
2. Create a **new** API key on the dedicated Site-Admin account (keep the old key active temporarily).
3. Stage and atomically replace `/etc/unifi-agent-mcp/write.key` (`0600 root:root` for `LoadCredential=`, or `0640 root:unifi-firewall-executor` for direct `*_FILE`), saving `write.key.prev`.
4. Restart `unifi-firewall-executor.service` and confirm it reports `active (running)` with no `UNIFI_EXECUTOR_CONFIG` or `UNIFI_AUTH_FAILED` errors.
5. Run one small canary (create disabled test rule → approve → verify `UNIFI_VERIFIED` → delete test rule → verify `UNIFI_VERIFIED`).
6. Revoke the **old** write API key on the controller and remove `write.key.prev`.

### Rollback (Either Key)

Restore `*.prev` over the active key file and restart only the affected service before revoking the old key on the controller.

---

## 3. Rotate Broker mTLS Client Cert/Key and Ed25519 Signing Key

### mTLS Client Certificates (`mcp-client.{crt,key}` and `executor-client.{crt,key}`)

1. Issue new client certificates signed by the broker's client CA with the **same** registered identity CNs (`unifi-firewall-mcp` and `unifi-firewall-executor`) — requester and executor identities must remain strictly distinct.
2. Rotate one service at a time so you isolate any failure:
   - Back up existing `*.crt`/`*.key` to `*.prev`.
   - Install new files with matching ownership/mode:
     - `mcp-client.crt` / `mcp-client.key`: `root:unifi-firewall-mcp 0640`
     - `executor-client.crt` / `executor-client.key`: `root:unifi-firewall-executor 0640`
   - Restart the affected service (`unifi-firewall-mcp.service` or `unifi-firewall-executor.service`).
3. Verify:
   - For MCP: call `unifi_firewall_request_status` on a known UUID (confirm no `UNIFI_BROKER_CONFIG`, `UNIFI_BROKER_REFUSED`, or `UNIFI_BROKER_UNAVAILABLE`).
   - For executor: check `journalctl -u unifi-firewall-executor.service` shows clean poll passes (`unifi.executor.broker` `state: "reachable"`) without `UNIFI_BROKER_REFUSED` / `UNIFI_BROKER_UNAVAILABLE`.
4. If rotating the broker server CA (`UNIFI_BROKER_CA_FILE`), bundle **both** old and new CA certificates in `/etc/unifi-agent-mcp/broker-ca.pem` (`0644`) before swapping the broker's server cert, then prune the old CA after all clients restart.

### Ed25519 Signing Public Key (`UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE`)

> **Important constraint:** `unifi-firewall-executor` loads a single OpenSSH Ed25519 public key from `UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE` (must begin with `ssh-ed25519`).

1. Drain/finish any approved requests signed by the old broker key (grants expire within `<= 90` s).
2. Stop `unifi-firewall-executor.service` temporarily during the key cutover so it does not claim grants signed with a mismatched key.
3. Rotate the signing private key on `privilege-broker` and verify broker readiness.
4. Back up `/etc/unifi-agent-mcp/broker-signing.pub` to `.prev`, install the new single-line `ssh-ed25519 ...` public key (`root:root 0644`), and double-check:

   ```sh
   head -n 1 /etc/unifi-agent-mcp/broker-signing.pub | cut -d' ' -f1   # must print ssh-ed25519
   ```

5. Start `unifi-firewall-executor.service` and confirm no `UNIFI_GRANT_REFUSED` or `UNIFI_EXECUTOR_CONFIG` appears.
6. Run a create-disabled + delete canary to confirm end-to-end grant verification.

### Rollback

Restore `*.prev` files (and broker signing key if swapped) and restart the affected service.

---

## 4. Executor Recovery After `uncertain` (`UNIFI_READBACK_UNVERIFIED`) or One-Shot Exit Code `1`

> **NEVER blindly re-submit a request that returned `uncertain` / `UNIFI_READBACK_UNVERIFIED`.**
> A lost HTTP response, controller timeout, or temporary read-back failure can follow a write that **already succeeded** on the controller. Blindly replaying a `create` creates duplicate rules; replaying an `update` or `reorder` can collide with partial state.

### One-Shot Exit Codes (`#56`) and Structured Error Logs

When `unifi-firewall-executor` runs **without** `UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS`:

- Exit `0`: queue empty, or every request finished `succeeded` or `refused` with no errors.
- Exit `1`: broker unreachable, per-request error (`claim`/`grant`/`recovery`/`report`), or any request finished `failed` or `uncertain` in `execute` or `reconcile`. Remaining items in the bounded queue are still drained before exit.
- Exit `2`: startup configuration error (`<CODE>: <SETTING_NAME>: <reason>` on `stderr`).

On any broker or per-request failure, `unifi-firewall-executor` emits a single-line JSON `unifi.executor.error` record on `stderr` with `level: "error"`, `code`, optional `http_status`, and optional `request_id`.

### Step 1: Gather Evidence (Read-Only)

1. Check the broker status via `unifi_firewall_request_status(request_id)` — record `status`, `execution_state`, `result.state`, `result.code`, and `observed_policy_id` / `observed_list_id`.
2. Inspect the executor's non-secret structured JSON logs:

   ```sh
   sudo journalctl -u unifi-firewall-executor.service | grep -E 'unifi\.executor\.(outcome|error|broker)' | grep '<request-id>'
   ```

   Note `level`, `phase` (`execute` vs `reconcile`), `operation`, and whether an `observed_policy_id` or `observed_list_id` was recorded. For broker-level failures without a `request_id`, drop the final `grep`.

### Step 2: Inspect Live Controller State (Read-Only)

- **Policy `create` / `update` / `delete`:** call `unifi_firewall_policies(source_zone_id=..., destination_zone_id=...)` and check both the policy fields and `site.ordering`.
  - Pay special attention to `reportFlowEnabled` (controller defaults omitted/cleared values to `true`) and whether the controller appended any unexpected field.
  - For a `create` whose write response was lost (`observed_policy_id` is `null`), search the zone pair by `name` + `description` + selectors to confirm whether the disabled rule was created.
- **Policy `reorder`:** compare `site.ordering.beforeSystemDefined` and `afterSystemDefined` against the proposed order.
- **Traffic matching list `traffic_list_*`:** call `unifi_traffic_matching_lists(site_id=...)` and match by `observed_list_id` or `name` + `type` + `items`.

### Step 3: Decide Action

| Observed Live State | Action |
| --- | --- |
| Desired change **is** already present and correct | Record the confirmed ID/state in your ticket/notes. **Do not** resubmit. Clean up duplicates only if one actually exists. |
| Desired change is **not** present (verified via live read) | Investigate the root cause (controller HTTP error, timeout, transient outage, `reportFlowEnabled` mismatch) before issuing a **fresh** proposal from current live state. |
| Rule/list was created **twice** or left partially wrong | Keep the intended disabled rule or submit a single fresh `delete`/`update` approval request against the exact unwanted UUID. |
| Reorder left unexpected sequence | Stop other zone-pair changes, inspect all rules, and submit one fresh `reorder` request from the exact live order. |

Note that `unifi-firewall-executor`'s automatic reconciliation loop (fed by `recover_ids`) **never** sends a second write; it only calls read-back to resolve consumed claims.

### Partial `policy_batch` Recovery (`UNIFI_BATCH_PARTIAL_UNCERTAIN`)

When a `policy_batch` halts mid-batch (write error, timeout, read-back mismatch, grant expiry before a later step or `after_order`, or panic), the executor **never retries** the failing step and **never rolls back** earlier verified steps.

1. Read `result.batch` from `unifi_firewall_request_status(request_id)` (or the `unifi.executor.outcome` / `unifi.direct.outcome` journal line). Note:
   - `created_policy_ids`, `updated_policy_ids`, and `deleted_policy_ids` list **only** `status: "verified"` policy UUIDs.
   - `failed_step_index` identifies the first unverified step (`null` when only `after_order` failed or halted after all steps verified).
   - Every `steps[i]` entry shows `"verified"`, `"uncertain"`, or `"not_attempted"`. An uncertain `create` with a lost response reports `policy_id: null`.
2. Inspect the target zone pair read-only with `unifi_firewall_policies(source_zone_id=..., destination_zone_id=...)` (checking both policies and `site.ordering`).
3. For any `"uncertain"` step:
   - `create` (`policy_id: null`): check the zone pair for a newly added disabled rule matching the approved `name`, `description`, and selectors.
   - `update`: compare live rule fields against the approved `after` body (remember `reportFlowEnabled` defaults to `true` when omitted/cleared).
   - `delete`: confirm whether the rule UUID still exists and appears in `site.ordering`.
   - `reorder_status: "uncertain"`: compare live `site.ordering` against the approved `after_order` (replacing verified `ref:` placeholders with their assigned UUIDs).
4. **Never re-submit the original full batch.** Build one fresh, minimal proposal containing only the remaining unapplied steps (or a single `reorder` / cleanup `delete` request) from the current live state and ordering.
5. Note on automatic `recover_ids` reconciliation: if the batch contains zero `create` steps, `Reconcile` can resolve it to `succeeded` / `UNIFI_VERIFIED` read-only when all `update`/`delete` steps and ordering match. If the batch contains any `create` step, `Reconcile` keeps every `create` step `"uncertain"` with `policy_id: null` (never guessing controller-assigned UUIDs) and requires manual live inspection above.

### Post-POST Broker Unknown Outcome (`UNIFI_BROKER_UNAVAILABLE` / `UNIFI_BROKER_INVALID`)

A connection drop, timeout, HTTP `5xx`, or invalid response returned from `POST /v1/unifi/requests` may follow a request that `privilege-broker` **already queued**. Never retry the `*_request` call blindly, or you may submit a duplicate pending approval request.

1. Call `unifi_firewall_list_requests(status="pending")` (when supported by the broker) or inspect pending requests directly in the broker UI.
2. If the proposal is already pending, wait for or act on that request ID instead of submitting another one.
3. Submit a fresh proposal only after confirming no matching request was queued and diagnosing the broker transport or response error (including any HTTP status code reported in the error message).

---

## 5. Diagnosing `UNIFI_POLICY_CHANGED` and `UNIFI_SCAN_INCOMPLETE`

### `UNIFI_POLICY_CHANGED`

**Meaning:** Zero writes were sent. Between preview and pre-write re-check, one of the following changed on the controller:

- The target rule body drifted from the approved snapshot.
- The target rule's zone pair changed.
- The zone pair's user-defined ordering (`beforeSystemDefined` / `afterSystemDefined`) changed.
- The target traffic matching list drifted from the approved snapshot.

**Common causes:**

1. **Concurrent `create` requests in the same zone pair.** Even two unrelated creates change `ordering`, so the second executor pass sees a different `order` snapshot and refuses.
2. An operator edited, enabled, disabled, or reordered a rule in the UniFi Web UI while the approval was pending.
3. Another automation touched the same zone pair or traffic matching list.

**Recovery:**

1. Re-read live state (`unifi_firewall_policies` with both zone IDs).
2. Confirm no earlier pending/approved requests for the same zone pair are still queued.
3. Build and submit **one** fresh proposal from the current snapshot, wait for it to reach a terminal state (`succeeded` / `refused` / `uncertain`), and only then submit the next change in that zone pair.

### `UNIFI_SCAN_INCOMPLETE`

**Meaning:** Zero writes were sent. A traffic-matching-list `update` or `delete` could not prove it inspected **every** firewall policy of the site (`internal/policy/traffic_list.go`).

**Common causes (check which detail followed the colon):**

- Underlying API error (`UNIFI_UPSTREAM_UNAVAILABLE`, `UNIFI_RATE_LIMITED`, `UNIFI_AUTH_FAILED`, `UNIFI_RESPONSE_INVALID`).
- `totalCount` missing, non-integer, negative, `> 2,000`, or changed mid-scan (a policy was created or deleted while paging).
- A page returned a malformed policy without a string `id`.
- A policy `id` appeared on two different pages (controller pagination drift during concurrent edits).
- Fetched count did not equal `totalCount`.

**Recovery:**

1. Pause concurrent policy edits/creates in that site.
2. Check controller health and rate limits (see Runbook 6 below).
3. If the site genuinely holds `> 2,000` firewall policies, the scan cannot complete under the current `2,000`-item bound; perform the change carefully in the UniFi Web UI or prune obsolete rules first.
4. Otherwise, wait for the transient condition to clear and resubmit the request so a fresh, complete scan runs.

---

## 6. Rate-Limit Triage, Mode 3 Audit Review & Safe Rollback

### Identifying Which Layer Returned HTTP `429`

| Error Code | Source | Default Limits |
| --- | --- | --- |
| `UNIFI_RATE_LIMITED` | **UniFi Controller** (`UNIFI_NETWORK_URL`) returned HTTP `429` | Controller-defined per API key / endpoint |
| `UNIFI_BROKER_RATE_LIMITED` | **`privilege-broker`** (`UNIFI_BROKER_URL`) returned HTTP `429` (no response body read or echoed) | `60/min` on request/status/recovery/claim/result routes; `120/min` on `GET /v1/unifi/work`; **max `10` undecided requests** per mTLS identity |

### Triage Steps

1. **Controller `UNIFI_RATE_LIMITED`:**
   - Stop rapid MCP inspection loops and avoid polling `unifi_trace_endpoint` (it reads sites, networks, devices, zones, clients, policies, traffic lists, ACL rules, and top client details).
   - If the executor is polling aggressively, raise `UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS` (up to `60` s) in `unifi-firewall-executor.service` and restart.
   - Wait for the controller's rate-limit window to reset before retrying a single `unifi_config_map` call.
2. **Broker `UNIFI_BROKER_RATE_LIMITED`:**
   - Check how many pending requests are waiting for operator approval (`status: "pending"`). Once an identity holds `10` undecided requests, new `POST /v1/unifi/requests` calls return HTTP `429` until approvals, denials, or `300` s expiries clear slots.
   - Ensure only one `unifi-firewall-executor` instance polls with the same executor mTLS identity.
   - Check `UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS` is `>= 1` (recommended `5`–`15` s; `120/min` allows at most 2 work polls/second).

### Mode 3 Direct Audit Review (`unifi.direct.outcome`)

If an operator temporarily enables Mode 3 (`--unsafe-direct-writes` + `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK`), review every direct mutation attempt in `stderr` logs:

```sh
sudo journalctl -u unifi-agent-mcp.service | grep 'unifi.direct.outcome'
```

Each JSON record reports `timestamp`, `level` (`info` / `warning` / `error`), `operation`, `state` (`succeeded` / `refused` / `uncertain`), `code`, `unscoped`, sanitized `reason` (when valid), and optional `target_id` / `observed_policy_id` / `observed_list_id`. Treat any `state: "uncertain"` record with the same read-only live-state inspection steps as Runbook 4 — do not blindly retry the `*_direct` call.

### Safe Rollback Procedures

| Change Type | Preferred Rollback | Emergency Fallback |
| --- | --- | --- |
| Newly created rule (`enabled: false`) | Submit `unifi_firewall_delete_request` for `observed_policy_id` + passkey approval. | Delete directly in UniFi Web UI via local console. |
| Updated rule causing unexpected traffic impact | Submit `unifi_firewall_update_request` restoring the previous `before` fields recorded in the broker approval/history (or disable with `enabled: false`). | Disable/revert rule in UniFi Web UI via local console. |
| Reordered zone pair | Submit `unifi_firewall_reorder_request` restoring the previous `order` (`beforeSystemDefined` / `afterSystemDefined`). | Drag-restore rule order in UniFi Web UI. |
| Updated traffic matching list | Submit `unifi_traffic_list_update_request` restoring the previous `before` `{name, type, items}`. | Edit list in UniFi Web UI. |
| Deleted rule or list / systemic corruption | Restore the pre-change controller backup exported during deployment (see [deployment.md](deployment.md#step-2-provision-controller-credentials-and-tls-pin)). | N/A |
| Compromise of requester host | Immediately stop/disable `unifi-firewall-mcp.service`, revoke the Viewer key on the controller, and revoke the requester mTLS cert on `privilege-broker`. The write key stays isolated on the executor. | Stop `unifi-firewall-executor.service` as well if blast radius is unclear. |
