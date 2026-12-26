## Why

In `unifi-agent-mcp` v1.0.1 (`9470ea3389a3c81ee23385bb7cf00a6450984a83`), every firewall mutation executes as a standalone proposal bound to a single `order` snapshot. Applying a coordinated change — for example creating two disabled rules, updating an existing rule, and placing them into an exact evaluation order within one zone pair — requires multiple sequential passkey approvals. Each earlier write changes the zone pair's live ordering, which causes subsequent pre-approved proposals to fail `Controller.Recheck` with `UNIFI_POLICY_CHANGED`.

Adding a typed, single-zone-pair `policy_batch` operation lets operators review and approve a cohesive multi-step firewall change in one WebAuthn passkey ceremony bound to one Ed25519 grant digest, eliminating inter-step `UNIFI_POLICY_CHANGED` races while keeping pre-flight validation, per-step read-back verification, and no-blind-retry recovery intact. [Issue #50](https://github.com/mikomiel/unifi-agent-mcp/issues/50)

## What Changes

- **New `policy_batch` operation across Mode 2 and opt-in Mode 3:** Add `unifi_firewall_batch_request` (Mode 2, bringing approval mode from 18 to 19 tools) and `unifi_firewall_batch_direct` (opt-in Mode 3, bringing direct mode from 16 to 17 tools). Both target one directed `{site_id, source_zone, destination_zone}` zone pair, carry `1..20` ordered steps (`create` with `enabled: false` and optional `client_ref`, `update`, `delete`) plus an optional final `after_order` referencing surviving policy UUIDs and `client_ref` placeholders, and remain capped at `32,768` bytes of canonical JSON.
- **Capability negotiation and fail-closed gating:** Extend `X-UniFi-Executor-Capabilities` from `policy,reorder,traffic_list` to `policy,reorder,traffic_list,policy_batch`. Older brokers and older executors that do not understand or advertise `policy_batch` fail closed and never dispatch or claim a batch proposal.
- **Pre-flight validation, sequential execution, and non-retryable uncertainty:** Validate the full batch schema, scope, hard blocks, traffic-matching-list references, live `before_order`, and every `update`/`delete` policy's live `before` snapshot before dispatching the first controller write. Execute steps sequentially with per-step read-back verification and never auto-retry or auto-rollback once the first write is dispatched. Record structured per-step results and transition mid-batch failures, timeouts, grant expiry, or panics to `uncertain` (`UNIFI_BATCH_PARTIAL_UNCERTAIN` or `UNIFI_READBACK_UNVERIFIED`) for read-only reconciliation.
- **Paired `privilege-broker` contract:** Require a paired [privilege-broker](https://github.com/mikomiel/privilege-broker) release that validates the typed `policy_batch` schema, renders every step diff and the `after_order` preview on a single approval page, signs one `unifi-firewall-approval.v1` Ed25519 grant (`<= 90s`) binding the whole canonical batch digest, gates work/claim/recovery on the `policy_batch` capability token, and stores/returns bounded `result.batch` outcome fields.
- **Mode 3 direct-write parity:** Run `unifi_firewall_batch_direct` through the same preview, pre-flight re-check, sequential read-back, no-retry, and panic-recovery engine, emitting a structured non-secret `unifi.direct.outcome` JSON audit record on `stderr` (including `batch` details).

## Capabilities

### New Capabilities

- `firewall-policy-batch`: single-zone-pair multi-step firewall policy batch proposal, capability negotiation, single-grant passkey approval contract, sequential execution with per-step read-back, partial-failure uncertainty reporting, read-only reconciliation, and Mode 3 direct-write parity.

### Modified Capabilities

None. Existing single-operation capabilities (`policy`, `reorder`, `traffic_list`) and their wire contracts remain unchanged.

## Trust Boundaries & Affected Components

| Component | Trust Boundary Change |
| --- | --- |
| `unifi-agent-mcp` (Mode 2: `unifi-firewall-mcp`) | Builds validated `policy_batch` previews using only the Viewer API key and submits them via requester mTLS. Gains no write credentials and still cannot mutate the controller. |
| `privilege-broker` (paired provider) | Accepts typed `policy_batch` proposals, enforces `targets` (and `allow_reorder` when `after_order` is non-null), renders all steps plus the ordering preview in one passkey ceremony, and signs one Ed25519 grant (`<= 90s`) over the SHA-256 of the entire canonical batch. Gates `policy_batch` queue delivery, claims, and recovery on `X-UniFi-Executor-Capabilities` containing `policy_batch`. |
| `unifi-firewall-executor` (Mode 2) | Holds the sole Site Admin write key and widens its single-grant blast radius from one controller write to up to `20` policy writes plus `1` ordering write within one approved zone pair. Mitigated by full pre-flight drift checks before step `0`, grant expiry checks before each write step, per-step read-back, hard blocks, and immediate halt without replay on error. |
| `unifi-agent-mcp` (Mode 3: `--unsafe-direct-writes`) | Exposes `unifi_firewall_batch_direct` (`destructiveHint: true`) under the existing double opt-in and hard blocks, emitting `unifi.direct.outcome` with per-step applied IDs and panic recovery. |

### Atomicity Boundary

The UniFi Network Integration API provides no multi-resource transaction or atomic rollback endpoint. `policy_batch` is therefore **atomic at the approval, grant-digest, and pre-flight validation boundary** (one ceremony, one grant, all live snapshots verified before step `0`). It is **not** a controller-level ACID transaction: once the first write is dispatched, partial application is possible on mid-batch error, timeout, or crash and is surfaced explicitly as `uncertain` without blind retries or automatic rollback.

## Explicit Non-Goals

- **No cross-site or cross-zone-pair batches:** Every step and `after_order` MUST belong to the single directed `{site_id, source_zone, destination_zone}` target.
- **No traffic-matching-list steps inside `policy_batch`:** Existing `traffic_list_*` operations remain separate because list changes require full-site reference scans across all zone pairs.
- **No weakening of hard blocks:** `SYSTEM_DEFINED` rules, default-index (`2147483647`) rules, and `protected_policy_ids` remain hard-blocked from mutation, deletion, and unauthorized reordering in every mode, including `--unsafe-direct-unscoped`.
- **No `enabled: true` on `create` steps:** Every newly created policy in a batch MUST start disabled (`enabled: false`). Enabling a policy requires a separate `update` approval after creation (or an existing policy `update`).
- **No duplicate `policy_id` edits within one batch:** Each existing policy UUID may appear in at most one `update` or `delete` step.
- **No automatic retries or compensating rollback:** Once the first controller write is dispatched, the executor never retries a write or attempts automated undo writes.
- **No broker-side per-step checkpoint persistence in Phase 2:** Recovery remains strictly read-only from the broker's original proposal; created rules whose UUIDs were never returned cannot be auto-matched during reconciliation.
- **No device, PoE, VLAN, zone, or credential mutations:** Those remain out of scope for `policy_batch` and hard-blocked where specified in `SECURITY.md`.
