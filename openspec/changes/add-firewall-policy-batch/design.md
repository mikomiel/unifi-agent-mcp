## Context

`unifi-agent-mcp` v1.0.1 (`9470ea3389a3c81ee23385bb7cf00a6450984a83`) already shares one validation, drift-check, single-write, and read-back engine (`internal/firewall/controller.go`) between Mode 2 (`internal/firewall/executor.go`) and opt-in Mode 3 (`internal/firewall/direct.go`). Single-operation proposals (`create`, `update`, `delete`, `reorder`, `traffic_list_*`) are parsed strictly in `internal/policy/proposal.go`, canonicalized identically to Python in `internal/policy/canonical.go`, bounded to `32,768` bytes in `internal/broker/client.go`, and authorized by `unifi-firewall-approval.v1` Ed25519 grants (`<= 90s`) in `internal/broker/grant.go`.

This design extends those existing owners with one new operation (`policy_batch`) rather than introducing a parallel submission, grant, or execution path. All examples below use synthetic RFC/documentation identifiers (`a1000000-...`, `a2000000-...`, `a4000000-...`, `a5000000-...`, `198.51.100.10`, `2001:db8::10`, `controller.example.test`, `broker.example.test`).

## Wire & Protocol Contract

### 1. Operation Name & Capability Negotiation

- Proposal operation constant: `policy.OpPolicyBatch = "policy_batch"`.
- Executor capability header sent on `GET /v1/unifi/work`, `POST /v1/unifi/requests/{id}/claim`, and `GET /v1/unifi/requests/{id}/recovery`:

  ```text
  X-UniFi-Executor-Capabilities: policy,reorder,traffic_list,policy_batch
  ```

- **Fail-closed gating:**
  - `privilege-broker` parses comma-separated, whitespace-trimmed tokens from `X-UniFi-Executor-Capabilities` (omitted header defaults to `policy`). It includes a `policy_batch` request in `work.request_ids` or `work.recover_ids`, and permits `claim` or `recovery`, **only** when the caller advertises the exact token `policy_batch`.
  - Older brokers that do not implement `policy_batch` reject `POST /v1/unifi/requests` for `operation: "policy_batch"` with HTTP `400`, `404`, `405`, or `422`. `internal/broker/client.go` maps HTTP `400`/`404`/`422` to `UNIFI_BROKER_REFUSED` (and should treat HTTP `405` on `Submit` as `UNIFI_BROKER_UNSUPPORTED` rather than an ambiguous `UNIFI_BROKER_UNAVAILABLE`), performing zero controller writes.
  - Older executors advertising `policy,reorder,traffic_list` never receive, claim, or recover `policy_batch` requests from a `policy_batch`-capable broker.

### 2. Canonical Proposal Schema (`operation: "policy_batch"`)

Exact top-level keys (unknown keys and missing keys are rejected without echoing values):

| Field | Type | Constraints |
| --- | --- | --- |
| `operation` | `string` | Must equal `"policy_batch"`. |
| `target` | `object` | Exact keys `{site_id, source_zone, destination_zone}`, each a strict lowercase hyphenated UUID. |
| `before_order` | `object` | Exact keys `{beforeSystemDefined, afterSystemDefined}` of unique UUID arrays (`0..2000` each). |
| `steps` | `array` | Length `1..20`. Ordered step objects (variants below). |
| `after_order` | `object \| null` | Required key. Either `null` or `{beforeSystemDefined, afterSystemDefined}` containing surviving policy UUIDs and `client_ref` placeholders (`0..2000` each, unique). |
| `reason` | `string` | Trimmed UTF-8 string, `1..500` Unicode code points. |

Canonical JSON size bound: `len(policy.CanonicalJSON(proposal)) <= 32768` bytes (`broker.MaxProposalBytes`). Proposals exceeding `32,768` bytes fail locally with `UNIFI_INPUT_INVALID` and at the broker with HTTP `413` (`UNIFI_BROKER_REFUSED`).

#### Step Variants (exact keys per `op`, reject unknown keys)

| `op` | Exact Keys | Validation Rules |
| --- | --- | --- |
| `"create"` | `op`, `client_ref`, `after` | `client_ref` is `null` or matches `^ref:[a-z0-9][a-z0-9_-]{0,59}$` (syntactically disjoint from UUIDs). Non-null `client_ref` values MUST be unique across the batch. `after` MUST pass `policy.CanonicalPolicy`, omit `id`/`index`/`metadata`, have `enabled: false`, and have `source.zoneId` / `destination.zoneId` equal to `target`. |
| `"update"` | `op`, `policy_id`, `before`, `after` | `policy_id` is a strict lowercase UUID present in `before_order` and unique across all `update`/`delete` steps. `before` is the full controller policy object snapshot captured at preview time. `after` passes `policy.CanonicalPolicy`, differs from `supportedBody(before)` (no-op refused), and keeps `source.zoneId` / `destination.zoneId` equal to `target`. |
| `"delete"` | `op`, `policy_id`, `before`, `after` | `policy_id` is a strict lowercase UUID present in `before_order` and unique across all `update`/`delete` steps. `before` is the full controller policy object snapshot captured at preview time. `after` MUST be `null`. |

#### `after_order` Invariants

When `after_order` is non-null:

- Every entry in `beforeSystemDefined` and `afterSystemDefined` MUST be either a canonical lowercase UUID or a `client_ref` matching `^ref:[a-z0-9][a-z0-9_-]{0,59}$`.
- No identifier (UUID or `client_ref`) may appear more than once across both arrays.
- Every `create` step in `steps` MUST have a non-null `client_ref` when `after_order` is non-null, so every created rule is uniquely named in `after_order`.
- The combined set of identifiers in `after_order` MUST equal `(before_order IDs - deleted policy_ids) ∪ (created client_refs)`.
- If `steps` contains zero `create` steps, `after_order` MUST differ from `before_order` with deleted IDs removed (rejects a pure no-op reorder).
- When `steps` contains one or more `create` steps, `after_order` is always permitted even if the controller happens to insert the new rule(s) into those exact positions (the executor skips the redundant `PUT` and records `reorder_status: "skipped_already_matched"`).

#### Example Canonical Proposal (synthetic)

```json
{
  "after_order": {
    "afterSystemDefined": [],
    "beforeSystemDefined": [
      "ref:allow-web",
      "a4000000-0000-4000-8000-000000000001"
    ]
  },
  "before_order": {
    "afterSystemDefined": [],
    "beforeSystemDefined": [
      "a4000000-0000-4000-8000-000000000001",
      "a4000000-0000-4000-8000-000000000002"
    ]
  },
  "operation": "policy_batch",
  "reason": "Add disabled web allow rule, update rule 1, remove obsolete rule 2",
  "steps": [
    {
      "after": {
        "action": {"type": "ALLOW"},
        "destination": {
          "matchOpposite": false,
          "trafficFilter": {
            "ipAddressFilter": {"items": [{"type": "IP_ADDRESS", "value": "198.51.100.10"}], "matchOpposite": false, "type": "IP_ADDRESSES"},
            "type": "IP_ADDRESS"
          },
          "zoneId": "a2000000-0000-4000-8000-000000000002"
        },
        "enabled": false,
        "ipProtocolScope": {"ipVersion": "IPV4"},
        "loggingEnabled": true,
        "name": "Allow synthetic web",
        "source": {"matchOpposite": false, "zoneId": "a2000000-0000-4000-8000-000000000001"}
      },
      "client_ref": "ref:allow-web",
      "op": "create"
    },
    {
      "after": {"...": "canonical updated policy body"},
      "before": {"id": "a4000000-0000-4000-8000-000000000001", "...": "full controller snapshot"},
      "op": "update",
      "policy_id": "a4000000-0000-4000-8000-000000000001"
    },
    {
      "after": null,
      "before": {"id": "a4000000-0000-4000-8000-000000000002", "...": "full controller snapshot"},
      "op": "delete",
      "policy_id": "a4000000-0000-4000-8000-000000000002"
    }
  ],
  "target": {
    "destination_zone": "a2000000-0000-4000-8000-000000000002",
    "site_id": "a1000000-0000-4000-8000-000000000001",
    "source_zone": "a2000000-0000-4000-8000-000000000001"
  }
}
```

### 3. Scope, Hard Blocks, and Protected-Policy Pinning

1. `policy.CheckPolicy(scope, opts, target, "")` runs for the batch `target`.
2. `policy.CheckPolicy(scope, opts, target, step.PolicyID)` runs for every `update` and `delete` step, enforcing `protected_policy_ids` even when `--unsafe-direct-unscoped` is set alongside a `scope.json`.
3. Hard blocks apply unconditionally in every mode (including `--unsafe-direct-unscoped`):
   - Every targeted `update`/`delete` policy MUST have `metadata.origin == "USER_DEFINED"` and `index != 2147483647` (`firewall.DefaultRuleIndex`).
   - Every `create` step MUST keep `enabled: false`.
4. When `after_order != null`:
   - `policy.CheckReorder(scope, opts, target)` runs (requires `allow_reorder: true` unless `--unsafe-direct-unscoped` runs without a `scope.json`).
   - Protected-policy pinning (`policy.CheckBatchReorderPositions(scope, beforeOrder, afterOrder, createdRefs, deletedIDs)`):
     - Every protected policy present in `before_order` MUST remain in the same partition (`beforeSystemDefined` vs `afterSystemDefined`).
     - The relative order among all protected policies MUST stay unchanged.
     - No surviving unprotected policy may move from before a protected policy to after it, or vice versa, within that partition.
     - When `steps` contains zero `create` and zero `delete` steps, every protected policy's absolute index MUST remain identical (matches `CheckReorderPositions`).
     - In scoped mode (`!opts.Unscoped`), no `client_ref` representing a newly created rule may be placed ahead of a protected policy in the same partition (`UNIFI_TARGET_REFUSED`).

### 4. MCP Tool Interfaces

Callers submit ergonomic inputs matching the existing single-operation tools; `Controller.BatchPreview` resolves live `before_order` and `before` snapshots and produces the canonical `*policy.Proposal`.

- **Mode 2 tool:** `unifi_firewall_batch_request` (`proposalAnnotations()`: `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: false`, `openWorldHint: true`).
- **Mode 3 tool:** `unifi_firewall_batch_direct` (`directAnnotations()`: `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true`).

Input schema (identical for both tools):

- `site_id`: required UUID string.
- `source_zone`: required UUID string.
- `destination_zone`: required UUID string.
- `steps`: required array (`minItems: 1`, `maxItems: 20`), each object matching one of:
  - `{"op": "create", "client_ref": "ref:..." (optional), "rule": {...}}`
  - `{"op": "update", "policy_id": "<uuid>", "edit": {...}}`
  - `{"op": "delete", "policy_id": "<uuid>"}`
- `after_order`: optional nullable `{beforeSystemDefined: string[], afterSystemDefined: string[]}`.
- `reason`: required string (`1..500` chars).

Note: `client_ref` is optional in tool input; `Controller.BatchPreview` serializes omitted values as `null` in the canonical proposal map.

### 5. Pre-Flight Validation & Live Drift Check (Zero Writes)

`Controller.RecheckBatch(ctx, p)` executes **every** check below before step `0` is dispatched:

1. Validate proposal structure (`target`, `before_order`, `steps` `1..20`, `after_order` invariants, unique `client_ref`, unique `policy_id` across `update`/`delete`, `len(CanonicalJSON(p.ToMap())) <= 32768`).
2. Run scope checks, `allow_reorder` check (when `after_order != null`), and `CheckBatchReorderPositions`.
3. Fetch live ordering `GET /v1/sites/{site_id}/firewall/policies/ordering?sourceFirewallZoneId=...&destinationFirewallZoneId=...`. If it differs from `p.BeforeOrder`, return `UNIFI_POLICY_CHANGED`.
4. For each `update` and `delete` step:
   - Fetch live policy `GET /v1/sites/{site_id}/firewall/policies/{policy_id}`.
   - Verify `userTarget(site_id, policy_id, current) == p.Target` (checks `USER_DEFINED` and `index != 2147483647`).
   - Verify `canonicalEqual(current, step.Before)`; otherwise return `UNIFI_POLICY_CHANGED`.
   - Verify `policy_id` appears in `p.BeforeOrder`.
   - For `update`, verify `supportedBody(current)` succeeds, `approvedBody` is canonical and differs from `supportedBody(current)`, and `checkReferences(ctx, site_id, step.After)` passes.
5. For each `create` step:
   - Verify `approvedBody` is canonical, has `enabled: false`, matches `p.Target`, and passes `checkReferences(ctx, site_id, step.After)`.
6. For Mode 2 only: immediately after `RecheckBatch` succeeds and before step `0` write, check `now().UTC().Unix() < expiresAt`. If expired, return `refused` / `UNIFI_GRANT_EXPIRED` with zero writes dispatched.

Any failure in steps 1–6 dispatches **zero** controller writes.

### 6. Sequential Apply, Per-Step Read-Back, and Uncertainty Semantics

Maintain `expectedOrder = p.BeforeOrder` and `createdByRef = map[string]string{}`:

1. Set `writeSent = false`.
2. Iterate `i = 0 .. len(p.Steps)-1`:
   - In Mode 2, check `now().UTC().Unix() < expiresAt`. If expired, record steps `i..end` as `not_attempted`, `reorder_status = "not_attempted"` (if `after_order != null`), halt immediately, and classify outcome (step 5 below).
   - Mark `writeSent = true` (and call `unifi.MarkWriteAttempted(ctx)`), set step `i` active for panic recovery.
   - Dispatch exactly one controller write for step `i` (`POST`, `PUT`, or `DELETE`) — **never retry**.
   - On `create`, if response JSON contains valid UUID `id`, capture `observedID`, store `createdByRef[step.ClientRef] = observedID` when `client_ref != ""`, and keep `observedID` on `steps[i].policy_id`.
   - Run single-pass read-back for step `i`:
     - `create`: verify `observedID != ""`, `obsOrder.Without(observedID).Equal(expectedOrder)`, `!obsOrder.Equal(expectedOrder)`, rule exists, `userTarget == p.Target`, and projected write fields match `step.After`. Advance `expectedOrder = obsOrder`.
     - `update`: verify `obsOrder.Equal(expectedOrder)`, rule exists, `userTarget == p.Target`, and projected write fields match `step.After`.
     - `delete`: verify `obsOrder.Equal(expectedOrder.Without(step.PolicyID))` and `GET` returns `UNIFI_API_UNSUPPORTED` (HTTP `404`). Advance `expectedOrder = obsOrder`.
   - If the write errored or read-back failed/mismatched: record `steps[i].status = "uncertain"`, `failed_step_index = i`, mark steps `i+1..end` as `not_attempted`, set `reorder_status = "not_attempted"` (when `after_order != null`), and halt immediately. Do **not** issue further writes or rollbacks.
   - Otherwise record `steps[i].status = "verified"` and append `observedID` to `created_policy_ids`, `updated_policy_ids`, or `deleted_policy_ids` according to `step.Op`.
3. If `p.AfterOrder != null`:
   - Resolve each `client_ref` placeholder in `p.AfterOrder` using `createdByRef` to produce `resolvedOrder`. Verify `ValidateReorder` permutation against `expectedOrder` (allowing equality).
   - If `resolvedOrder.Equal(expectedOrder)`: set `reorder_status = "skipped_already_matched"` (zero redundant `PUT`).
   - Otherwise:
     - In Mode 2, check `now().UTC().Unix() < expiresAt`. If expired, set `reorder_status = "not_attempted"` and halt.
     - Dispatch one `PUT /v1/sites/{site_id}/firewall/policies/ordering` with `resolvedOrder`.
     - Read back `GET .../ordering`: set `reorder_status = "verified"` if `obsOrder.Equal(resolvedOrder)`, else `"uncertain"` (never retry).
4. Else (`p.AfterOrder == null`): set `reorder_status = "none"`.
5. **Outcome & error code selection (deterministic):**

| Condition | `state` | `code` |
| --- | --- | --- |
| Pre-flight refused (`writeSent == false`, no panic) | `"refused"` | Specific error code (`UNIFI_POLICY_CHANGED`, `UNIFI_TARGET_REFUSED`, `UNIFI_INPUT_INVALID`, `UNIFI_RULE_UNSUPPORTED`, `UNIFI_GRANT_EXPIRED`) |
| Panic before `writeSent` | `"refused"` | `UNIFI_UPSTREAM_UNAVAILABLE` |
| `steps_verified == steps_total` and `reorder_status ∈ {"none", "verified", "skipped_already_matched"}` | `"succeeded"` | `UNIFI_VERIFIED` |
| `writeSent == true`, `steps_verified == 0`, `steps_attempted == 1`, and `reorder_status ∈ {"none", "not_attempted"}` | `"uncertain"` | `UNIFI_READBACK_UNVERIFIED` |
| `writeSent == true` and (`steps_verified >= 1` or `reorder_status == "uncertain"` or `reorder_status == "not_attempted"` after all steps verified) | `"uncertain"` | `UNIFI_BATCH_PARTIAL_UNCERTAIN` |

New stable error code in `internal/unifi/errors.go`: `CodeBatchPartialUncertain = "UNIFI_BATCH_PARTIAL_UNCERTAIN"`.

### 7. Bounded Result & Structured Audit Schema

For `policy_batch`, `result` omits `observed_policy_id` and `observed_list_id` (mutually exclusive with single-op results) and carries `batch`:

```json
{
  "state": "uncertain",
  "code": "UNIFI_BATCH_PARTIAL_UNCERTAIN",
  "batch": {
    "created_policy_ids": [
      {"step_index": 0, "client_ref": "ref:allow-web", "policy_id": "a4000000-0000-4000-8000-000000000001"}
    ],
    "updated_policy_ids": [],
    "deleted_policy_ids": [],
    "reorder_status": "not_attempted",
    "steps_total": 3,
    "steps_attempted": 2,
    "steps_verified": 1,
    "failed_step_index": 1,
    "steps": [
      {"index": 0, "op": "create", "client_ref": "ref:allow-web", "policy_id": "a4000000-0000-4000-8000-000000000001", "status": "verified"},
      {"index": 1, "op": "update", "policy_id": "a4000000-0000-4000-8000-000000000002", "status": "uncertain"},
      {"index": 2, "op": "delete", "policy_id": "a4000000-0000-4000-8000-000000000003", "status": "not_attempted"}
    ]
  }
}
```

Rules:

- `created_policy_ids`, `updated_policy_ids`, and `deleted_policy_ids` contain **only** `status == "verified"` policy UUIDs (never `null`, never unverified IDs), so downstream consumers never mistake an uncertain write for a confirmed mutation.
- `steps` holds exact length `steps_total` (`<= 20`). Each entry uses `status` ∈ `{"verified", "uncertain", "not_attempted"}`. For an uncertain `create` whose response was lost before an ID arrived, `steps[i].policy_id` is `null`.
- `reorder_status` ∈ `{"none", "verified", "skipped_already_matched", "uncertain", "not_attempted"}`.
- `failed_step_index` is `0..steps_total-1` when a step failed, or `null` on success or when only the `after_order` phase failed/halted.
- Structured logs on `stderr`:
  - Mode 2 `unifi.executor.outcome`: includes `event`, `level` (`info`/`warning`/`error`), `phase` (`execute`/`reconcile`), `request_id`, `operation: "policy_batch"`, `state`, `code`, and `batch`.
  - Mode 3 `unifi.direct.outcome`: includes `event`, `level`, `timestamp`, `operation: "policy_batch"`, `state`, `code`, `unscoped`, `reason`, and `batch` (omitted if refused before preview). Panic recovery inside `ExecuteBatchDirect` guarantees a `unifi.direct.outcome` line is emitted before re-panicking, with active step/reorder marked `uncertain` and remaining steps marked `not_attempted` when `writeSent == true`.

### 8. Read-Only Recovery / Reconciliation (`Reconcile`)

When a claimed `policy_batch` request enters `recover_ids`:

1. Fetch proposal via `GET /v1/unifi/requests/{id}/recovery` with `X-UniFi-Executor-Capabilities: policy,reorder,traffic_list,policy_batch`.
2. Run scope check; issue **GET calls only** (zero controller writes).
3. If the batch contains zero `create` steps:
   - Check every `update` rule matches `step.After` (projected) and `target`.
   - Check every `delete` rule returns `404` (`UNIFI_API_UNSUPPORTED`).
   - Check live ordering equals resolved `after_order` (when non-null) or `before_order` minus deleted IDs.
   - If all checks pass, report `succeeded` / `UNIFI_VERIFIED` with verified IDs and `reorder_status`.
   - Otherwise, report `uncertain` / `UNIFI_BATCH_PARTIAL_UNCERTAIN` (if any `update`/`delete` already matches approved post-state) or `UNIFI_READBACK_UNVERIFIED` (if none can be confirmed).
4. If the batch contains one or more `create` steps:
   - Because Phase 2 does not persist controller-assigned UUIDs for lost `create` responses, reconciliation cannot prove exact rule identity safely without risking false matches.
   - Still inspect any `update`/`delete` steps read-only to populate operator diagnostics in `steps`, mark every `create` step `status: "uncertain"` with `policy_id: null`, set `reorder_status: "uncertain"` (when `after_order != null`), and report `uncertain` / `UNIFI_READBACK_UNVERIFIED` (or `UNIFI_BATCH_PARTIAL_UNCERTAIN` if any `update`/`delete` step already matches approved post-state).

### 9. Paired `privilege-broker` Contract

1. **Typed proposal schema:** Add `policy_batch` to the broker's proposal union enforcing the exact field keys, `1..20` steps, `client_ref` regex (`^ref:[a-z0-9][a-z0-9_-]{0,59}$`), unique `client_ref`, unique `policy_id` across `update`/`delete`, `enabled: false` on `create`, `before_order` uniqueness, `after_order` permutation invariants, and `<= 32,768` bytes canonical JSON.
2. **Policy admission:** Enforce `target` in `UNIFI_BROKER_POLICY_FILE.targets`, and enforce `allow_reorder: true` whenever `after_order != null`.
3. **Single approval page diff:** Render `target`, `reason`, `steps_total`, canonical SHA-256 `proposal_digest`, every step in sequence (full escaped fields for `create`/`delete`, field-level before/after diff for `update`), and — when `after_order != null` — a side-by-side `before_order` vs `after_order` ordering preview marking deleted UUIDs and highlighting `ref:...` created-rule placeholders. HTML-escape all user-controlled strings (`name`, `description`, `reason`, `client_ref`).
4. **Single Ed25519 grant:** Keep `schema: "unifi-firewall-approval.v1"` and TTL `<= 90s` unchanged; `proposal_digest` is the SHA-256 hex digest of the canonical JSON `policy_batch` proposal, binding every step and ordering snapshot under one passkey ceremony.
5. **Capability gating:** Serve, allow claim of, and allow recovery of `policy_batch` requests only when `X-UniFi-Executor-Capabilities` contains `policy_batch`.
6. **Bounded result API:** Validate `result.batch` (arrays `<= 20`, strict enum values, valid UUIDs, mutually exclusive with `observed_policy_id` and `observed_list_id`) on `POST /v1/unifi/requests/{id}/result` and return it on `GET /v1/unifi/requests/{id}`. On `GET /v1/unifi/requests`, omit the per-step `steps` array (or include only compact counts) so list responses remain well under `broker.MaxResponseBytes` (`65,536` bytes).

## Decisions & Trade-Offs

- **Explicit `ref:` prefix for `client_ref`:** Using `^ref:[a-z0-9][a-z0-9_-]{0,59}$` guarantees symbolic placeholders can never be confused with canonical 36-char hyphenated UUIDs in `after_order`, parsers, or approval UIs.
- **At most one `update` or `delete` per existing `policy_id`:** Prevents conflicting intra-batch edits and keeps every `before` snapshot verifiable in a single pre-flight read pass.
- **Fail-closed protected-policy pinning on `policy_batch`:** Rejecting surviving policy crossings and disallowing newly created rules ahead of protected policies in scoped mode prevents a batch from silently shadowing a protected rule while still letting operators batch new rules after protected rules (or in unprotected partitions).
- **Skip redundant `PUT .../ordering` when post-step order already matches:** Avoids unnecessary controller writes while still verifying exact `after_order` via read-back.
- **Keep `unifi-firewall-approval.v1` grant format unchanged:** Existing Ed25519 verification (`broker.VerifyClaim`) works unchanged because the canonical SHA-256 `proposal_digest` already commits to the entire proposal JSON.
- **No automated compensating rollback:** UniFi has no transaction endpoint; issuing blind undo writes after a controller error or timeout risks corrupting firewall state further. Explicit `UNIFI_BATCH_PARTIAL_UNCERTAIN` reporting with per-step IDs gives operators deterministic facts for safe remediation.
- **No broker-side per-step checkpoint store in Phase 2:** Keeps `privilege-broker` schema and failure modes minimal. Wait to add optional progress persistence only if live use shows lost `create` responses are frequent enough to justify the extra state surface.
- **Note on grant TTL vs batch duration:** A 20-step batch against a slow controller (`10s` timeout per call) could exceed a `90s` grant window if the controller degrades mid-batch. Checking `now < expiresAt` before each write step prevents issuing writes after grant expiry and surfaces any remaining steps cleanly as `not_attempted` with `UNIFI_BATCH_PARTIAL_UNCERTAIN`.
