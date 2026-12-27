## Purpose

Define testable requirements for single-zone-pair, multi-step firewall policy batches (`policy_batch`) across `unifi-agent-mcp` (Mode 2 approval and opt-in Mode 3 direct), `unifi-firewall-executor`, and the paired `privilege-broker` provider.

## ADDED Requirements

### Requirement: Single-zone-pair policy batch executes under one approval grant

The system SHALL accept a typed `policy_batch` proposal for one `{site_id, source_zone, destination_zone}` zone pair with `1..20` steps (`create` with `enabled: false` and optional `client_ref`, `update`, `delete`), `before_order`, optional `after_order`, and `1..500` char `reason` within `32,768` canonical bytes. One WebAuthn ceremony and Ed25519 grant (`<= 90s`) SHALL bind the batch digest; the executor SHALL pre-check before step `0` and read back every step.

#### Scenario: Create disabled rules and reorder in one batch

- **WHEN** an approved `policy_batch` creates two disabled rules (`ref:rule-a`, `ref:rule-b`), updates one existing user-defined rule, deletes one obsolete user-defined rule, and sets `after_order` referencing `ref:rule-a`, `ref:rule-b`, and the surviving UUIDs in the same zone pair
- **THEN** the executor SHALL verify `before_order` and every live `before` snapshot before the first write, create both rules with `enabled: false`, capture both controller-assigned UUIDs, verify each step by read-back, resolve `ref:rule-a` and `ref:rule-b` into `after_order`, apply ordering once (or record `skipped_already_matched` if already equal), and report `state: "succeeded"`, `code: "UNIFI_VERIFIED"` with all verified IDs in `result.batch`

### Requirement: Final ordering skips redundant controller writes

When `after_order` is non-null and all policy steps verify, the executor SHALL resolve `client_ref` placeholders to controller-assigned UUIDs. If the live ordering already matches the resolved `after_order`, the executor SHALL issue zero `PUT .../ordering` writes and record `skipped_already_matched`.

#### Scenario: Redundant ordering write skipped when controller already matches

- **WHEN** all steps of an approved `policy_batch` with non-null `after_order` finish verified and the controller's observed ordering already equals the resolved `after_order`
- **THEN** the executor SHALL issue zero `PUT .../ordering` requests, set `result.batch.reorder_status` to `"skipped_already_matched"`, and report `state: "succeeded"`, `code: "UNIFI_VERIFIED"`

### Requirement: Pre-flight validation and capability gating fail closed

Before any controller write is dispatched, `unifi-agent-mcp`, `privilege-broker`, and `unifi-firewall-executor` SHALL refuse invalid, drifted, out-of-scope, protected, hard-blocked, oversized, or unsupported `policy_batch` proposals with zero controller writes. Capability negotiation SHALL advertise `X-UniFi-Executor-Capabilities: policy,reorder,traffic_list,policy_batch`; brokers and executors lacking `policy_batch` SHALL fail closed.

#### Scenario: Live ordering or policy drift before step zero

- **WHEN** live zone-pair ordering differs from `before_order`, or any `update`/`delete` target differs from its approved `before` snapshot at `RecheckBatch`
- **THEN** the executor SHALL send zero controller writes and report `state: "refused"`, `code: "UNIFI_POLICY_CHANGED"`

#### Scenario: Out-of-scope zone pair or missing reorder permission

- **WHEN** a `policy_batch` targets a `{site_id, source_zone, destination_zone}` outside `scope.json` (or `privilege-broker` `targets`), includes a step whose policy zones leave `target`, or sets non-null `after_order` when `allow_reorder` is `false`
- **THEN** the request SHALL be refused with `UNIFI_TARGET_REFUSED` (or broker HTTP `403`/`422`) and zero controller writes SHALL be sent

#### Scenario: Protected, system-defined, or default-index rule targeted

- **WHEN** any `update` or `delete` step targets a `SYSTEM_DEFINED` policy, a rule at sentinel index `2147483647`, or a UUID in `protected_policy_ids`, OR `after_order` reorders across or places a new rule ahead of a protected policy in the same partition in scoped mode
- **THEN** the request SHALL be refused with `UNIFI_TARGET_REFUSED` in every security mode (with hard blocks enforced even under `--unsafe-direct-unscoped`) and zero controller writes SHALL be sent

#### Scenario: Create step sets enabled true

- **WHEN** a `create` step sets `enabled: true`
- **THEN** preview and pre-flight validation SHALL refuse the batch (`UNIFI_INPUT_INVALID` at preview, `UNIFI_TARGET_REFUSED` at `RecheckBatch`) and zero controller writes SHALL be sent

#### Scenario: Duplicate client_ref or duplicate target policy_id

- **WHEN** two `create` steps share the same `client_ref`, a `client_ref` does not match `^ref:[a-z0-9][a-z0-9_-]{0,59}$`, or two `update`/`delete` steps target the same `policy_id`
- **THEN** validation SHALL refuse the batch without echoing raw values and zero controller writes SHALL be sent

#### Scenario: Batch exceeds 20 steps or 32 KiB canonical JSON

- **WHEN** `steps` has `0` or `> 20` entries, or canonical JSON encoding exceeds `32,768` bytes
- **THEN** `unifi-agent-mcp` SHALL refuse with `UNIFI_INPUT_INVALID` (and `privilege-broker` SHALL reject with HTTP `413`/`422`) and zero controller writes SHALL be sent

#### Scenario: Missing policy_batch capability on broker or executor

- **WHEN** an executor omits `policy_batch` from `X-UniFi-Executor-Capabilities`, OR `unifi-agent-mcp` submits `policy_batch` to an older broker that does not support `operation: "policy_batch"`
- **THEN** a `policy_batch`-capable broker SHALL withhold `policy_batch` IDs from `work`, `claim`, and `recovery`, and an older broker SHALL refuse submission (`UNIFI_BROKER_REFUSED` or `UNIFI_BROKER_UNSUPPORTED`) with zero controller writes

#### Scenario: Grant expires before step zero

- **WHEN** `now >= expires_at` after `RecheckBatch` completes and before step `0` is dispatched
- **THEN** the executor SHALL send zero controller writes and report `state: "refused"`, `code: "UNIFI_GRANT_EXPIRED"`

### Requirement: Mid-batch failure halts without blind retry and reconciles read-only

Once step `0` is dispatched, the executor SHALL NEVER automatically retry a failed write or issue compensating rollback writes. Any mid-batch failure, timeout, read-back mismatch, grant expiry before a later step, or panic SHALL halt immediately, record structured per-step status and verified applied IDs in `result.batch`, and report `state: "uncertain"` (Mode 2 `Execute` recovers and returns the outcome for `RunReady` reporting; Mode 3 `ExecuteBatchDirect` emits `unifi.direct.outcome` before re-panicking). Recovery via `recover_ids` SHALL perform controller `GET` calls only.

#### Scenario: Step zero fails or loses response before confirming any ID

- **WHEN** step `0` returns an error, times out, fails read-back, or panics before any step is verified
- **THEN** the executor SHALL dispatch no further writes, mark step `0` as `"uncertain"` (with `policy_id: null` for a lost `create` response) and steps `1..N-1` as `"not_attempted"`, leave `created_policy_ids`/`updated_policy_ids`/`deleted_policy_ids` empty, and report `state: "uncertain"`, `code: "UNIFI_READBACK_UNVERIFIED"`

#### Scenario: Mid-batch failure after earlier step verified

- **WHEN** step `0` (`create`) is verified with ID `a4000000-0000-4000-8000-000000000001`, and step `1` (`update`) fails, times out, fails read-back, panics, or finds the grant expired
- **THEN** the executor SHALL NOT retry step `1` or roll back step `0`, SHALL NOT attempt step `2` or `after_order`, SHALL list `a4000000-0000-4000-8000-000000000001` in `result.batch.created_policy_ids`, mark step `0` `"verified"`, step `1` `"uncertain"` (or `"not_attempted"` if grant expired prior to dispatch), `failed_step_index: 1` (or `null` if halted only before `after_order`), and report `state: "uncertain"`, `code: "UNIFI_BATCH_PARTIAL_UNCERTAIN"`

#### Scenario: Final ordering write fails after all steps verified

- **WHEN** all `steps` are verified and the final `PUT .../ordering` write fails or fails read-back
- **THEN** the executor SHALL NOT retry `PUT .../ordering` or roll back any policy step, SHALL report all verified policy IDs in `created_policy_ids`/`updated_policy_ids`/`deleted_policy_ids`, set `reorder_status: "uncertain"`, and report `state: "uncertain"`, `code: "UNIFI_BATCH_PARTIAL_UNCERTAIN"`

#### Scenario: Read-only recovery of consumed claim without creates

- **WHEN** a consumed `policy_batch` claim containing only `update` and `delete` steps enters `recover_ids`
- **THEN** `Reconcile` SHALL issue `GET` requests only, report `state: "succeeded"`, `code: "UNIFI_VERIFIED"` if every step and ordering matches the approved post-state, or `state: "uncertain"` (`UNIFI_BATCH_PARTIAL_UNCERTAIN` if a subset matches, `UNIFI_READBACK_UNVERIFIED` if none match)

#### Scenario: Read-only recovery of consumed claim containing creates

- **WHEN** a consumed `policy_batch` claim containing one or more `create` steps enters `recover_ids`
- **THEN** `Reconcile` SHALL issue `GET` requests only, SHALL mark each `create` step `"uncertain"` with `policy_id: null` (never guessing newly created UUIDs), record read-only observations for any `update`/`delete` steps, and report `state: "uncertain"` (`UNIFI_READBACK_UNVERIFIED` or `UNIFI_BATCH_PARTIAL_UNCERTAIN`)

### Requirement: Mode 3 direct batch preserves safety and audit parity

When `--unsafe-direct-writes` and `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK` are both active, `unifi-agent-mcp` SHALL expose `unifi_firewall_batch_direct` (`destructiveHint: true`) executing the exact same preview, pre-flight drift check, hard blocks, sequential read-back, no-retry semantics, and outcome classification as Mode 2, emitting one structured non-secret `unifi.direct.outcome` JSON line on `stderr` including `batch` details and panic recovery.

#### Scenario: Direct batch succeeds and emits audit record

- **WHEN** `unifi_firewall_batch_direct` runs a valid batch inside scope (or with `--unsafe-direct-unscoped`)
- **THEN** the tool SHALL return `state: "succeeded"`, `code: "UNIFI_VERIFIED"` with `batch` verified IDs and emit one `unifi.direct.outcome` JSON line with `operation: "policy_batch"`, `level: "info"`, `unscoped`, `reason`, and `batch`

#### Scenario: Direct batch panics mid-batch after step zero

- **WHEN** an internal panic occurs during `ExecuteBatchDirect` after step `0` succeeded and step `1` write was dispatched
- **THEN** the panic recovery handler SHALL emit one `unifi.direct.outcome` JSON line with `state: "uncertain"`, `code: "UNIFI_BATCH_PARTIAL_UNCERTAIN"`, `level: "error"`, step `0` `"verified"`, step `1` `"uncertain"`, and remaining steps `"not_attempted"` before re-panicking
