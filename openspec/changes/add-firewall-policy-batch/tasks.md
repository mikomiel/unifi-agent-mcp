## 1. Paired `privilege-broker` Contract & Approval UI ([Issue #50](https://github.com/mikomiel/unifi-agent-mcp/issues/50))

Shipped in `mikomiel/privilege-broker#326` (`v0.12.0`).

- [x] 1.1 Add typed `policy_batch` proposal schema in `privilege-broker` enforcing exact keys, single directed `target`, `before_order`, `1..20` steps (`create` with `enabled: false` and optional `ref:`-prefixed `client_ref`, `update`, `delete`), unique `client_ref`, unique `policy_id` across `update`/`delete`, `after_order` permutation invariants, `1..500` char `reason`, and `<= 32,768` bytes canonical JSON.
- [x] 1.2 Enforce `UNIFI_BROKER_POLICY_FILE` admission on `policy_batch` (`target` in `targets`, and `allow_reorder: true` whenever `after_order != null`).
- [x] 1.3 Gate `GET /v1/unifi/work`, `POST /v1/unifi/requests/{id}/claim`, and `GET /v1/unifi/requests/{id}/recovery` on `X-UniFi-Executor-Capabilities` containing the exact token `policy_batch`.
- [x] 1.4 Render `policy_batch` on a single WebAuthn passkey approval page showing target, reason, canonical SHA-256 digest, every step diff (HTML-escaped), and a `before_order` vs `after_order` preview highlighting `ref:` placeholders and deleted UUIDs. Keep grant schema `unifi-firewall-approval.v1` and TTL `<= 90s` unchanged.
- [x] 1.5 Accept and persist bounded `result.batch` fields (mutually exclusive with `observed_policy_id` / `observed_list_id`, arrays `<= 20`) on `POST /v1/unifi/requests/{id}/result`, expose `result.batch` on `GET /v1/unifi/requests/{id}`, and keep `GET /v1/unifi/requests` summaries compact.
- [x] 1.6 Add synthetic broker unit/API tests covering capability gating, schema refusals (`enabled: true`, `> 20` steps, `> 32 KiB`, duplicate `client_ref`, duplicate `policy_id`), XSS escaping on the approval page, single-grant digest binding, and `result.batch` validation.

## 2. `unifi-agent-mcp` Implementation (`policy`, `firewall`, `broker`, `tools`)

- [x] 2.1 Add `CodeBatchPartialUncertain = "UNIFI_BATCH_PARTIAL_UNCERTAIN"` in `internal/unifi/errors.go`.
- [x] 2.2 Extend `internal/policy/proposal.go` and `internal/policy/scope.go` with `OpPolicyBatch = "policy_batch"`, `BatchStep`, strict `client_ref` regex (`^ref:[a-z0-9][a-z0-9_-]{0,59}$`), `ParseProposal` / `ToMap` round-trip support, duplicate `client_ref`/`policy_id` rejection, `after_order` validation, and `CheckBatchReorderPositions` (protected-policy pinning).
- [x] 2.3 Update `internal/broker/client.go`: set `ExecutorCapabilities = "policy,reorder,traffic_list,policy_batch"`, map HTTP `405` on `Submit` to `UNIFI_BROKER_UNSUPPORTED` (fail closed on older brokers), and parse/allowlist bounded `BatchResult` on `RequestResult` (mutually exclusive with `observed_policy_id`/`observed_list_id`).
- [x] 2.4 Extend `internal/firewall/controller.go` with `BatchPreview`, `RecheckBatch`, and shared per-step read-back verification helpers enforcing `before_order`, every live `before` snapshot, `USER_DEFINED` + non-`2147483647` hard blocks, `enabled: false` on `create`, traffic-list reference checks, and `skipped_already_matched` optimization for `after_order`.
- [x] 2.5 Extend `internal/firewall/executor.go` with sequential `policy_batch` execution (grant expiry check before step `0` and before each subsequent write step, zero auto-retries, zero rollbacks, deterministic `UNIFI_READBACK_UNVERIFIED` vs `UNIFI_BATCH_PARTIAL_UNCERTAIN` classification), `batch` field on `unifi.executor.outcome`, and read-only `Reconcile` handling (strict uncertainty when `create` steps are present).
- [x] 2.6 Extend `internal/firewall/direct.go` with `ExecuteBatchDirect` reusing the shared batch engine, emitting `unifi.direct.outcome` with `batch` details and full panic recovery (marking active step/reorder `uncertain` and remaining steps `not_attempted` when `writeSent == true`).
- [x] 2.7 Register `unifi_firewall_batch_request` in `internal/tools/approval.go` (Mode 2: 19 tools) and `unifi_firewall_batch_direct` in `internal/tools/direct.go` (Mode 3: 17 tools) with matching input schemas and `ToolAnnotations`.

## 3. Contract Suite, Fuzzing, and Unit Tests

- [x] 3.1 Add Go unit tests in `internal/policy`, `internal/broker`, `internal/firewall`, and `internal/tools` covering canonical golden vectors (Python-equivalent JSON), all refusal scenarios (`UNIFI_POLICY_CHANGED`, out-of-scope zone pair, protected/system/default-index rules, `enabled: true` on `create`, duplicate `client_ref`, duplicate `policy_id`, `> 20` steps, `> 32 KiB`, missing capability), `skipped_already_matched`, step-0 vs mid-batch vs final-reorder failures, grant expiry mid-batch, read-only reconciliation (with and without `create`), and Mode 3 direct panic recovery.
- [x] 3.2 Add Go fuzz target(s) for `ParseProposal` on `operation: "policy_batch"` and `BatchResult` response decoding, verifying zero panics and zero echoed values in error strings.
- [x] 3.3 Extend `tests/contract/` with synthetic controller + broker scenarios for `policy_batch` success, pre-flight refusals, missing capability fail-closed behavior, mid-batch partial uncertainty without retry, reconciliation, and Mode 3 parity.
- [x] 3.4 Run `go test -race -shuffle=on ./...`, `go vet ./...`, `gofmt`, `python3 scripts/check_estate_identifiers.py`, and `gitleaks`. (`-race` verified in GitHub Actions CI run 52035997747.)

## 4. Documentation, Release Artifact, and Live Verification

- [x] 4.1 Update `README.md`, `SECURITY.md`, `docs/architecture.md`, `docs/runbooks.md` (partial-batch recovery procedure), and `docs/deployment.md` (minimum paired `privilege-broker` version supporting `policy_batch`).
- [ ] 4.2 Verify installed release artifacts (both `unifi-agent-mcp` and `unifi-firewall-executor` wheels/binaries) alongside the paired `privilege-broker` release against synthetic contract tests (`--version`, capability header, tool discovery counts: 9 / 19 / 17).
- [ ] 4.3 Execute a bounded, operator-approved non-production/staging canary (one `policy_batch` creating a disabled test rule + reordering inside an admitted zone pair, verified via `unifi_firewall_request_status` and controller read-back, then cleaned up) and archive this OpenSpec change once verified.
