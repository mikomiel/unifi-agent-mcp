# Architecture

UniFi Agent MCP v1 is implemented in Go (`go 1.27.5`) with a single direct external dependency (`github.com/modelcontextprotocol/go-sdk v1.9.1`). It separates **inspection**, **operator approval**, and **controller mutation** so an AI agent never holds a UniFi write credential in the recommended deployment model.

Package layout:

- `cmd/unifi-agent-mcp` — MCP server CLI (`stdio`, `streamable-http`, `http`, `sse`, Modes 1–3, `--check`, `--demo`, `doctor`, `pin-cert`, `init-scope`, `check-update`, `GET /health`, bearer-token auth, `sd_notify`).
- `cmd/unifi-firewall-executor` — trusted Mode 2 executor CLI (`--check`, `doctor`, one-shot drain or `1`–`60` s polling daemon, `sd_notify`).
- `internal/cli` — operator CLI helpers (`doctor`, `pin-cert`, `init-scope`, `check-update`, and synthetic `--demo` UniFi Network 11 client).
- `internal/gatewayssh` — optional hardened read-only OpenSSH diagnostic client (7 fixed command groups, strict `known_hosts` pinning, `unifi-gateway-os.v1` envelope).
- `internal/runtime` — CLI helpers, `*_FILE` mutually exclusive secret loading, strict parsers, named configuration errors, `sd_notify`, and JSON-line logging.
- `internal/unifi` — pooled TLS-pinned Integration API client, redirect refusal, 1 MiB cap, path guard, `?filter=` fallback, bounded concurrent detail fetches, and stable `UNIFI_*` error codes.
- `internal/policy` — canonical JSON/SHA-256 encoder, extended UniFi `10.6+`/`11.1+` selector schemas, `PolicyScope`, reorder permutation validation, traffic matching list rules, fail-closed `ScanReferences`, and proposal parsing.
- `internal/broker` — mTLS broker client, capability header, `GET /v1/unifi/requests` listing, HTTP `429` handling, and OpenSSH Ed25519 grant verification.
- `internal/firewall` — shared preview, drift `Recheck`, single-write dispatch, read-back verification, Mode 2 executor loop (`RunReady` / `Serve`), and Mode 3 direct execution (`ExecuteDirect`).
- `internal/diagnostics` — 11 read-only diagnostic builders (including `acl.go` and `gateway_audit.go`) returning secret-free `unifi-read.v1` envelopes.
- `internal/tools` — MCP tool registration (including optional Gateway OS SSH tools), typed write `InputSchema` definitions, tool display `Title`s, `ToolAnnotations`, mode-aware `ServerInstructions`, and curated MCP `Prompts` across Modes 1, 2, and 3.

For step-by-step installation and `systemd` setup, see [deployment.md](deployment.md). For endpoint mappings and controller quirks, see [unifi-api-reference.md](unifi-api-reference.md). For day-2 recovery procedures, see [runbooks.md](runbooks.md).

## Trust Boundaries & Security Modes

Every mode targets the official UniFi Network Integration API over HTTPS (system trust store by default, or one pinned unexpired leaf certificate via `UNIFI_NETWORK_PINNED_CERT_FILE`). Each mode also sets tailored `InitializeResult.Instructions` (`ReadOnlyInstructions`, `ApprovalInstructions`, `DirectInstructions`), populates human-friendly `Tool.Title` values on all registered tools, exposes typed JSON Schema definitions for `rule`, `edit`, and `traffic_list` write arguments (shared across Modes 2 and 3, keeping `enabled` omitted on creates), and registers curated read-first MCP `Prompts` (`9` in Modes 1 and 3: `audit-firewall`, `trace-client`, `device-health-check`, `plan-firewall-change`, `audit-gateway`, `audit-vpn-isolation`, `audit-wifi-and-physical`, `audit-iot-segmentation`, `plan-mode2-migration`; `10` in Mode 2 adding `recover-uncertain-request`).

| Mode | Tools | Recommended Use | Controller Credential in MCP | Write Path | Write Approval |
| --- | --- | --- | --- | --- | --- |
| **Mode 1: Read-Only** (default) | 11 diagnostic *(18 with SSH)* | Safe default for inspection and diagnostics | Viewer API key (`UNIFI_NETWORK_API_KEY*`) | None (no write tools registered) | N/A |
| **Mode 2: Passkey 2FA via `privilege-broker`** | 21 (11 diagnostic + 10 approval/status/list; *28 with SSH; read token = 11 / 18*) | Production / homelab firewall & list changes | Viewer API key only; Site Admin write key isolated in `unifi-firewall-executor` | Separate `unifi-firewall-executor` verifies Ed25519 grant | Operator WebAuthn passkey ceremony bound to canonical proposal SHA-256 |
| **Mode 3: Opt-In Unsafe Direct** | 19 (11 diagnostic + 8 `*_direct`; *26 with SSH*) | Disposable labs or explicit single-operator risk acceptance (**not recommended**) | Site Admin write key directly in MCP process | Direct from MCP process to controller (`ExecuteDirect` / `ExecuteBatchDirect`) | None (double opt-in + hard blocks + `unifi.direct.outcome` audit log) |

### Mode 1: Read-Only (Default)

When `UNIFI_FIREWALL_SCOPE_FILE` is unset and `--unsafe-direct-writes` is not passed, `unifi-agent-mcp`:

- Registers only the 11 read-only diagnostic tools (`unifi_config_map`, `unifi_active_clients`, `unifi_firewall_policies`, `unifi_trace_endpoint`, `unifi_traffic_matching_lists`, `unifi_device_health`, `unifi_wan_vpn_status`, `unifi_wifi_and_dns`, `unifi_audit_firewall`, `unifi_acl_rules`, `unifi_audit_gateway`), plus 7 optional Gateway OS SSH tools (`18` total) if `UNIFI_GATEWAY_SSH_*` is configured.
- Uses `stdio` by default (`UNIFI_MCP_TRANSPORT` also accepts `http`, `sse`, or `streamable-http` on loopback, or non-loopback only with `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1`).
- Refuses startup (exit code `2`) if any `UNIFI_MCP_READ_TOKEN*`, `UNIFI_MCP_REQUEST_TOKEN*`, `UNIFI_NETWORK_WRITE_KEY*`, or `UNIFI_MCP_ISOLATED_APPROVAL=1` setting is present.
- Issues fixed `GET` requests under `/v1/` only.

### Mode 2: Passkey 2FA via `privilege-broker` (Recommended for Writes)

Setting `UNIFI_FIREWALL_SCOPE_FILE` (without `--unsafe-direct-writes`) exposes all 21 tools (11 read-only diagnostic + 10 approval proposal/status/list tools incl. `unifi_firewall_batch_request` and `unifi_firewall_list_requests`; `28` with optional Gateway OS SSH), backed by [privilege-broker](https://github.com/mikomiel/privilege-broker) `0.12.0` or later (`0.4.0+` only with earlier single-operation releases; `unifi-firewall-executor` `1.1.0+`, `policy_batch`, and `GET /v1/unifi/requests` require `0.12.0+`). Two distinct OS accounts hold non-overlapping credentials:

- **`unifi-firewall-mcp`** (requester process):
  - Holds only the read-only **Viewer** API key (`UNIFI_NETWORK_API_KEY` or `UNIFI_NETWORK_API_KEY_FILE`) and its requester mTLS client cert/key.
  - Cannot read the write key, executor mTLS key, or sign grants.
  - Validates requests against `scope.json` and builds canonical previews, then submits proposals to the broker. Never writes to the controller.
  - Serves either:
    - **Bearer-token loopback mode (default):** binds strictly to loopback (`127.0.0.1`, `::1`, or `localhost`) over an HTTP transport (`streamable-http`, `http`, or `sse`), enforcing distinct >= 32-character `UNIFI_MCP_READ_TOKEN*` (11 diagnostic tools; 18 with SSH) and `UNIFI_MCP_REQUEST_TOKEN*` (all 21 tools; 28 with SSH) via constant-time SHA-256 comparison.
    - **Isolated approval-endpoint mode (`UNIFI_MCP_ISOLATED_APPROVAL=1`):** omits MCP bearer tokens and refuses startup if any `UNIFI_MCP_*_TOKEN*` variable is set or if binding non-loopback without `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1`. Network admission (for example, `nftables` allowlisting `198.51.100.10` / `198.51.100.20`) must restrict the port to authorized requesters.
- **`privilege-broker` (`0.12.0+`)** (approval & grant authority):
  - Enforces independent requester/executor mTLS identities, `executor_sources` IP allowlists, and its mirrored `UNIFI_BROKER_POLICY_FILE` (`targets`, `allow_reorder`, `traffic_list_sites`).
  - Presents a WebAuthn passkey ceremony showing the proposal summary and binds approval to the SHA-256 digest of the canonical JSON proposal.
  - Issues short-lived Ed25519 grants (`unifi-firewall-approval.v1`, TTL <= `90` seconds).
- **`unifi-firewall-executor`** (trusted write process):
  - Holds the **Network Site Admin** write key (`UNIFI_NETWORK_WRITE_KEY` or `UNIFI_NETWORK_WRITE_KEY_FILE`), its own executor mTLS client cert/key, the pinned Ed25519 SSH signing public key (`UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE`), and `scope.json`.
  - Runs once per invocation by default (one-shot exit codes: `0` empty/succeeded/refused, `1` broker-unreachable/per-request error/failed/`uncertain` while draining remaining queue items, `2` configuration error), or as a polling daemon when `UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS` is `1`–`60` (with `systemd` `READY=1`, `WATCHDOG=1`, `STATUS=broker=...`, `STOPPING=1`).
  - Verifies the Ed25519 signature, request ID, executor identity, proposal SHA-256 digest, and validity window (`broker.VerifyClaim`) before re-checking live controller state against `scope.json` and the approved proposal (`Controller.Recheck`).
  - Applies exactly one write (`Controller.Send`) and performs single-pass post-write read-back verification (`Controller.ReadBack`).

### Mode 3: Opt-In Unsafe Direct (Shipped, Not Recommended)

Mode 3 supports autonomous direct writes without per-change passkey approval and exposes 19 tools (11 diagnostic + 8 `*_direct` mutation tools, including `unifi_firewall_batch_direct`; `26` with optional Gateway OS SSH):

- **Double opt-in required:** both CLI flag `--unsafe-direct-writes` **and** environment variable `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK`. Missing either half, setting the wrong value, combining Mode 3 with `UNIFI_BROKER_URL` or `UNIFI_MCP_ISOLATED_APPROVAL=1`, or setting any `UNIFI_MCP_*_TOKEN*` fails closed with exit code `2`.
- **Fail-closed transport / auth surface:** `stdio` or loopback HTTP by default; refuses non-loopback HTTP unless `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1` is explicitly set.
- **Optional scope waiver (`--unsafe-direct-unscoped`):**
  - Requires `--unsafe-direct-writes` (refused otherwise with exit code `2`).
  - *Without* `UNIFI_FIREWALL_SCOPE_FILE`: waives `targets`, `traffic_list_sites`, `allow_reorder`, and `traffic_list_exceptions` while keeping schema validation, `UNIFI_SCAN_INCOMPLETE` fail-closed scans, system/derived/default-index refusals, hard blocks, and read-back verification.
  - *With* `UNIFI_FIREWALL_SCOPE_FILE`: loads `PolicyScope`, waives `targets` and `traffic_list_sites`, and continues honoring `protected_policy_ids`, `allow_reorder`, and `traffic_list_exceptions`.
- **Audit trail:** unmistakable startup warning on `stderr` plus one structured non-secret JSON audit line (`unifi.direct.outcome`) on `stderr` for every attempt (including argument and preview refusals).
- **Preserved guardrails:** canonical schema validation, fail-closed traffic-list reference scans (`UNIFI_SCAN_INCOMPLETE`), single-write dispatch with no replay, and single-pass post-write read-back verification.
- **Hard-blocked in every mode (1, 2, and 3, including `--unsafe-direct-unscoped`):** modifying or deleting `SYSTEM_DEFINED` rules, default-index (`2147483647`) rules, VLAN/network deletion, firewall zone deletion, device unadoption, and secret disclosure.
- **MCP annotations:** all 8 `*_direct` tools declare `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true`.

### Optional Gateway OS SSH (Disabled by Default)

When `UNIFI_GATEWAY_SSH_HOST`, `UNIFI_GATEWAY_SSH_KEY_FILE`, and `UNIFI_GATEWAY_SSH_KNOWN_HOSTS_FILE` are set (plus optional `UNIFI_GATEWAY_SSH_USER` default `root`, `UNIFI_GATEWAY_SSH_PORT` default `22`, `UNIFI_GATEWAY_SSH_TIMEOUT_SECONDS` default `20`), `unifi-agent-mcp` registers 7 zero-argument read-only tools returning bounded `unifi-gateway-os.v1` envelopes (`schema`, `observed_at`, `command_group`, `output`, `truncated`). Setting any secondary `UNIFI_GATEWAY_SSH_*` variable without `UNIFI_GATEWAY_SSH_HOST` (or setting any `UNIFI_GATEWAY_SSH_*` variable with `--demo`) fails startup with exit code `2`.

OpenSSH runs with `-F <nullDev>`, `-T`, `IdentitiesOnly=yes`, `BatchMode=yes`, `ConnectTimeout=5`, `StrictHostKeyChecking=yes`, `UpdateHostKeys=no`, `GlobalKnownHostsFile=<nullDev>`, `CheckHostIP=no`, `ControlMaster=no`, `ControlPath=none`, `ForwardAgent=no`, `ClearAllForwardings=yes`, and `PermitLocalCommand=no` — **zero runtime TOFU**. Combined command output is capped at `8,192` bytes (`truncated: true` above that), refused above `8,256` bytes (`UNIFI_RESPONSE_INVALID`), and refused on sensitive-material markers (e.g., `PRIVATE KEY`). The published distroless OCI image (`ghcr.io/mikomiel/unifi-agent-mcp`) contains only the static Go binaries and licenses without OpenSSH `ssh`, so Gateway OS SSH requires native execution or a custom image with OpenSSH `ssh` on `PATH`.

## Data-Flow Diagrams

### 1. Inspection Read Path (Modes 1, 2, and 3)

```mermaid
flowchart LR
    Agent["MCP Client<br/>(stdio or HTTP)"] -->|"tool call"| MCP["unifi-agent-mcp<br/>(Viewer API key)"]
    MCP -->|"GET /v1/... + X-API-Key<br/>pooled TLS 1.2+ + optional leaf pin<br/>no redirects, 1 MiB cap"| Ctrl["UniFi Controller<br/>controller.example.test"]
    Ctrl -->|"JSON page (<= 200 items/page)"| MCP
    MCP -->|"allowlisted JSON<br/>schema: unifi-read.v1"| Agent
```

- Over HTTP transports, `GET /health` returns `200 {"status": "ok", "service": "unifi-agent-mcp"}` without authentication.
- HTTP proxies are explicitly disabled (`Proxy: nil`) so credentials never traverse an HTTP proxy.

### 2. Broker Approval & Executor Write Path (Mode 2)

```mermaid
sequenceDiagram
    autonumber
    participant Agent as MCP Client
    participant MCP as unifi-firewall-mcp<br/>(Viewer key + requester mTLS)
    participant Broker as privilege-broker 0.12.0+<br/>(broker.example.test)
    participant Op as Operator<br/>(WebAuthn passkey)
    participant Exec as unifi-firewall-executor<br/>(Write key + executor mTLS)
    participant Ctrl as UniFi Controller<br/>(controller.example.test)

    Agent->>MCP: *_request(site_id, payload, reason)
    MCP->>Ctrl: GET live state (rule / order / list / full policy scan)
    Ctrl-->>MCP: Current state
    MCP->>MCP: Validate schema + scope.json + canonical JSON <= 32 KiB
    MCP->>Broker: POST /v1/unifi/requests (mTLS)
    Broker-->>MCP: 201 {request_id, status: "pending", approval_url}
    MCP-->>Agent: Return request_id + approval_url (no write performed)
    Agent-->>Op: Present summary + approval_url
    Op->>Broker: Passkey ceremony (binds proposal SHA-256)
    Broker->>Broker: Record approval (pickup window 90s)
    loop Every 1-60s (or one-shot)
        Exec->>Broker: GET /v1/unifi/work<br/>X-UniFi-Executor-Capabilities: policy,reorder,traffic_list,policy_batch
        Broker-->>Exec: {request_ids: [...], recover_ids: [...]}
    end
    Exec->>Broker: POST /v1/unifi/requests/{id}/claim<br/>X-UniFi-Executor-Capabilities: policy,reorder,traffic_list,policy_batch
    Broker-->>Exec: {proposal, grant (<= 90s), signature (Ed25519)}
    Exec->>Exec: broker.VerifyClaim (sig, digest, identity, request_id, TTL)
    Exec->>Ctrl: Controller.Recheck live state vs scope.json & approved proposal
    alt State drifted or expired
        Exec->>Broker: POST /v1/unifi/requests/{id}/result {state: "refused", code}
    else Pre-checks match
        Exec->>Ctrl: Single write (POST / PUT / DELETE)
        Exec->>Ctrl: Controller.ReadBack exact state & ordering
        Exec->>Exec: Emit unifi.executor.outcome JSON to stderr
        Exec->>Broker: POST /v1/unifi/requests/{id}/result<br/>{state: "succeeded"|"uncertain", code, observed_*_id}
    end
    Agent->>MCP: unifi_firewall_request_status(request_id)
    MCP->>Broker: GET /v1/unifi/requests/{id}
    Broker-->>MCP: Approval + execution_state + result
    MCP-->>Agent: Distinct approval & verified outcome
```

### 3. Recovery / Reconciliation Path (Consumed Claim, No Second Write)

When an executor crashes, loses connectivity, or times out after claiming a request (or when a write response is lost), the broker places the ID in `recover_ids` once the claim/pickup window elapses. Reconciliation is **strictly read-only**:

```mermaid
flowchart TD
    Work["GET /v1/unifi/work<br/>returns recover_ids"] --> Fetch["GET /v1/unifi/requests/{id}/recovery<br/>(with X-UniFi-Executor-Capabilities)"]
    Fetch --> Scope["checkProposalScope(proposal)"]
    Scope --> ReadBack["Controller.ReadBack(proposal, observed_id)<br/>GET only — NEVER replays write"]
    ReadBack -->|"Matches approved state"| Succeeded["Report succeeded / UNIFI_VERIFIED<br/>emit unifi.executor.outcome (phase: reconcile)"]
    ReadBack -->|"Mismatch, error, or unknown ID<br/>(e.g. create lost before ID returned)"| Uncertain["Report uncertain / UNIFI_READBACK_UNVERIFIED<br/>emit unifi.executor.outcome (phase: reconcile)"]
```

For `create` and `traffic_list_create`, if the initial write response was lost before the new resource UUID was captured, `observed_id` is empty; `Reconcile` reports `uncertain` / `UNIFI_READBACK_UNVERIFIED` and requires operator inspection (see [runbooks.md](runbooks.md#4-executor-recovery-after-uncertain-unifi_readback_unverified)).

## `unifi-read.v1` Response Envelope

All 11 read-only diagnostic tools return a versioned JSON envelope (`unifi.APISchema = "unifi-read.v1"`):

```json
{
  "schema": "unifi-read.v1",
  "observed_at": "2026-12-23T20:00:00Z",
  "controller": {
    "application_version": "11.x.y"
  },
  "partial": false,
  "unavailable_relations": [],
  "truncated": false
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | `string` | Always `"unifi-read.v1"`. |
| `observed_at` | `string` | UTC RFC 3339 timestamp generated when the envelope is assembled. |
| `controller` | `object` | Contains `application_version` from `GET /v1/info` (`null` if omitted by controller). |
| `partial` | `boolean` | `true` whenever `unavailable_relations` is non-empty, detail enrichment returned HTTP `404`, or `truncated` is `true`. |
| `unavailable_relations` | `string[]` | Sorted list of degraded relations (see [unifi-api-reference.md](unifi-api-reference.md#minimum-controller-versions--graceful-degradation)). |
| `truncated` | `boolean` | `true` when any paged family exceeded `2,000` items, an ordering array exceeded `2,000` IDs, nested selector/list items exceeded `200`, `unifi_active_clients` has more matches past `offset + limit`, or `unifi_trace_endpoint` capped matches at `20`. |

Inspection responses pass through strict field allowlists (including nested policy and ACL filter allowlists). Unlisted fields are silently dropped so secret or unexpected controller fields are never exposed.

## Protocol Contracts & Bounds

### Capability Negotiation

On `GET /v1/unifi/work`, `GET /v1/unifi/requests/{id}/recovery`, and `POST /v1/unifi/requests/{id}/claim`, `unifi-firewall-executor` sends:

```text
X-UniFi-Executor-Capabilities: policy,reorder,traffic_list,policy_batch
```

- `privilege-broker` treats an executor that omits this header as supporting only `policy`.
- Operations requiring `reorder`, `traffic_list`, or `policy_batch` are queued, claimed, and recovered only for executors advertising the matching capability.
- Result payloads carry exactly the observed fields matching the operation family:
  - Policy operations (`create`, `update`, `delete`): `observed_policy_id` (UUID or `null`).
  - Traffic matching list operations (`traffic_list_*`): `observed_list_id` (UUID or `null`).
  - Policy batch operations (`policy_batch`): `batch` (`created_policy_ids`, `updated_policy_ids`, `deleted_policy_ids`, `reorder_status`, `steps_total`, `steps_attempted`, `steps_verified`, `failed_step_index`, `steps` — mutually exclusive with `observed_*_id`; `steps`, `created_policy_ids`, `updated_policy_ids`, and `deleted_policy_ids` may be omitted on compact `GET /v1/unifi/requests` summaries).
  - Reorder operations (`reorder`): no observed ID field.

### Canonical JSON, Proposal, Response & Grant Bounds

| Control | Value | Owner / Source |
| --- | --- | --- |
| Canonical JSON encoding | Byte-for-byte identical to Python `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)`; `<`, `>`, `&` stay literal | `internal/policy/canonical.go` (golden vectors verified in `testdata/canonical_golden.json`) |
| Maximum proposal size | **32 KiB** (`32,768` bytes canonical JSON) | `internal/broker/client.go` (`UNIFI_INPUT_INVALID`) & broker (`HTTP 413` → `UNIFI_BROKER_REFUSED`) |
| Maximum broker response size | **64 KiB** (`65,536` bytes) | `internal/broker/client.go` (`UNIFI_BROKER_INVALID`) |
| Maximum controller response size | **1 MiB** (`1,048,576` bytes) | `internal/unifi/client.go` (`UNIFI_RESPONSE_INVALID`) |
| Controller request timeout | `1`–`60` s (default `10` s) | `UNIFI_NETWORK_TIMEOUT_SECONDS` |
| Bounded concurrent detail fetches | Max `4` concurrent per-item `GET`s | `unifi.MaxDetailConcurrency` |
| Broker request timeout | `10` s fixed | `internal/broker/client.go` |
| Broker work / recovery queue bound | Max `20` IDs per list | `broker.MaxQueueIDs` & `privilege-broker` |
| Broker request list limit | `1`–`100` (default `20`) | `broker.MaxListLimit` / `broker.DefaultListLimit` |
| Broker pending-request cap | Max `10` undecided requests per mTLS identity | `privilege-broker` (`HTTP 429` → `UNIFI_BROKER_RATE_LIMITED`) |
| Broker request decision TTL | `300` s (5 minutes) | `privilege-broker` |
| Broker pickup window after approval | `90` s | `privilege-broker` |
| Ed25519 grant schema | `unifi-firewall-approval.v1` | `broker.GrantSchema` |
| Ed25519 grant validity window | `0 < expires_at - issued_at <= 90` s, and `issued_at <= now < expires_at` | `broker.VerifyClaim` |
| Grant fields verified | `schema`, `request_id`, `proposal_digest` (SHA-256 hex of canonical JSON proposal), `executor`, `issued_at`, `expires_at` + base64url Ed25519 signature over canonical JSON `grant` | `broker.VerifyClaim` |
| Executor poll interval (daemon mode) | `1`–`60` s (optional; unset = one-shot drain) | `UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS` |

### Structured Audit & Error Logs

All structured logs are single-line non-secret JSON written to `stderr`:

- **Mode 2 executor outcome** (`unifi.executor.outcome`):

  ```json
  {"code":"UNIFI_VERIFIED","event":"unifi.executor.outcome","level":"info","observed_policy_id":"a4000000-0000-4000-8000-000000000001","operation":"create","phase":"execute","request_id":"a5000000-0000-4000-8000-000000000001","state":"succeeded"}
  ```

  `level` is `info` (`succeeded`), `warning` (`refused`), or `error` (`uncertain` / `failed`). `phase` is `"execute"` or `"reconcile"`.

- **Mode 2 executor error** (`unifi.executor.error`):

  ```json
  {"code":"UNIFI_BROKER_RATE_LIMITED","event":"unifi.executor.error","http_status":429,"level":"error"}
  ```

  Includes `http_status` when > `0` and `request_id` when tied to a specific request.

- **Mode 2 broker reachability state transition** (`unifi.executor.broker`):

  ```json
  {"event":"unifi.executor.broker","level":"info","state":"reachable"}
  ```

  Emits `level: "error"` with `code` and optional `http_status` when transitioning to `unreachable`.

- **Mode 3 direct mutation audit** (`unifi.direct.outcome`):

  ```json
  {"code":"UNIFI_VERIFIED","event":"unifi.direct.outcome","level":"info","observed_policy_id":"a4000000-0000-4000-8000-000000000001","operation":"create","reason":"Allow synthetic lab test","state":"succeeded","timestamp":"2026-12-23T20:00:00Z","unscoped":false}
  ```

  Also emitted on argument or preview refusals (`state: "refused"`, `level: "warning"`), with `target_id` included when a valid UUID was supplied.

## Stable Error & Outcome Code Catalog

All codes below are defined in `internal/unifi/errors.go`.

### Controller & Transport Errors

| Code | Where Raised | Trigger |
| --- | --- | --- |
| `UNIFI_API_NOT_CONFIGURED` | `internal/unifi` | Missing/invalid `UNIFI_NETWORK_URL` (must be HTTPS without username/query/fragment), empty API key, or timeout outside `1`–`60` s. |
| `UNIFI_TLS_FAILED` | `internal/unifi`, `cmd/*` | Empty/unreadable/invalid leaf certificate pin, more than one PEM certificate block in `UNIFI_NETWORK_PINNED_CERT_FILE`, expired/mismatched pin, or TLS verification failure. |
| `UNIFI_AUTH_FAILED` | `internal/unifi` | Controller returned HTTP `401` or `403`. |
| `UNIFI_API_UNSUPPORTED` | `internal/unifi` | Non-`/v1/` or traversal path refused locally, or controller returned HTTP `404` (used to trigger graceful degradation for optional relations). |
| `UNIFI_RATE_LIMITED` | `internal/unifi` | Controller returned HTTP `429`. |
| `UNIFI_UPSTREAM_UNAVAILABLE` | `internal/unifi` | Controller redirect refused (`3xx`), network/connection failure, or other non-2xx HTTP status (for example `5xx`). |
| `UNIFI_RESPONSE_INVALID` | `internal/unifi` | Response exceeded 1 MiB, invalid UTF-8/JSON, non-object JSON, non-list `data` field, or controller returned zero sites. |

### Validation, Scope & Change-Safety Codes

| Code | Where Raised | Trigger |
| --- | --- | --- |
| `UNIFI_INPUT_INVALID` | `internal/unifi`, `internal/broker`, `internal/firewall`, `internal/tools` | Invalid pagination (`offset < 0` or `limit` outside bounds), empty trace identifier, invalid edit/no-op edit, invalid/no-op reorder, missing or incompatible traffic-matching-list reference, invalid/no-op list update, malformed tool arguments, or proposal exceeding 32 KiB canonical JSON. |
| `UNIFI_TARGET_REFUSED` | `internal/policy`, `internal/firewall` | Target site/zone pair outside `scope.json`, rule in `protected_policy_ids`, `allow_reorder` disabled, reorder moves a protected policy, rule is not `USER_DEFINED` or sits at sentinel index `2147483647`, rule absent from user-defined ordering, or invalid approved proposal shape. |
| `UNIFI_RULE_UNSUPPORTED` | `internal/policy`, `internal/firewall`, `internal/tools` | Policy or traffic-list body violates the typed schema (unknown fields, invalid selector shape, invalid CIDR/IP/MAC/weekday/protocol combination, or unsupported legacy fields). |
| `UNIFI_POLICY_CHANGED` | `internal/firewall` | Live policy, traffic matching list, or zone-pair ordering drifted between preview and `Controller.Recheck`. No write is sent. |
| `UNIFI_SCAN_INCOMPLETE` | `internal/policy` | Full-site firewall policy scan failed, `totalCount` was missing/changing/excess (`> 2,000`), an entry was unreadable, a policy ID repeated across pages, or fetched count did not match `totalCount`. |
| `UNIFI_TRAFFIC_LIST_REFERENCED` | `internal/firewall` | Delete attempted while any policy references the list, or update attempted while a `SYSTEM_DEFINED`/derived/sentinel-index policy references it, or while a protected/out-of-scope policy references it without a matching `traffic_list_exceptions` entry. |

### Broker & Executor Grant/Outcome Codes

| Code | Where Raised | Trigger |
| --- | --- | --- |
| `UNIFI_BROKER_CONFIG` | `internal/broker` | Invalid `UNIFI_BROKER_URL` (must be single HTTPS origin), missing/unreadable mTLS cert/key/CA files, or invalid cert/key pair. |
| `UNIFI_BROKER_REFUSED` | `internal/broker` | Broker returned HTTP `400`, `401`, `403`, `404`, `409`, `413`, or `422`. |
| `UNIFI_BROKER_RATE_LIMITED` | `internal/broker` | Broker returned HTTP `429` (rate limit or pending-request cap) without reading or echoing response bodies. |
| `UNIFI_BROKER_UNSUPPORTED` | `internal/broker` | Broker returned HTTP `404` or `405` on `GET /v1/unifi/requests`, or HTTP `405` on `POST /v1/unifi/requests` (for example, submitting `policy_batch` to an older broker). |
| `UNIFI_BROKER_UNAVAILABLE` | `internal/broker` | Broker connection/TLS/redirect error or HTTP `5xx`. When returned after `POST /v1/unifi/requests`, the approval-request outcome is unknown (do not retry blindly; check pending requests first). |
| `UNIFI_BROKER_INVALID` | `internal/broker` | Broker response exceeded 64 KiB, was invalid/non-object JSON, mismatched `request_id`, or had invalid `approval_url`, outcome, queue (`> 20`), request list (`> 100`), or recovery proposal. When returned after `POST /v1/unifi/requests`, the approval-request outcome is unknown (do not retry blindly; check pending requests first). |
| `UNIFI_GRANT_REFUSED` | `internal/broker` | Invalid/missing Ed25519 signature, schema mismatch, `request_id`/`executor`/`proposal_digest` mismatch, or grant TTL outside `0 < ttl <= 90` s / not currently valid. |
| `UNIFI_GRANT_EXPIRED` | `internal/firewall` | Grant expired between `broker.VerifyClaim` and controller write (after `Controller.Recheck`). |
| `UNIFI_VERIFIED` | `internal/firewall` | Outcome code for `state: "succeeded"` after `Controller.ReadBack` matched approved state and exact ordering. |
| `UNIFI_READBACK_UNVERIFIED` | `internal/firewall` | Outcome code for `state: "uncertain"` when write or read-back failed, lost ID, step `0` of a `policy_batch` failed before verifying any step, or observed controller state did not match the approved proposal. |
| `UNIFI_BATCH_PARTIAL_UNCERTAIN` | `internal/firewall` | Outcome code for `state: "uncertain"` when a `policy_batch` verified at least one step or completed all steps and then halted/failed/expired/panicked on a later step or final `after_order`. Zero automatic retries or rollbacks are performed; `result.batch` carries verified-only IDs and per-step statuses. |

### Named Startup Configuration Errors (Exit Code `2`, `#55`)

Startup errors from `cmd/unifi-agent-mcp` and `cmd/unifi-firewall-executor` format strictly as:

```text
<STABLE_CODE>: <SETTING_NAME>: <fixed short reason>
```

without echoing caller input, file paths, or secret values. Prefixes include `UNIFI_MCP_CONFIG`, `UNIFI_EXECUTOR_CONFIG`, `UNIFI_API_NOT_CONFIGURED`, `UNIFI_BROKER_CONFIG`, and `UNIFI_TLS_FAILED`.

### One-Shot Executor Exit Codes (`#56`)

When `UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS` is unset:

- `0`: broker queue empty, or every request finished `succeeded` or `refused` with no broker/grant/report errors.
- `1`: broker unreachable, per-request error (`claim`/`grant`/`recovery`/`report`), or any request finished `failed` or `uncertain` in `execute` or `reconcile` (remaining items in the bounded queue are still drained before exiting).
- `2`: startup configuration error.

Daemon mode (`UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS=1..60`) keeps polling across transient broker/API errors, reports `STATUS=broker=...`, and exits non-zero only on unexpected fatal non-API errors (omitting `WATCHDOG=1` and `STOPPING=1` so `systemd` restarts it).

## Measured Footprint & Performance (Linux `amd64`, PR `#80`)

| Metric | Measured Value |
| --- | --- |
| `unifi-agent-mcp --version` cold start | `3.43 ms` median |
| `unifi-firewall-executor --version` cold start | `2.94 ms` median |
| `stdio` `initialize` + `tools/list` | `4.22 ms` median |
| `unifi-agent-mcp` (`stdio`) idle RSS / peak RSS (1 `unifi_config_map`) | `10.73 MiB` / `13.19 MiB` |
| `unifi-agent-mcp` (`http`) idle RSS / peak RSS (1 `unifi_config_map`) | `10.59 MiB` / `12.96 MiB` |
| `unifi-firewall-executor` daemon idle RSS / peak RSS (after 1st poll) | `9.50 MiB` / `9.50 MiB` |
| Packaging & runtime | Static `CGO_ENABLED=0` Go `1.27.5` binaries in 6-platform PyPI wheels (`linux`/`darwin`/`windows` × `amd64`/`arm64`), standalone `tar.gz`/`.zip` archives, and multi-arch GHCR OCI image (`ghcr.io/mikomiel/unifi-agent-mcp`), no Python runtime overhead |
| HTTP transport | Shared persistent `http.Transport` with `Proxy: nil`, TLS 1.2+, leaf pin, redirect refusal, 1 MiB cap |
| Detail fetches | Bounded concurrent (`MaxDetailConcurrency = 4`) |
| Policy filtering | Server-side `?filter=` with automatic client-side fallback on HTTP `400` or `404` |
| Response & page bounds | `PageLimit = 200`, `MaxItemsPerFamily = 2,000`, `MaxResponseBytes = 1 MiB` |
