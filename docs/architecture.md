# Architecture

UniFi Agent MCP separates **inspection**, **operator approval**, and **controller mutation** so an AI agent never holds a UniFi write credential in the recommended deployment model.

> **Version status legend**
> - **Shipped (v0.5.1, Python):** Implemented in `src/unifi_agent_mcp/` today (`unifi-agent-mcp` and `unifi-firewall-executor`).
> - **Planned (Go v1):** Tracked in upcoming roadmap issues (`#44` Go migration & static wheels, `#46` v11 diagnostic tools & MCP annotations, `#47` Mode 3 Unsafe Direct opt-in, `#48` extended selectors, structured logs, and broker alignment). Planned features are explicitly labeled and are **not** present in v0.5.1.

For step-by-step installation and `systemd` setup, see [deployment.md](deployment.md). For endpoint mappings and controller quirks, see [unifi-api-reference.md](unifi-api-reference.md). For day-2 recovery procedures, see [runbooks.md](runbooks.md).

## Trust Boundaries & Security Modes

Every mode targets the official UniFi Network Integration API over HTTPS (system trust store by default, or one pinned leaf certificate via `UNIFI_NETWORK_PINNED_CERT_FILE`).

| Mode | Status | Recommended Use | Controller Credential in MCP | Write Path | Write Approval |
| --- | --- | --- | --- | --- | --- |
| **Mode 1: Read-Only** (default) | Shipped (v0.5.1) | Safe default for inspection and diagnostics | Viewer API key (`UNIFI_NETWORK_API_KEY*`) | None (no write tools registered) | N/A |
| **Mode 2: Passkey 2FA via `privilege-broker`** | Shipped (v0.5.1) | Production / homelab firewall & list changes | Viewer API key only; Site Admin write key isolated in `unifi-firewall-executor` | Separate `unifi-firewall-executor` verifies Ed25519 grant | Operator WebAuthn passkey ceremony bound to canonical proposal SHA-256 |
| **Mode 3: Opt-In Unsafe Direct ("YOLO")** | **Planned (Go v1, `#47`)** | Disposable labs or explicit single-operator risk acceptance (**not recommended**) | Site Admin write key directly in MCP process | Direct from MCP process to controller | None (double opt-in + guardrails + audit log) |

### Mode 1: Read-Only (Default, Shipped v0.5.1)

When `UNIFI_FIREWALL_SCOPE_FILE` is unset, `unifi-agent-mcp`:

- Registers only the four inspection tools (`unifi_config_map`, `unifi_active_clients`, `unifi_firewall_policies`, `unifi_trace_endpoint`).
- Uses `stdio` by default (`UNIFI_MCP_TRANSPORT` also accepts `http`, `sse`, or `streamable-http` on loopback, or non-loopback only with `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1`).
- Refuses startup (exit code `2`) if any `UNIFI_MCP_READ_TOKEN*` or `UNIFI_MCP_REQUEST_TOKEN*` variable is set.
- Issues fixed `GET` requests under `/v1/` only.

### Mode 2: Passkey 2FA via `privilege-broker` (Recommended for Writes, Shipped v0.5.1)

Setting `UNIFI_FIREWALL_SCOPE_FILE` enables eight approval-request/status tools alongside inspection, backed by [privilege-broker](https://github.com/mikomiel/privilege-broker) `0.4.0` or later. Two distinct OS accounts hold non-overlapping credentials:

- **`unifi-firewall-mcp`** (requester process):
  - Holds only the read-only **Viewer** API key (`UNIFI_NETWORK_API_KEY` or `UNIFI_NETWORK_API_KEY_FILE`) and its requester mTLS client cert/key.
  - Cannot read the write key, executor mTLS key, or sign grants.
  - Validates requests against `scope.json` and builds canonical previews, then submits proposals to the broker. Never writes to the controller.
  - Serves either:
    - **Bearer-token loopback mode (default):** binds strictly to `127.0.0.1`, `::1`, or `localhost` over an HTTP transport (`streamable-http`, `http`, or `sse`), enforcing distinct >=32-character `UNIFI_MCP_READ_TOKEN*` (inspection) and `UNIFI_MCP_REQUEST_TOKEN*` (adds `unifi:firewall-request` scope).
    - **Isolated approval-endpoint mode (`UNIFI_MCP_ISOLATED_APPROVAL=1`):** omits MCP bearer tokens and refuses startup if any `UNIFI_MCP_*_TOKEN*` variable is set or if binding non-loopback without `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1`. Network admission (for example, `nftables` allowlisting `198.51.100.10` / `198.51.100.20`) must restrict the port to authorized requesters.
- **`privilege-broker` (`0.4.0+`)** (approval & grant authority):
  - Enforces independent requester/executor mTLS identities, `executor_sources` IP allowlists, and its mirrored `UNIFI_BROKER_POLICY_FILE` (`targets`, `allow_reorder`, `traffic_list_sites`).
  - Presents a WebAuthn passkey ceremony showing the proposal summary and binds approval to the SHA-256 digest of the canonical JSON proposal.
  - Issues short-lived Ed25519 grants (`unifi-firewall-approval.v1`, TTL <= `90` seconds).
- **`unifi-firewall-executor`** (trusted write process):
  - Holds the **Network Site Admin** write key (`UNIFI_NETWORK_WRITE_KEY` or `UNIFI_NETWORK_WRITE_KEY_FILE`), its own executor mTLS client cert/key, the pinned Ed25519 SSH signing public key (`UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE`), and `scope.json`.
  - Runs once per invocation by default, or as a polling daemon when `UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS` is `1`–`60` (with `systemd` `READY=1`, `WATCHDOG=1`, `STOPPING=1`).
  - Verifies the Ed25519 signature, request ID, executor identity, proposal SHA-256 digest, and validity window before re-checking live controller state against `scope.json` and the approved proposal.
  - Applies exactly one write and performs post-write read-back verification.

### Mode 3: Opt-In Unsafe Direct / YOLO (Planned Go v1, `#47`)

> **Planned — not present in v0.5.1.**

Mode 3 is designed for environments where a human operator explicitly accepts autonomous direct writes without per-change passkey approval:

- **Double opt-in required:** both CLI flag `--unsafe-direct-writes` **and** environment variable `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK`. Missing either half or combining Mode 3 with `UNIFI_BROKER_URL` fails closed with exit code `2`.
- **Fail-closed transport / auth surface:** `stdio` or loopback HTTP by default; refuses non-loopback HTTP unless `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1` is explicitly set; refuses `UNIFI_MCP_READ_TOKEN*` and `UNIFI_MCP_REQUEST_TOKEN*`.
- **Optional scope waiver (`--unsafe-direct-unscoped`):**
  - *Without* `UNIFI_FIREWALL_SCOPE_FILE`: waives `targets`, `traffic_list_sites`, `allow_reorder`, and `traffic_list_exceptions` scope gates while keeping schema validation, `UNIFI_SCAN_INCOMPLETE` fail-closed scans, system/derived/default-index refusals, hard blocks, and read-back verification.
  - *With* `UNIFI_FIREWALL_SCOPE_FILE`: loads `PolicyScope`, waives `targets` and `traffic_list_sites`, and continues honoring `protected_policy_ids`, `allow_reorder`, and `traffic_list_exceptions`.
- **Unmistakable audit trail:** startup warning on `stderr` plus a structured non-secret JSON audit record (`unifi.direct.outcome`) for every mutation attempt.
- **Preserved guardrails:** canonical schema validation, `PolicyScope.protected_policy_ids` when `scope.json` is provided (device/port denylists such as `protected_device_ids` / `protected_ports` do not exist in v0.5.1 `PolicyScope`, which uses `extra="forbid"`, and are deferred until device/PoE mutation tools land in `#50`), fail-closed traffic-list reference scans (`UNIFI_SCAN_INCOMPLETE`), and post-write read-back verification.
- **Hard-blocked in every mode (1, 2, and 3):** modifying or deleting `SYSTEM_DEFINED` rules, default-index (`2147483647`) rules, VLAN/network deletion, firewall zone deletion, device unadoption, and Wi-Fi passphrase/PSK disclosure.
- **MCP annotations:** direct-write tools will declare `readOnlyHint: false` and `destructiveHint: true`.

## Data-Flow Diagrams

### 1. Inspection Read Path (Mode 1 & Mode 2)

```mermaid
flowchart LR
    Agent["MCP Client<br/>(stdio or HTTP)"] -->|"tool call"| MCP["unifi-agent-mcp<br/>(Viewer API key)"]
    MCP -->|"GET /v1/... + X-API-Key<br/>TLS + optional leaf pin<br/>no redirects, 1 MiB cap"| Ctrl["UniFi Controller<br/>controller.example.test"]
    Ctrl -->|"JSON page (<= 200 items/page)"| MCP
    MCP -->|"allowlisted JSON<br/>schema: unifi-read.v1"| Agent
```

- Over HTTP transports, `GET /health` returns `200 {"status": "ok", "service": "unifi-agent-mcp"}` without authentication.
- Proxy environment variables are explicitly disabled (`urllib.request.ProxyHandler({})`) so credentials never traverse an HTTP proxy.

### 2. Broker Approval & Executor Write Path (Mode 2)

```mermaid
sequenceDiagram
    autonumber
    participant Agent as MCP Client
    participant MCP as unifi-firewall-mcp<br/>(Viewer key + requester mTLS)
    participant Broker as privilege-broker 0.4.0+<br/>(broker.example.test)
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
        Exec->>Broker: GET /v1/unifi/work<br/>X-UniFi-Executor-Capabilities: policy,reorder,traffic_list
        Broker-->>Exec: {request_ids: [...], recover_ids: [...]}
    end
    Exec->>Broker: POST /v1/unifi/requests/{id}/claim<br/>X-UniFi-Executor-Capabilities: policy,reorder,traffic_list
    Broker-->>Exec: {proposal, grant (<= 90s), signature (Ed25519)}
    Exec->>Exec: verify_claim() (sig, digest, identity, request_id, TTL)
    Exec->>Ctrl: recheck() live state vs scope.json & approved proposal
    alt State drifted or expired
        Exec->>Broker: POST /v1/unifi/requests/{id}/result {state: "refused", code}
    else Pre-checks match
        Exec->>Ctrl: Single write (POST / PUT / DELETE)
        Exec->>Ctrl: read_back() exact state & ordering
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
    Fetch --> Scope["scope.check_proposal(proposal)"]
    Scope --> ReadBack["read_back(controller, proposal, observed_id)<br/>GET only — NEVER replays write"]
    ReadBack -->|"Matches approved state"| Succeeded["Report succeeded / UNIFI_VERIFIED<br/>emit unifi.executor.outcome (phase: reconcile)"]
    ReadBack -->|"Mismatch, error, or unknown ID<br/>(e.g. create lost before ID returned)"| Uncertain["Report uncertain / UNIFI_READBACK_UNVERIFIED<br/>emit unifi.executor.outcome (phase: reconcile)"]
```

For `create` and `traffic_list_create`, if the initial write response was lost before the new resource UUID was captured, `observed_id` is `None`; `reconcile()` reports `uncertain` / `UNIFI_READBACK_UNVERIFIED` and requires operator inspection (see [runbooks.md](runbooks.md#4-executor-recovery-after-uncertain-unifi_readback_unverified)).

## `unifi-read.v1` Response Envelope

All shipped inspection tools return a versioned JSON envelope (`API_SCHEMA = "unifi-read.v1"`):

```json
{
  "schema": "unifi-read.v1",
  "observed_at": "2026-12-23T20:00:00.000000+00:00",
  "controller": {
    "application_version": "10.x.y"
  },
  "partial": false,
  "unavailable_relations": [],
  "truncated": false
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | `string` | Always `"unifi-read.v1"`. |
| `observed_at` | `string` | UTC ISO-8601 timestamp generated when the envelope is assembled. |
| `controller` | `object` | Contains `application_version` from `GET /v1/info` (`null` if omitted by controller). |
| `partial` | `boolean` | `true` whenever `unavailable_relations` is non-empty, detail enrichment returned HTTP `404`, or `truncated` is `true`. |
| `unavailable_relations` | `string[]` | Sorted list of degraded relations (see [unifi-api-reference.md](unifi-api-reference.md#minimum-controller-versions--graceful-degradation)). |
| `truncated` | `boolean` | `true` when any paged family exceeded `2,000` items, an ordering array exceeded `2,000` IDs, nested selector/list items exceeded `200`, `unifi_active_clients` has more matches past `offset + limit`, or `unifi_trace_endpoint` capped matches at `20`. |

Inspection responses pass through strict field allowlists (including `_FILTER_KEYS` for nested policy selectors). Unlisted fields are silently dropped so secret or unexpected controller fields are never exposed.

## Protocol Contracts & Bounds

### Capability Negotiation

On `GET /v1/unifi/work`, `GET /v1/unifi/requests/{id}/recovery`, and `POST /v1/unifi/requests/{id}/claim`, `unifi-firewall-executor` sends:

```text
X-UniFi-Executor-Capabilities: policy,reorder,traffic_list
```

- `privilege-broker` treats an executor that omits this header as supporting only `policy`.
- Operations requiring `reorder` or `traffic_list` are queued, claimed, and recovered only for executors advertising the matching capability.
- Result payloads carry exactly the observed ID matching the operation family:
  - Policy operations (`create`, `update`, `delete`): `observed_policy_id` (UUID or `null`).
  - Traffic matching list operations (`traffic_list_*`): `observed_list_id` (UUID or `null`).
  - Reorder operations (`reorder`): no observed ID field.

### Canonical JSON, Proposal, Response & Grant Bounds

| Control | Value | Owner / Source |
| --- | --- | --- |
| Canonical JSON encoding | `sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=True`, `allow_nan=False` | `broker.canonical_json()` |
| Maximum proposal size | **32 KiB** (`32,768` bytes canonical JSON) | Client (`UNIFI_INPUT_INVALID`) & broker (`HTTP 413` → `UNIFI_BROKER_REFUSED`) |
| Maximum broker response size | **64 KiB** (`65,536` bytes) | `broker.py` (`UNIFI_BROKER_INVALID`) |
| Maximum controller response size | **1 MiB** (`1,048,576` bytes) | `network_api.py` (`UNIFI_RESPONSE_INVALID`) |
| Controller request timeout | `1`–`60` s (default `10` s) | `UNIFI_NETWORK_TIMEOUT_SECONDS` |
| Broker request timeout | `10` s fixed | `broker.py` |
| Broker work / recovery queue bound | Max `20` IDs per list | `broker.py` & `privilege-broker` |
| Broker pending-request cap | Max `10` undecided requests per mTLS identity | `privilege-broker` (`HTTP 429`) |
| Broker request decision TTL | `300` s (5 minutes) | `privilege-broker` |
| Broker pickup window after approval | `90` s | `privilege-broker` |
| Ed25519 grant schema | `unifi-firewall-approval.v1` | `executor._Grant` |
| Ed25519 grant validity window | `0 < expires_at - issued_at <= 90` s, and `issued_at <= now < expires_at` | `executor.verify_claim()` |
| Grant fields verified | `schema`, `request_id`, `proposal_digest` (SHA-256 hex of canonical JSON proposal), `executor`, `issued_at`, `expires_at` + base64url Ed25519 signature over canonical JSON `grant` | `executor.verify_claim()` |
| Executor poll interval (daemon mode) | `1`–`60` s (optional; unset = one-shot drain) | `UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS` |

### Structured Executor Outcome Logs

For each executed or reconciled request, `unifi-firewall-executor` emits one non-secret single-line JSON record on `stderr`:

```json
{"code":"UNIFI_VERIFIED","event":"unifi.executor.outcome","observed_policy_id":"a4000000-0000-4000-8000-000000000001","operation":"create","phase":"execute","request_id":"a5000000-0000-4000-8000-000000000001","state":"succeeded"}
```

- `phase`: `"execute"` or `"reconcile"`.
- `state`: `"succeeded"`, `"refused"`, or `"uncertain"`.
- `observed_policy_id` / `observed_list_id`: included only when non-empty.
- **Planned (Go v1, `#48`):** adds `level` (`info`/`warning`/`error`) to `unifi.executor.outcome` and emits structured `unifi.executor.error` (`level`, `code`, `request_id`) instead of plain-text error lines.

## Stable Error & Outcome Code Catalog

All error codes below are verified against `src/unifi_agent_mcp/` in v0.5.1 (except `UNIFI_BROKER_RATE_LIMITED` and `UNIFI_BROKER_UNSUPPORTED`, which are explicitly marked planned).

### Controller & Transport Errors

| Code | Where Raised | Trigger |
| --- | --- | --- |
| `UNIFI_API_NOT_CONFIGURED` | `network_api.py` | Missing/invalid `UNIFI_NETWORK_URL` (must be HTTPS without username/query/fragment), empty API key, or timeout outside `1`–`60` s. |
| `UNIFI_TLS_FAILED` | `network_api.py`, `server.py` | Empty/unreadable/invalid leaf certificate pin, more than one PEM certificate block in `UNIFI_NETWORK_PINNED_CERT_FILE`, or TLS verification failure. |
| `UNIFI_AUTH_FAILED` | `network_api.py` | Controller returned HTTP `401` or `403`. |
| `UNIFI_API_UNSUPPORTED` | `network_api.py` | Non-`/v1/` or `..` path refused locally, or controller returned HTTP `404` (used to trigger graceful degradation for optional relations). |
| `UNIFI_RATE_LIMITED` | `network_api.py` | Controller returned HTTP `429`. |
| `UNIFI_UPSTREAM_UNAVAILABLE` | `network_api.py` | Controller redirect refused (`3xx`), network/connection failure, or other non-2xx HTTP status (for example `5xx`). |
| `UNIFI_RESPONSE_INVALID` | `network_api.py` | Response exceeded 1 MiB, invalid UTF-8/JSON, non-object JSON, non-list `data` field, or controller returned zero sites. |

### Validation, Scope & Change-Safety Codes

| Code | Where Raised | Trigger |
| --- | --- | --- |
| `UNIFI_INPUT_INVALID` | `network_api.py`, `broker.py`, `firewall.py` | Invalid pagination (`offset < 0` or `limit` outside `1`–`200`), empty trace identifier, invalid edit/no-op edit, invalid/no-op reorder, missing or incompatible traffic-matching-list reference, invalid/no-op list update, or proposal exceeding 32 KiB canonical JSON. |
| `UNIFI_TARGET_REFUSED` | `firewall.py` | Target site/zone pair outside `scope.json`, rule in `protected_policy_ids`, `allow_reorder` disabled, reorder moves a protected policy, rule is not `USER_DEFINED` or sits at sentinel index `2147483647`, rule absent from user-defined ordering, or invalid approved proposal shape. |
| `UNIFI_RULE_UNSUPPORTED` | `firewall.py`, `traffic_lists.py`, `server.py`, `executor.py` | Existing controller policy or list uses fields/selectors outside the v0.5.1 closed subset (domain, region, application, site-to-site tunnel, ICMP type filters, unknown fields), or pydantic validation failure at the tool/executor boundary. |
| `UNIFI_POLICY_CHANGED` | `firewall.py` | Live policy, traffic matching list, or zone-pair ordering drifted between the approved preview and executor `recheck()`. No write is sent. |
| `UNIFI_SCAN_INCOMPLETE` | `traffic_lists.py` | Full-site firewall policy scan failed, `totalCount` was missing/changing/excess (`> 2,000`), an entry was unreadable, a policy ID repeated across pages, or fetched count did not match `totalCount`. |
| `UNIFI_TRAFFIC_LIST_REFERENCED` | `firewall.py` | Delete attempted while any policy references the list, or update attempted while a `SYSTEM_DEFINED`/derived/sentinel-index policy references it, or while a protected/out-of-scope policy references it without a matching `traffic_list_exceptions` entry. |

### Broker & Executor Grant/Outcome Codes

| Code | Status | Where Raised | Trigger |
| --- | --- | --- | --- |
| `UNIFI_BROKER_CONFIG` | Shipped (v0.5.1) | `broker.py` | Invalid `UNIFI_BROKER_URL` (must be single HTTPS origin), missing mTLS cert/key paths, or invalid SSL context/cert chain. |
| `UNIFI_BROKER_REFUSED` | Shipped (v0.5.1) | `broker.py` | Broker returned HTTP `400`, `401`, `403`, `404`, `409`, `413`, or `422`. |
| `UNIFI_BROKER_UNAVAILABLE` | Shipped (v0.5.1) | `broker.py` | Broker connection/TLS/redirect error, HTTP `5xx`, or (in v0.5.1) HTTP `429`. |
| `UNIFI_BROKER_RATE_LIMITED` | **Planned (Go v1, `#48`)** | Go broker client | Broker returned HTTP `429` (rate limit or pending-request cap) without leaking response bodies. |
| `UNIFI_BROKER_UNSUPPORTED` | **Planned (Go v1, `#48`)** | Go broker client | Older broker lacks `GET /v1/unifi/requests` (returns HTTP `404`/`405`). |
| `UNIFI_BROKER_INVALID` | Shipped (v0.5.1) | `broker.py` | Broker response exceeded 64 KiB, was invalid/non-object JSON, mismatched `request_id`, or had invalid `approval_url`, outcome, queue (`> 20`), or recovery proposal. |
| `UNIFI_GRANT_REFUSED` | Shipped (v0.5.1) | `executor.py` | Invalid/missing Ed25519 signature, schema mismatch, `request_id`/`executor`/`proposal_digest` mismatch, or grant TTL outside `0 < ttl <= 90` s / not currently valid. |
| `UNIFI_GRANT_EXPIRED` | Shipped (v0.5.1) | `executor.py` | Grant expired between `verify_claim()` and controller write (after `recheck()`). |
| `UNIFI_VERIFIED` | Shipped (v0.5.1) | `executor.py` | Outcome code for `state: "succeeded"` after `read_back()` matched approved state and exact ordering. |
| `UNIFI_READBACK_UNVERIFIED` | Shipped (v0.5.1) | `executor.py` | Outcome code for `state: "uncertain"` when write or read-back failed, lost ID, or observed controller state did not match the approved proposal. |

### CLI Startup Configuration Prefixes (Exit Code `2`)

- `UNIFI_MCP_CONFIG`: unreadable file or invalid transport/token/isolated-approval configuration (`server.py`).
- `UNIFI_EXECUTOR_CONFIG`: missing/invalid identity, interval, Ed25519 key, scope file, pinned cert, or write key (`executor.py`).

## Memory & Performance Architecture

| Characteristic | Current Python (v0.5.1, Shipped) | Planned Go v1 (`#44`, `#46`) |
| --- | --- | --- |
| Packaging & runtime | Python `>= 3.12`, `fastmcp`, `pydantic`, `cryptography` | Static `CGO_ENABLED=0` binaries (`go-sdk` + stdlib) shipped as 4-platform PyPI wheels (`linux`/`darwin` × `amd64`/`arm64`) |
| Systemd `MemoryMax` guidance | `512M` (`unifi-firewall-mcp`), `256M` (`unifi-firewall-executor`) in [`docs/examples/`](examples/) | Target idle RSS `<= 20 MiB` (~10–15 MiB typical) per binary |
| Cold start | Python interpreter + dependency imports | Target ~10 ms cold start |
| HTTP transport | Stdlib `urllib.request` per call; no connection pooling | Shared persistent `http.Transport` with TLS leaf pin, redirect refusal, 1 MiB cap |
| Detail fetches | Sequential per-network / per-device `GET` | Bounded concurrent detail fetches |
| Policy filtering | Fetches all pages (`<= 2,000`), filters client-side | Server-side `?filter=` with automatic client-side fallback |
| Response & page bounds | `PAGE_LIMIT = 200`, `MAX_ITEMS_PER_FAMILY = 2,000`, `MAX_RESPONSE_BYTES = 1 MiB` | Preserved (contract parity verified by `tests/contract/`) |
