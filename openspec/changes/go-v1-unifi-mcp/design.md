# Design

## Context

`unifi-agent-mcp` v0.5.1 (`origin/main` `de9ec0d160e6f4e7207a9022f91b299fb43872c4`) is a Python package (`pyproject.toml`: `cryptography>=44`, `fastmcp>=4,<5`, `pydantic>=2,<3`) exposing two entrypoints: `unifi-agent-mcp` and `unifi-firewall-executor`.

### v0.5.1 Baseline Contract Preserved

- **Envelope schema:** `unifi-read.v1` with `schema`, `observed_at`, `controller.application_version`, `partial`, `unavailable_relations` (sorted), `truncated`.
- **Bounds:** `PAGE_LIMIT = 200`, `MAX_SELECTOR_ITEMS = 200`, `MAX_ITEMS_PER_FAMILY = 2000`, `MAX_RESPONSE_BYTES = 1048576` (1 MiB controller), broker `_MAX_RESPONSE = 65536` (64 KiB), `REQUEST_TIMEOUT_SECONDS = 10` (configurable `1..60`), `MAX_PROPOSAL_BYTES = 32768` (32 KiB canonical JSON), `_DEFAULT_RULE_INDEX = 2147483647`, executor queue cap `20` IDs per list, poll interval `1..60` seconds.
- **Existing 12 tools:**
  - Read-only (4): `unifi_config_map`, `unifi_active_clients`, `unifi_firewall_policies`, `unifi_trace_endpoint`.
  - Approval (8): `unifi_firewall_create_request`, `unifi_firewall_update_request`, `unifi_firewall_delete_request`, `unifi_firewall_reorder_request`, `unifi_traffic_list_create_request`, `unifi_traffic_list_update_request`, `unifi_traffic_list_delete_request`, `unifi_firewall_request_status`.
- **Existing error codes (all preserved):** `UNIFI_API_NOT_CONFIGURED`, `UNIFI_API_UNSUPPORTED`, `UNIFI_AUTH_FAILED`, `UNIFI_BROKER_CONFIG`, `UNIFI_BROKER_INVALID`, `UNIFI_BROKER_REFUSED`, `UNIFI_BROKER_UNAVAILABLE`, `UNIFI_EXECUTOR_CONFIG`, `UNIFI_GRANT_EXPIRED`, `UNIFI_GRANT_REFUSED`, `UNIFI_INPUT_INVALID`, `UNIFI_MCP_CONFIG`, `UNIFI_POLICY_CHANGED`, `UNIFI_RATE_LIMITED`, `UNIFI_READBACK_UNVERIFIED`, `UNIFI_RESPONSE_INVALID`, `UNIFI_RULE_UNSUPPORTED`, `UNIFI_SCAN_INCOMPLETE`, `UNIFI_TARGET_REFUSED`, `UNIFI_TLS_FAILED`, `UNIFI_TRAFFIC_LIST_REFERENCED`, `UNIFI_UPSTREAM_UNAVAILABLE`, `UNIFI_VERIFIED`.
- **New error codes added in v1:** `UNIFI_BROKER_RATE_LIMITED` (HTTP `429` from broker), `UNIFI_BROKER_UNSUPPORTED` (HTTP `404`/`405` on `GET /v1/unifi/requests` from older brokers).
- **Existing `privilege-broker` 0.4.0+ protocol (verified against `privilege-broker/privilege_broker/unifi.py`):**
  - Routes present in `inspect-main`: `POST /v1/unifi/requests` (`60/minute`, HTTP `201`, HTTP `429` when pending count `>= 10`), `GET /v1/unifi/requests/{request_id}` (`60/minute`), `GET /v1/unifi/work` (`120/minute`), `GET /v1/unifi/requests/{request_id}/recovery` (`60/minute`), `POST /v1/unifi/requests/{request_id}/claim` (`60/minute`), `POST /v1/unifi/requests/{request_id}/result` (`60/minute`).
  - Header: single `X-UniFi-Executor-Capabilities: policy,reorder,traffic_list` on work, claim, and recovery calls (repeated or unknown token triggers HTTP `400`).
  - Grant schema: `unifi-firewall-approval.v1`, fields `schema`, `request_id`, `proposal_digest`, `executor`, `issued_at`, `expires_at` (`0 < expires_at - issued_at <= 90`, `issued_at <= now < expires_at`), signed with OpenSSH Ed25519 key over canonical JSON, URL-safe base64 signature (unpadded or padded tolerated; standard base64url accepted).
  - Result schema (`UniFiResult`): `state` in `{"succeeded", "refused", "failed", "uncertain"}`, `code` matching `^[A-Z][A-Z0-9_]{0,63}$`, mutually exclusive `observed_policy_id` (policy ops only) and `observed_list_id` (traffic-list ops only), neither allowed on `reorder`.
  - Proposal schema: `UniFiPolicyProposal.before` and `after` accept open `dict[str, JsonValue]`, so extended v10.6+/v11.1 selectors pass broker validation without breaking `privilege-broker` 0.4.0.
  - **Gap identified in `privilege-broker` `inspect-main`:** `GET /v1/unifi/requests` does not yet exist. FastAPI responds with HTTP `405 Method Not Allowed` when only `POST` is registered on that path (older or custom proxies may return `404`).

## Decisions

### 1. Go Module, Dependencies, and Repository Layout (Refs #44)

Model the module structure and CI discipline on `mikomiel/vikunja-agent-mcp`:

- `go.mod`: `go 1.27.5`. The core packages (`internal/{runtime,unifi,policy,broker,firewall}`) and `cmd/unifi-firewall-executor` use the Go 1.27.5 standard library only (zero external dependencies) for HTTP, TLS, Ed25519, IP/CIDR parsing (`net/netip`), CLI flags (`flag`), Unix datagram sockets (`net`), and canonical JSON encoding. The single direct dependency `github.com/modelcontextprotocol/go-sdk v1.9.1` is required only when wiring `internal/tools` and `cmd/unifi-agent-mcp`.
- Keep `internal/` boundaries narrow and single-owner:
  - `cmd/unifi-agent-mcp/main.go`: CLI parsing (`--help`, `--version`, `--unsafe-direct-writes`, `--unsafe-direct-unscoped`), mode resolution, server startup, `sd_notify`.
  - `cmd/unifi-firewall-executor/main.go`: CLI parsing (`--help`, `--version`), one-shot drain default, opt-in daemon polling loop (`UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS=1..60`), `sd_notify`.
  - `internal/runtime/`: `*_FILE` secret resolution (mutually exclusive with direct env var, rejects empty/unreadable files with exit `2`), strict ASCII int/bool parsers, named configuration errors (`#55`: `<STABLE_CODE>: <SETTING_NAME>: <fixed short reason>`), `SystemdNotifier` (`READY=1`, `WATCHDOG=1`, `STOPPING=1`), version lookup (`-ldflags` override falling back to `debug.ReadBuildInfo()`), structured JSON stderr logger.
  - `internal/unifi/`: shared persistent `http.Transport`, leaf-cert pinning, redirect refusal, 1 MiB response cap, bounded concurrent detail fetches, pagination (`get_all`), `?filter=` query builder with fallback, 9 read-only builders and secret-free allowlists.
  - `internal/policy/`: canonical JSON serializer, extended v10.6+/v11.1 firewall selector types, `PolicyScope`, `CreateRule`/`EditRule`/`RuleOrder`, `TrafficListBody`, fail-closed `scan_references`, hard-blocked operation checks, read-back normalization and comparison.
  - `internal/broker/`: mTLS `http.Transport`, `X-UniFi-Executor-Capabilities`, 64 KiB cap, 32 KiB canonical proposal cap, HTTP `429` -> `UNIFI_BROKER_RATE_LIMITED`, `GET /v1/unifi/requests` with `404`/`405` -> `UNIFI_BROKER_UNSUPPORTED`, OpenSSH Ed25519 public key parser + grant verifier.
  - `internal/firewall/`: shared `Controller` operations (`create`, `update`, `delete`, `reorder`, `traffic_list_*`, `recheck`, `send`, `read_back`) consumed by both Mode 2 (`unifi-firewall-executor`) and Mode 3 (direct engine in `unifi-agent-mcp`).
  - `internal/tools/`: MCP server registration for Modes 1/2/3, MCP 2026-07-28 `ToolAnnotations`, constant-time SHA-256 bearer-token auth middleware, isolated approval toggle, `GET /health`, stdio and HTTP (`streamable-http`, `http`, `sse`) transports.
- **Note on reference worktree parity:** `mikomiel/vikunja-agent-mcp` (`inspect-main`) provides the `go.mod`, `cmd/`, `internal/`, `ci.yml`, `dependabot.yml`, and `tests/contract/` patterns, but does **not** yet contain `scripts/build_wheels.py` or a Go `release.yml`. Those two artifacts are specified fresh below to meet #44.

### 2. Byte-Exact Canonical JSON Compatibility

Go's `encoding/json` escapes `<`, `>`, and `&` as `\u003c`, `\u003e`, and `\u0026` by default, whereas Python's `json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True, allow_nan=False)` leaves `<`, `>`, `&` literal, escapes non-ASCII code points as lowercase `\uXXXX` (UTF-16 surrogate pairs above `U+FFFF`), sorts object keys lexicographically by Unicode code point, rejects `NaN`/`Inf`, and serializes whole floats consistently.

Because `privilege-broker` hashes the canonical JSON proposal with SHA-256 and signs canonical JSON grants with Ed25519, `internal/policy/canonical.go` MUST implement a dedicated canonical JSON encoder (with HTML escaping disabled, `ensure_ascii=true`, sorted keys, zero extra whitespace, `NaN`/`Inf` rejection) verified by cross-language golden test vectors generated from Python v0.5.1 `broker.canonical_json`.

### 3. Shared Transport Efficiency, TLS Pinning, and `sd_notify` (Refs #44)

- **Persistent `http.Transport`:** One `*http.Client` per `unifi.Client` and one per `broker.Client`:
  - `Proxy: nil` (never follows `HTTP_PROXY`/`HTTPS_PROXY`, keeping credentials on the configured origin).
  - `MaxIdleConnsPerHost: 8`, `IdleConnTimeout: 90s`, `ForceAttemptHTTP2: true`, `TLSHandshakeTimeout: timeout`.
  - `CheckRedirect` always returns `http.ErrUseLastResponse`; 3xx controller responses fail with `UNIFI_UPSTREAM_UNAVAILABLE`, and 3xx broker responses fail with `UNIFI_BROKER_UNAVAILABLE`.
  - Response reads use `io.LimitReader(resp.Body, limit+1)` (`1 MiB` controller, `64 KiB` broker) and fail with `UNIFI_RESPONSE_INVALID` / `UNIFI_BROKER_INVALID` if exceeded.
  - Reject any controller path that does not start with `/v1/` or contains `..` (`UNIFI_API_UNSUPPORTED`).
- **Controller TLS leaf-certificate pinning (`UNIFI_NETWORK_PINNED_CERT_FILE`):**
  - Require exactly one PEM `CERTIFICATE` block; fail closed with `UNIFI_TLS_FAILED` on empty file, invalid PEM, or multiple blocks.
  - Parse the leaf `x509.Certificate`, configure `tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}` solely with a custom `VerifyPeerCertificate` that enforces exact DER byte equality against the pinned leaf certificate AND verifies `notBefore <= now <= notAfter`. This supports self-signed controllers without an IP SAN while refusing any unpinned certificate or expired pin.
  - Without a pin file, use the system root store with full hostname and chain verification.
- **Broker mTLS:** Load `UNIFI_BROKER_CLIENT_CERT_FILE` + `UNIFI_BROKER_CLIENT_KEY_FILE` (required) and optional `UNIFI_BROKER_CA_FILE`; enforce TLS 1.2+ and `http.ErrUseLastResponse`.
- **Bounded concurrent detail fetches:** Use a bounded semaphore (default concurrency `4`, max `4`) when enriching networks, devices, device statistics, and client details. Preserve input order in normalized output slices, degrade `UNIFI_API_UNSUPPORTED` (HTTP `404`) per item into `partial: true` + `unavailable_relations`, and cancel remaining fetches immediately on fatal errors (`UNIFI_AUTH_FAILED`, `UNIFI_TLS_FAILED`, `UNIFI_RATE_LIMITED`, `UNIFI_UPSTREAM_UNAVAILABLE`). Never use concurrent fetches to bypass `scan_references` strict totalCount/duplicate verification.
- **HTTP health and `sd_notify`:**
  - Over HTTP transports (`streamable-http`, `http`, `sse`), serve unauthenticated `GET /health` returning HTTP `200` and `{"status":"ok","service":"unifi-agent-mcp"}`.
  - Pure-Go `sd_notify` dials `unixgram` to `NOTIFY_SOCKET` when non-empty and prefixed with `/` or `@` (abstract Linux socket). Returns `false` silently when unset or unsupported (macOS/Windows/tests).
  - Honor `WATCHDOG_PID` (must match `os.Getpid()` when set) and `WATCHDOG_USEC` (ping interval `max(100ms, WATCHDOG_USEC/2)`).
  - `unifi-agent-mcp` emits `READY=1` **after** the HTTP listener binds, `WATCHDOG=1` periodically while serving, and `STOPPING=1` on graceful `SIGTERM`/`SIGINT`.
  - `unifi-firewall-executor` daemon emits `READY=1` after config validation, `WATCHDOG=1` after each queue pass, `STOPPING=1` on clean shutdown, and omits `WATCHDOG=1`/`STOPPING=1` on unexpected fatal errors so systemd restarts the unit.

### 4. Three Explicit Security Modes (Refs #47)

| Aspect | Mode 1: Read-Only (default) | Mode 2: Passkey 2FA (`privilege-broker`) | Mode 3: Unsafe Direct / YOLO (opt-in) |
| --- | --- | --- | --- |
| Activation | No scope/broker/unsafe flags | `UNIFI_FIREWALL_SCOPE_FILE` + `UNIFI_BROKER_*` (no unsafe flags) | `--unsafe-direct-writes` **AND** `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK` |
| Optional scope waiver | Rejected (exit `2`) | Rejected (exit `2`) | `--unsafe-direct-unscoped` (waives `targets`/`traffic_list_sites`; without `scope.json` also waives `allow_reorder`/`traffic_list_exceptions`) |
| Mixing with `UNIFI_BROKER_URL` | N/A (read-only) | Active | **Refused (exit `2`)** |
| Missing half of double opt-in | N/A | N/A | **Refused (exit `2`)** |
| Controller key in MCP | Viewer (`UNIFI_NETWORK_API_KEY*`); rejects `UNIFI_NETWORK_WRITE_KEY*` | Viewer (`UNIFI_NETWORK_API_KEY*`); rejects `UNIFI_NETWORK_WRITE_KEY*` | Requires `UNIFI_NETWORK_WRITE_KEY*` (optional Viewer key for reads; if absent, write key serves both) |
| Controller key in executor | N/A | Write key (`UNIFI_NETWORK_WRITE_KEY*`) only | N/A (no broker/executor) |
| MCP bearer tokens | **Refused (exit `2`)** | Required on loopback (default), or refused with `UNIFI_MCP_ISOLATED_APPROVAL=1` | **Refused (exit `2`)**; `stdio` or loopback HTTP by default, non-loopback requires `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1` |
| Registered tools | 9 diagnostic tools | 9 diagnostic + 9 approval/status/list tools | 9 diagnostic + 7 `*_direct` tools |
| Startup warning & audit | Normal info startup | Normal info startup | Prominent `stderr` warning banner + `unifi.direct.outcome` JSON per mutation attempt |
| Guardrails preserved | N/A (no writes) | Full schema, scope, `protected_policy_ids`, scan, read-back, Ed25519 grant | Full schema, `scope.json` (unless `--unsafe-direct-unscoped`), `protected_policy_ids` when `scope.json` provided, traffic-list scan (`UNIFI_SCAN_INCOMPLETE`), read-back |
| Hard-blocked ops | Enforced | Enforced | Enforced (even with `--unsafe-direct-unscoped`) |

**Mode 3 specifics:**
- **Distinct direct tool names** prevent conflating queued approvals with immediate mutations:
  - `unifi_firewall_create_direct` (still starts `enabled: false`; caller enables via update)
  - `unifi_firewall_update_direct`
  - `unifi_firewall_delete_direct`
  - `unifi_firewall_reorder_direct`
  - `unifi_traffic_list_create_direct`
  - `unifi_traffic_list_update_direct`
  - `unifi_traffic_list_delete_direct`
- **Direct tool annotations:** `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true`.
- **Mode 3 transport admission:** Fail closed and explicit: refuses `UNIFI_MCP_READ_TOKEN*` and `UNIFI_MCP_REQUEST_TOKEN*` with exit `2`, allows `stdio` or loopback HTTP by default, and refuses non-loopback HTTP binds unless `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1` is explicitly set (zero undefined auth surface).
- **Mode 3 `scope.json` and denylists:** `PolicyScope` in v0.5.1 (`extra="forbid"`) contains only `targets`, `protected_policy_ids`, `allow_reorder`, `traffic_list_sites`, and `traffic_list_exceptions`; device/port denylists (`protected_device_ids`, `protected_ports`) do **not** exist in v0.5.1 and are deferred until device/PoE mutation tools are added in #50.
  - Default Mode 3 (without `--unsafe-direct-unscoped`): requires `UNIFI_FIREWALL_SCOPE_FILE` and enforces the full `PolicyScope` identically to Mode 2.
  - `--unsafe-direct-unscoped` **with** `UNIFI_FIREWALL_SCOPE_FILE`: loads `PolicyScope`, waives `targets` and `traffic_list_sites`, and continues honoring `protected_policy_ids`, `allow_reorder`, and `traffic_list_exceptions` from that file.
  - `--unsafe-direct-unscoped` **without** `UNIFI_FIREWALL_SCOPE_FILE`: waives `targets`, `traffic_list_sites`, `allow_reorder`, and `traffic_list_exceptions` scope gates (all user-defined firewall rules, reorders, and traffic lists are permitted except hard-blocked system/default-index rules; traffic-list scans still fail closed on `UNIFI_SCAN_INCOMPLETE` and still refuse system-defined, derived, or default-index references).
- **Mode 3 `unifi.direct.outcome` JSON audit log on `stderr`:** Single-line JSON for every mutation attempt with `event: "unifi.direct.outcome"`, `level` (`"info"` for `succeeded`, `"warning"` for `refused`, `"error"` for `failed`/`uncertain`), `timestamp` (RFC 3339 UTC), `operation`, `state`, `code`, `unscoped` (bool), `reason`, and optional `target_id` / `observed_policy_id` / `observed_list_id`. Zero secret values or raw controller response bodies.
- **Hard-blocked in EVERY mode (1, 2, 3, including `--unsafe-direct-unscoped`):**
  1. Mutating any system-defined policy (`metadata.origin != "USER_DEFINED"`).
  2. Mutating any default/sentinel-index (`2147483647`) policy.
  3. Deleting any VLAN or network (no tool or `DELETE .../networks/*` call exists).
  4. Deleting any firewall zone (no tool or `DELETE .../firewall/zones/*` call exists).
  5. Unadopting or deleting any device (no tool or unadopt/delete call exists).
  6. Disclosing Wi-Fi passphrases, PSKs, SAE keys, RADIUS shared secrets, or VPN private keys/PSKs (excluded by strict allowlists in every normalizer).

### 5. Nine Curated UniFi Network Integration API v11 Read-Only Diagnostic Tools & Annotations (Refs #46)

Every read-only tool returns `unifi-read.v1`, enforces `MAX_RESPONSE_BYTES` and `MAX_ITEMS_PER_FAMILY`, uses strict field allowlists, degrades HTTP `404` (`UNIFI_API_UNSUPPORTED`) on optional relations to `partial: true` + sorted `unavailable_relations`, and emits MCP 2026-07-28 `ToolAnnotations`:

| # | Tool | Status | UniFi Integration API v1 Endpoints | Key Behavior & Secret-Free Allowlist |
| --- | --- | --- | --- | --- |
| 1 | `unifi_config_map` | Existing | `GET /v1/info`, `/v1/sites`, `networks`, `networks/{id}`, `firewall/zones`, `devices`, `devices/{id}` | Bounded concurrent network/device detail fetches; omits controller secrets. |
| 2 | `unifi_active_clients` | Existing | `GET /v1/info`, `/v1/sites`, `networks`, `networks/{id}`, `firewall/zones`, `devices`, `clients` | Client list with inferred subnet/network/zone attachment and pagination (`offset >= 0`, `limit 1..200`). |
| 3 | `unifi_firewall_policies` | Enhanced | `GET /v1/info`, `/v1/sites`, `firewall/zones`, `firewall/policies` (`?filter=`), `traffic-matching-lists`, `firewall/policies/ordering` | Sends server-side `?filter=` when `source_zone_id`/`destination_zone_id` are supplied (UUID-validated, never unescaped); falls back to unfiltered paged fetch if controller rejects `filter` (HTTP `400`/`404` or ignored filter). Includes `site.ordering` when both zones supplied. |
| 4 | `unifi_trace_endpoint` | Enhanced | Single-pass `/v1/info`, `/v1/sites`, `networks`, `networks/{id}`, `firewall/zones`, `devices`, `clients`, `clients/{clientId}`, `firewall/policies`, `traffic-matching-lists`, `acl-rules` | Eliminates duplicate `_client_sites` + `build_firewall_policies` fetches from v0.5.1. Enriches top matches (`<= 20`) with bounded concurrent `clients/{clientId}` details and matches `acl-rules` (graceful `unavailable_relations: ["acl_rules"]` if unsupported). |
| 5 | `unifi_traffic_matching_lists` | New (#31) | `GET /v1/info`, `/v1/sites`, `traffic-matching-lists`, optional `firewall/policies` | Optional `site_id`, `list_type` (`PORTS`, `IPV4_ADDRESSES`, `IPV6_ADDRESSES`), `include_references` (default `true` to attach referencing policy IDs/names/origins; degrades cleanly if `firewall/policies` unavailable). |
| 6 | `unifi_device_health` | New | `GET /v1/info`, `/v1/sites`, `devices`, `devices/{id}`, `devices/{id}/statistics/latest` | Optional `site_id`, `state`. Bounded concurrent detail + live statistics fetches; allowlists `id`, `name`, `model`, `state`, `firmware_version`, `supported`, `uptime_seconds`, `cpu_utilization_pct`, `memory_utilization_pct`, `load_average`, `ports`, `uplink_device_id`. Degrades `device_statistics` on 404. |
| 7 | `unifi_wan_vpn_status` | New | `GET /v1/info`, `/v1/sites`, `wans`, `vpn/servers`, `vpn/site-to-site-tunnels` | Optional `site_id`. Allowlists ID, name, type, enabled/state, role/interface, IP/subnet/gateway/remote endpoint metadata. Explicitly drops private keys, PSKs, shared secrets, passwords, certs, and tokens. Degrades `wans`, `vpn_servers`, `site_to_site_vpn_tunnels` on 404. |
| 8 | `unifi_wifi_and_dns` | New | `GET /v1/info`, `/v1/sites`, `wifi/broadcasts`, `dns/policies`, optional `radius/profiles` | Optional `site_id`. Wi-Fi allowlist: `id`, `name`, `enabled`, `type`, `security_protocol`, `network_id`, `broadcasting_frequencies`, `hide_name`, `client_isolation`, `metadata`. DNS allowlist: `id`, `type`, `enabled`, `domain`, `target_domain`, `ip_address`, `ipv4_address`, `ipv6_address`, `ttl_seconds`, `priority`, `port`, `weight`, `metadata`. RADIUS allowlist: `id`, `name`, `metadata`. Explicitly excludes passphrases, PSKs, SAE keys, PPSK lists, and RADIUS shared secrets. |
| 9 | `unifi_audit_firewall` | New | `GET /v1/info`, `/v1/sites`, `firewall/zones`, `firewall/policies`, `traffic-matching-lists`, optional `acl-rules` | Pure read-only static audit returning sorted deterministic findings (`severity`: `info`/`warning`/`high`, `code`, `site_id`, `object_id`, `summary`): disabled rules, broad any-any ALLOW rules, ALLOW rules missing logging on non-local pairs, duplicate names, dangling `trafficMatchingListId` refs, unreferenced user-defined traffic matching lists, and selectors outside the legacy write profile. |

*Note on UniFi API v11 endpoint verification:* Exact slash paths (`wifi/broadcasts`, `vpn/servers`, `vpn/site-to-site-tunnels`, `dns/policies`, `wans`, `radius/profiles`, `acl-rules`, `clients/{clientId}`, `devices/{deviceId}/statistics/latest`) match the official `developer.ui.com` UniFi Network API reference; controllers running older firmware that omit any path degrade cleanly via `partial: true` and `unavailable_relations`. Phase 2 contract fixtures and an optional read-only canary validate exact field names against the target controller version.

**MCP 2026-07-28 `ToolAnnotations` mapping:**

- All 9 diagnostic tools: `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true`.
- Mode 2 read tools (`unifi_firewall_request_status`, `unifi_firewall_list_requests`): `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true`.
- Mode 2 proposal tools (`unifi_firewall_*_request`, `unifi_traffic_list_*_request`): `readOnlyHint: false`, `destructiveHint: false` (broker queue submission only; no controller write without passkey approval), `idempotentHint: false`, `openWorldHint: true`.
- Mode 3 direct tools (`unifi_firewall_*_direct`, `unifi_traffic_list_*_direct`): `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true`.

### 6. Broker, Extended Selector, Configuration Error, Exit Code, and Structured Log Alignment (Refs #48, #55, #56)

- **Extended v10.6+/v11.1 selectors in `internal/policy/` (read + write + `list_references` + read-back):**
  - `IPV6_IID` (`ipv6IidFilter`: `ipv6Iid`, `matchOpposite`): valid on `IPV6` and `IPV4_AND_IPV6`, refused on `IPV4`. Canonicalized to lower-case hex suffix/interface ID format accepted by the API.
  - `REGION` (`regionFilter`: `regions` unique ISO-3166-1 alpha-2 uppercase codes, `matchOpposite`).
  - `SITE_TO_SITE_VPN_TUNNEL` (`siteToSiteVpnTunnelFilter`: `siteToSiteVpnTunnelId` UUID or bounded unique UUID set matching controller schema, `matchOpposite`).
  - `APPLICATION` (`applicationFilter`: `applicationIds` unique positive ints, `matchOpposite`).
  - `APPLICATION_CATEGORY` (`applicationCategoryFilter`: `applicationCategoryIds` unique positive ints, `matchOpposite`).
  - `DOMAIN` (`domainFilter`: `domains` unique validated hostnames/wildcards, `matchOpposite`).
  - ICMP / ICMPv6 `typenameFilter` on protocol filters: allowed only with `ICMP` under `IPV4` or `ICMPV6` under `IPV6`; refused on mismatched IP version or non-ICMP protocols.
  - Nullable `timeFilter`: accepts JSON `null` (and omits or normalizes `null` deterministically so canonical read-back matches controllers returning `"timeFilter": null` vs omitting the key).
- **Broker HTTP `429` handling:**
  - Map HTTP `429` to `UNIFI_BROKER_RATE_LIMITED` with fixed detail `"broker rate limit reached"`; discard response body without logging or echoing.
  - Keep HTTP `400`, `401`, `403`, `404`, `409`, `413`, `422` mapped to `UNIFI_BROKER_REFUSED` (except `GET /v1/unifi/requests` returning `404`/`405`, mapped to `UNIFI_BROKER_UNSUPPORTED`).
- **Structured JSON executor logs on `stderr`:**
  - `unifi.executor.outcome`: include `"level"` (`"info"` for `succeeded`, `"warning"` for `refused`, `"error"` for `failed`/`uncertain`) along with `event`, `phase`, `request_id`, `operation`, `state`, `code`, and optional `observed_policy_id` / `observed_list_id`.
  - `unifi.executor.error`: replace unstructured stderr error strings with `{"code":"...","event":"unifi.executor.error","level":"error","request_id":"..."}` (`request_id` omitted for pass-level failures such as `broker.work()` errors). Never include secret material, raw URLs with credentials, or upstream bodies.
- **Named configuration errors (#55):**
  - Keep the stable error codes and exit code `2` on both `unifi-agent-mcp` and `unifi-firewall-executor`, printing `<STABLE_CODE>: <SETTING_NAME>: <fixed short reason>` to `stderr`:
    - `UNIFI_EXECUTOR_CONFIG: UNIFI_NETWORK_WRITE_KEY_FILE: file is unreadable`
    - `UNIFI_EXECUTOR_CONFIG: UNIFI_BROKER_EXECUTOR_IDENTITY: not set`
    - `UNIFI_MCP_CONFIG: UNIFI_MCP_PORT: must be an integer from 1 to 65535`
    - `UNIFI_EXECUTOR_CONFIG: UNIFI_FIREWALL_SCOPE_FILE: invalid at targets.0.site_id`
  - Cover controller URL/timeout and broker client settings as well. Never print arbitrary exception text or raw input values; for `scope.json` errors, print only the field path (e.g., `targets.0.site_id`). An invalid `UNIFI_MCP_PORT` in read-only mode must not mention approval.
  - Required unit test: place a unique marker value into every secret env var and file and verify zero markers appear on `stderr`.
- **One-shot executor exit codes (#56):**
  - `0`: queue read, and every request ended as `succeeded` or `refused`, or the queue was empty.
  - `1`: queue could not be read (e.g., broker unavailable), a request failed, or any outcome was `uncertain` in either `execute` or `reconcile` (remaining queue requests are still processed).
  - `2`: configuration error (retrying will not help; matches `RestartPreventExitStatus=2`).
  - Daemon mode stays unchanged and continues across transient failures.
- **In-flight request listing (`unifi_firewall_list_requests`, #30):**
  - Input: optional `status` filter (`pending`, `approved`, `denied`, `expired`) and `limit` (`1..100`, default `20`).
  - Calls `GET /v1/unifi/requests` with requester mTLS identity and query params.
  - Validates response object shape (`requests` array bounded `<= 100`, non-secret summary fields only: `request_id`, `operation`, `status`, `execution_state`, `created_at`, `expires_at`, optional `pickup_deadline`, `result`).
  - Fails closed with `UNIFI_BROKER_UNSUPPORTED` on HTTP `404` or `405` (current `privilege-broker` `inspect-main` behavior) — never fabricates an empty list.

### 7. Packaging, CI, Release, and Verification Strategy (Refs #44)

- **Static binaries:** `CGO_ENABLED=0 GOOS=<os> GOARCH=<arch> go build -trimpath -ldflags "-s -w -X main.version=<ver>"` for both `cmd/unifi-agent-mcp` and `cmd/unifi-firewall-executor`.
- **Deterministic 4-platform PyPI wheels (`scripts/build_wheels.py`):**
  - Target wheel tags (matching sibling `mikomiel/vikunja-agent-mcp`; Go 1.27 targets macOS 13+):
    - `linux/amd64` -> `manylinux_2_17_x86_64.musllinux_1_2_x86_64`
    - `linux/arm64` -> `manylinux_2_17_aarch64.musllinux_1_2_aarch64`
    - `darwin/amd64` -> `macosx_13_0_x86_64`
    - `darwin/arm64` -> `macosx_13_0_arm64`
  - Pure stdlib Python script reading `SOURCE_DATE_EPOCH` (or commit timestamp), sorting zip entries, setting deterministic timestamps and `0755` permissions on bundled binaries, `Root-Is-Purelib: false`, `py3-none-<platform>` wheel tags, placing both static binaries directly into `{dist}.data/scripts/unifi-agent-mcp` and `{dist}.data/scripts/unifi-firewall-executor` (no Python wrapper shims), and embedding the Go stdlib and third-party license files under `.dist-info/licenses/` so `uvx unifi-agent-mcp` and `uv tool install unifi-agent-mcp` work transparently.
- **Releases and provenance:**
  - Tag-triggered `release.yml` retains top-level `permissions: {}` and the isolated `pypi` job for trusted publishing, builds all four wheels plus raw tarballs/checksums (`SHA256SUMS`), emits GitHub build provenance attestations (`gh attestation verify`), and keeps immutable releases.
  - Switch `release-please-config.json` from Python/`uv.lock` to Go/version manifest updates aligned with `v1.0.0`.
- **CI hygiene (`ci.yml`):**
  - `go mod tidy -diff`, `go mod verify`, `gofmt -l .`, `go vet ./...`, `go test -race -shuffle=on -timeout 120s ./...`, cross-build all four target platforms, `tests/contract/runner.py` against both static binaries, `public-content` (shared `merge-guard` reusable scan), `dependency-review`.
  - Ensure CodeQL covers Go once `go.mod` lands — automatically via GitHub CodeQL Default Setup (currently enabled on `mikomiel/unifi-agent-mcp`), or by updating `.github/workflows/codeql.yml` if Advanced Setup is configured.
  - Update `.github/dependabot.yml` to replace any Python/`uv` updates (#32) with grouped weekly `gomod` updates.
- **Resource and startup budgets:**
  - Idle RSS `<= 20 MiB` per binary (target ~10–15 MiB) measured after initialization on Linux `amd64`.
  - Cold start `--version` / stdio MCP `initialize` target ~10 ms (documenting median + non-flaky CI threshold).

## Trade-offs

- **Dedicated `*_direct` tool names in Mode 3 vs reusing `*_request` names:** Separate names slightly expand the total tool catalog across modes, but eliminate any risk that an agent or prompt template assumes a tool queues a broker approval when it actually mutates the controller immediately.
- **Custom leaf-pin `VerifyPeerCertificate` vs `x509.CertPool`:** Exact DER comparison plus validity checks with `InsecureSkipVerify: true` handles self-signed controllers lacking IP SANs without weakening TLS to accept arbitrary CAs or expired pins.
- **Single-pass `unifi_trace_endpoint` + bounded concurrency (`4`) vs unbounded fan-out:** Concurrency `4` cuts latency dramatically on multi-device sites without overwhelming embedded UniFi gateway CPUs or triggering HTTP `429` limits.
- **Removing Python `src/` at v1.0.0 instead of dual-maintaining:** Dual maintenance doubles surface area and bug drift; the language-neutral `tests/contract/` suite proves parity before Python removal, and `v0.5.1` stays pinned on PyPI for rollback.
