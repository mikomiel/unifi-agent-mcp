# Spec Delta

## MODIFIED Requirements

### Requirement: Inspection is the default

The installed MCP SHALL expose nine curated read-only diagnostic tools, preserve the `unifi-read.v1` envelope, cap controller responses at 1 MiB, degrade unsupported optional relations to `partial: true` with sorted `unavailable_relations`, and register zero write tools by default.

#### Scenario: Default tool discovery

- **WHEN** `unifi-agent-mcp` starts with only controller inspection configuration
- **THEN** the MCP SHALL list exactly `unifi_config_map`, `unifi_active_clients`, `unifi_firewall_policies`, `unifi_trace_endpoint`, `unifi_traffic_matching_lists`, `unifi_device_health`, `unifi_wan_vpn_status`, `unifi_wifi_and_dns`, and `unifi_audit_firewall`, mark each with `readOnlyHint: true`, and issue only fixed HTTPS GET requests when called

#### Scenario: Older controller lacks optional relation

- **WHEN** an optional v11 endpoint returns HTTP 404 during any diagnostic tool call
- **THEN** the tool SHALL return `partial: true`, list the missing relation in sorted `unavailable_relations`, and preserve the data from available endpoints

### Requirement: Policy inspection returns complete selectors

Firewall policy inspection SHALL return all allowlisted nested selector values across supported protocol, preset, MAC, VPN, network, region, application, category, domain, tunnel, IPv6 IID, ICMP `typenameFilter`, and schedule (including nullable `timeFilter`) families. It SHALL use `?filter=` for zone filters with unfiltered fallback, report `report_flow_enabled`, and omit non-allowlisted fields.

#### Scenario: Selectors of a rich policy

- **WHEN** the controller returns policies whose selectors carry a named protocol, a TCP and UDP preset, MAC addresses, VPN server IDs, network IDs, a traffic-matching-list reference, an IPv6 IID, a region, a domain, an application or category ID, a site-to-site tunnel ID, an ICMP `typenameFilter`, and a weekly schedule with `timeFilter: null`
- **THEN** the result SHALL contain all allowlisted selector values, the schedule repeat days and nullable `timeFilter`, and `report_flow_enabled`

#### Scenario: Field outside the allowlist

- **WHEN** a nested selector object carries a field that the allowlist does not name
- **THEN** the result SHALL omit that field

#### Scenario: Server-side filter fallback

- **WHEN** `unifi_firewall_policies` sends `?filter=` for zone IDs and the controller rejects or ignores the filter parameter
- **THEN** the server SHALL fall back to unfiltered paged reads and filter locally without failing the tool call

### Requirement: Approved operations are typed and scoped

When approval support is configured, the MCP SHALL expose typed requests to create, update, delete, and reorder user-defined firewall policies, to create, update, and delete traffic-matching lists, to inspect one request status, and to list in-flight requests (`unifi_firewall_list_requests`). Each request SHALL stay inside the configured scope. The broker SHALL bind approval to the proposed change and ordering.

#### Scenario: Protected target or missing broker

- **WHEN** an authorized request targets a protected policy or the broker cannot receive it
- **THEN** the service SHALL report the refusal and perform no write

#### Scenario: Request inside the scope

- **WHEN** a typed request inside the configured scope reaches the broker
- **THEN** the service SHALL return the request ID and the approval link and SHALL perform no controller write before the operator approves

#### Scenario: Operation outside the scope

- **WHEN** a reorder or traffic-matching-list request names a site or zone pair outside the configured scope, or the scope does not allow that operation
- **THEN** the service SHALL refuse the request and perform no write

#### Scenario: Listing in-flight requests

- **WHEN** `unifi_firewall_list_requests` is called against a broker implementing `GET /v1/unifi/requests`
- **THEN** the MCP SHALL return bounded non-secret summaries matching the requested status filter and limit

### Requirement: Policy requests use typed canonical selectors

Create and update requests SHALL use typed canonical models covering all supported Integration API policy selectors, including extended v10.6+/v11.1 families and nullable `timeFilter`. The MCP SHALL canonicalize addresses, emit canonical JSON matching `privilege-broker`, and refuse IP-version mismatches, scoped IPv6, duplicate members, and missing or incompatible traffic-matching lists.

#### Scenario: Request with several selectors

- **WHEN** a request combines an action, a named protocol, a network source, a destination subnet with a port range, a connection state, and a weekly schedule
- **THEN** the proposal SHALL carry the canonical typed policy body and the broker SHALL bind approval to it

#### Scenario: Address family mismatch

- **WHEN** an IPv6 address appears in a rule whose IP version is IPv4
- **THEN** the MCP SHALL refuse the request and perform no write

#### Scenario: Extended v11 selectors and canonical digest parity

- **WHEN** a request uses `IPV6_IID` on an `IPV6` rule, `REGION`, `DOMAIN`, `APPLICATION`, `APPLICATION_CATEGORY`, `SITE_TO_SITE_VPN_TUNNEL`, ICMP `typenameFilter` on an `IPV4` `ICMP` rule, or `timeFilter: null`
- **THEN** the MCP SHALL validate the selector against its IP version and protocol and emit canonical JSON whose SHA-256 matches `privilege-broker` byte-for-byte

#### Scenario: Selector family mismatch

- **WHEN** `IPV6_IID` appears in an `IPV4` rule, or an ICMP `typenameFilter` appears on a non-ICMP or mismatched IP-version rule
- **THEN** the MCP SHALL refuse the request and perform no write

#### Scenario: Scoped IPv6 or duplicate member

- **WHEN** an address carries an IPv6 zone suffix or a selector names the same member twice
- **THEN** the MCP SHALL refuse the request and perform no write

#### Scenario: Missing or incompatible list

- **WHEN** a selector names a traffic-matching list that does not exist or whose type does not fit the selector
- **THEN** the MCP SHALL refuse the request and perform no write

### Requirement: CLI entrypoints accept file-backed credentials exclusively with direct values

Both Go binaries SHALL accept `*_FILE` credential variants (`UNIFI_NETWORK_API_KEY_FILE`, `UNIFI_NETWORK_WRITE_KEY_FILE`, `UNIFI_MCP_READ_TOKEN_FILE`, `UNIFI_MCP_REQUEST_TOKEN_FILE`), reject simultaneous, empty, or unreadable sources with exit `2`, and report `<STABLE_CODE>: <SETTING_NAME>: <fixed short reason>` without raw values (`#55`). Modes 1 and 2 SHALL refuse `UNIFI_NETWORK_WRITE_KEY*`.

#### Scenario: Credential read from file

- **WHEN** `UNIFI_NETWORK_WRITE_KEY_FILE` or `UNIFI_NETWORK_API_KEY_FILE` points to a non-empty UTF-8 file and its un-suffixed variable is unset
- **THEN** the binary SHALL strip surrounding whitespace and pass that credential directly to the controller client without leaking it to logs or stderr

#### Scenario: Ambiguous or empty credential source

- **WHEN** both `NAME` and `NAME_FILE` are non-empty, or `NAME_FILE` is empty or missing
- **THEN** startup SHALL exit `2` with `<STABLE_CODE>: <SETTING_NAME>: <fixed short reason>` and zero secret content

#### Scenario: Named configuration errors without value leakage

- **WHEN** a controller URL, timeout, broker setting, `UNIFI_BROKER_EXECUTOR_IDENTITY`, `UNIFI_NETWORK_WRITE_KEY_FILE`, `UNIFI_MCP_PORT`, or `UNIFI_FIREWALL_SCOPE_FILE` entry is missing or invalid
- **THEN** startup SHALL exit `2` with `<STABLE_CODE>: <SETTING_NAME>: <fixed short reason>` (e.g., `UNIFI_EXECUTOR_CONFIG: UNIFI_FIREWALL_SCOPE_FILE: invalid at targets.0.site_id`), never echo any secret marker value, and never mention approval when `UNIFI_MCP_PORT` fails in read-only mode

#### Scenario: Write key supplied to read-only or broker MCP

- **WHEN** `UNIFI_NETWORK_WRITE_KEY` or `UNIFI_NETWORK_WRITE_KEY_FILE` is set on `unifi-agent-mcp` without Mode 3 double opt-in
- **THEN** `unifi-agent-mcp` SHALL refuse startup with exit `2`

### Requirement: Executor supports opt-in polling daemon mode with systemd notifications

`unifi-firewall-executor` SHALL drain once by default, or poll (`UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS=1..60`) with `READY=1`, `WATCHDOG=1`, and clean-exit `STOPPING=1` on `NOTIFY_SOCKET`. It SHALL log JSON `level` on `unifi.executor.outcome` and `unifi.executor.error` on `stderr`, and in one-shot mode (`#56`) exit `0` (empty/`succeeded`/`refused`), `1` (unreachable/failed/`uncertain`), or `2` (config error).

#### Scenario: One-shot exit codes distinguish unverified writes and outages

- **WHEN** one-shot `unifi-firewall-executor` runs against an empty queue, a queue containing an `uncertain` outcome (in `execute` or `reconcile`) followed by another request, an unreachable broker, or invalid configuration
- **THEN** it SHALL exit `0` for empty/succeeded/refused queues, `1` for `uncertain` (still processing the remaining queue requests) and broker-unreachable runs, and `2` only for invalid configuration

#### Scenario: Outcome and error records are structured JSON

- **WHEN** the executor completes a request with `succeeded`, `refused`, or `uncertain`, or encounters a `UniFiApiError` on a request or queue pass
- **THEN** `stderr` SHALL receive a single-line JSON record (`unifi.executor.outcome` with `level` set to `info`, `warning`, or `error`, or `unifi.executor.error` with `level`, `code`, and `request_id` when scoped to a request) containing zero secret material

#### Scenario: Transient backend failure during daemon loop

- **WHEN** a polling pass fails with a transient controller or broker API error
- **THEN** the daemon SHALL emit `unifi.executor.error` JSON on `stderr`, emit `WATCHDOG=1`, and continue to the next pass without re-claiming a prior write

#### Scenario: Unexpected error terminates daemon without retry

- **WHEN** an unexpected fatal defect occurs during a polling pass
- **THEN** the daemon SHALL NOT emit `WATCHDOG=1` or `STOPPING=1` and SHALL exit non-zero so `systemd` restarts cleanly

## ADDED Requirements

### Requirement: Static Go binaries and deterministic multi-platform wheels

The repository SHALL build `cmd/unifi-agent-mcp` and `cmd/unifi-firewall-executor` as static (`CGO_ENABLED=0`) Go 1.27.5 binaries answering `--help` and `--version` with zero config, packaged by `scripts/build_wheels.py` into deterministic four-platform wheels with direct `{dist}.data/scripts/` binaries (`0755`, no Python shims) and embedded licenses.

#### Scenario: Zero-configuration CLI discovery

- **WHEN** either binary runs with `--help` or `--version` and no environment variables set
- **THEN** it SHALL exit `0` and print its usage or version string without reading credentials or opening network sockets

#### Scenario: Deterministic wheel verification

- **WHEN** `scripts/build_wheels.py` builds the four platform wheels twice with the same `SOURCE_DATE_EPOCH`
- **THEN** each wheel pair SHALL produce identical SHA-256 digests and execute `--version` after isolated installation

### Requirement: Persistent TLS-pinned transport and bounded concurrency

Upstream controller and broker clients SHALL reuse a shared persistent `http.Transport` with proxies disabled, strict redirect refusal, TLS 1.2+, response size caps (1 MiB controller, 64 KiB broker), and bounded concurrent detail fetches (at most 4 in flight). When `UNIFI_NETWORK_PINNED_CERT_FILE` is set, the controller client SHALL accept only a matching unexpired single PEM leaf certificate.

#### Scenario: Redirect or oversized response refused

- **WHEN** the controller responds with HTTP 3xx or a body exceeding 1 MiB
- **THEN** the client SHALL refuse it without following redirects and return `UNIFI_UPSTREAM_UNAVAILABLE` or `UNIFI_RESPONSE_INVALID`

#### Scenario: Mismatched or expired pinned certificate

- **WHEN** the controller presents a leaf certificate whose DER bytes differ from the pin or whose validity window has expired
- **THEN** the client SHALL abort the TLS handshake and return `UNIFI_TLS_FAILED`

#### Scenario: Multi-PEM pin file rejected

- **WHEN** `UNIFI_NETWORK_PINNED_CERT_FILE` contains zero or more than one PEM certificate block
- **THEN** startup SHALL fail closed with `UNIFI_TLS_FAILED` and exit `2`

### Requirement: HTTP health endpoint and server systemd notifications

When serving MCP over `streamable-http`, `http`, or `sse`, `unifi-agent-mcp` SHALL expose unauthenticated `GET /health` returning HTTP `200` with `{"status":"ok","service":"unifi-agent-mcp"}` and emit systemd `READY=1` after socket bind, `WATCHDOG=1` heartbeats honoring `WATCHDOG_USEC`/`WATCHDOG_PID`, and `STOPPING=1` on graceful shutdown.

#### Scenario: Health check without bearer token

- **WHEN** a client sends `GET /health` in authenticated approval mode without an `Authorization` header
- **THEN** the server SHALL respond HTTP `200` with `{"status":"ok","service":"unifi-agent-mcp"}`

#### Scenario: Readiness fires after bind

- **WHEN** `NOTIFY_SOCKET` is set and `unifi-agent-mcp` starts on an HTTP transport
- **THEN** `READY=1` SHALL be sent only after the TCP socket is bound, followed by `STOPPING=1` on `SIGTERM`

### Requirement: MCP tool annotations reflect side effects

Every registered MCP tool SHALL include MCP 2026-07-28 `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) accurately describing whether it reads state, queues a broker proposal, or directly mutates the controller.

#### Scenario: Diagnostic and status annotations

- **WHEN** an MCP client lists tools in any mode
- **THEN** all nine diagnostic tools and `unifi_firewall_request_status` / `unifi_firewall_list_requests` SHALL report `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true`

#### Scenario: Broker proposal vs direct write annotations

- **WHEN** an MCP client lists tools in Mode 2 or Mode 3
- **THEN** Mode 2 `*_request` tools SHALL report `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: false`, `openWorldHint: true`, and Mode 3 `*_direct` tools SHALL report `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true`

### Requirement: Five new read-only diagnostic tools protect secret fields

The MCP SHALL add `unifi_traffic_matching_lists`, `unifi_device_health`, `unifi_wan_vpn_status`, `unifi_wifi_and_dns`, and `unifi_audit_firewall` using strict secret-free allowlists so Wi-Fi passphrases, PSKs, SAE keys, PPSK lists, RADIUS shared secrets, and VPN private keys or PSKs are never returned.

#### Scenario: Secret fields stripped from wireless, VPN, and RADIUS responses

- **WHEN** the controller returns Wi-Fi passphrases, PSKs, VPN private keys, or RADIUS shared secrets in API payloads
- **THEN** `unifi_wifi_and_dns` and `unifi_wan_vpn_status` SHALL omit every secret field while returning allowlisted health and configuration metadata

#### Scenario: Traffic-list references and firewall audit

- **WHEN** `unifi_traffic_matching_lists` or `unifi_audit_firewall` runs against a site with policies and lists
- **THEN** `unifi_traffic_matching_lists` SHALL report matching lists with optional referencing policy IDs, and `unifi_audit_firewall` SHALL return deterministic sorted findings without mutating controller state

### Requirement: Single-pass endpoint trace includes client details and ACL references

`unifi_trace_endpoint` SHALL fetch site inventory, clients, firewall policies, and traffic-matching lists in a single pass without duplicate collection requests, enrich matched clients with bounded concurrent `GET /v1/sites/{siteId}/clients/{clientId}` calls, and attach matching switch ACL rule references from `GET /v1/sites/{siteId}/acl-rules`.

#### Scenario: Enriched trace with ACL fallback

- **WHEN** `unifi_trace_endpoint` matches an active client and the controller omits `acl-rules` (HTTP 404)
- **THEN** the response SHALL still include enriched client details and firewall policy references, mark `partial: true`, and list `acl_rules` in `unavailable_relations`

#### Scenario: No duplicate site inventory fetches

- **WHEN** `unifi_trace_endpoint` runs against a single site
- **THEN** `/v1/sites/{siteId}/firewall/zones` and `/v1/sites/{siteId}/devices` SHALL each be requested once rather than twice

### Requirement: Broker rate limits and missing listing endpoint fail closed

The broker client SHALL map HTTP `429` responses to `UNIFI_BROKER_RATE_LIMITED` without leaking response bodies, and `unifi_firewall_list_requests` SHALL map HTTP `404` or `405` on `GET /v1/unifi/requests` to `UNIFI_BROKER_UNSUPPORTED` rather than returning an empty list.

#### Scenario: Broker returns HTTP 429

- **WHEN** `privilege-broker` responds HTTP `429` with a diagnostic body text
- **THEN** the client SHALL raise `UNIFI_BROKER_RATE_LIMITED` with a fixed non-leaking message containing zero bytes of the broker body

#### Scenario: Older broker lacks listing route

- **WHEN** `unifi_firewall_list_requests` calls `GET /v1/unifi/requests` and the broker responds HTTP `404` or `405`
- **THEN** the tool SHALL fail with `UNIFI_BROKER_UNSUPPORTED` and SHALL NOT return an empty list

### Requirement: Unsafe direct write mode requires explicit double opt-in

Mode 3 (unsafe direct writes, explicitly not recommended) SHALL activate only with both `--unsafe-direct-writes` and `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK`, with `UNIFI_BROKER_URL` and `UNIFI_MCP_*_TOKEN*` unset. It SHALL allow `stdio` or loopback HTTP by default, requiring `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1` for non-loopback HTTP. Invalid combinations SHALL exit `2`.

#### Scenario: Complete double opt-in activates distinct direct tools

- **WHEN** `unifi-agent-mcp` starts with `--unsafe-direct-writes`, `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK`, a write key, a valid `UNIFI_FIREWALL_SCOPE_FILE`, and no `UNIFI_BROKER_URL` or bearer tokens
- **THEN** the server SHALL print an unmistakable warning banner to `stderr` and register the nine diagnostic tools plus the seven `*_direct` mutation tools

#### Scenario: Incomplete opt-in, bearer tokens, or mixed broker config refused

- **WHEN** only one opt-in half is supplied, the env value differs from `I_UNDERSTAND_THE_RISK`, `UNIFI_BROKER_URL` is set, any `UNIFI_MCP_READ_TOKEN*`/`UNIFI_MCP_REQUEST_TOKEN*` is set, or a non-loopback HTTP host lacks `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1`
- **THEN** `unifi-agent-mcp` SHALL refuse startup with exit `2` and a clear configuration error on `stderr`

#### Scenario: Unscoped Mode 3 without a scope file

- **WHEN** `--unsafe-direct-unscoped` accompanies valid Mode 3 double opt-in with no `UNIFI_FIREWALL_SCOPE_FILE`
- **THEN** `targets`, `traffic_list_sites`, `allow_reorder`, and `traffic_list_exceptions` scope gates SHALL be waived while schema validation, traffic-list reference scans (`UNIFI_SCAN_INCOMPLETE` and system/derived/default-index refusals), hard-blocks, and read-back verification remain enforced

#### Scenario: Unscoped Mode 3 with a scope file

- **WHEN** `--unsafe-direct-unscoped` accompanies valid Mode 3 double opt-in and a valid `UNIFI_FIREWALL_SCOPE_FILE`
- **THEN** `targets` and `traffic_list_sites` SHALL be waived while `protected_policy_ids`, `allow_reorder`, and `traffic_list_exceptions` from that file remain enforced

### Requirement: Unsafe direct write mode audits outcomes and preserves guardrails

Every Mode 3 mutation attempt SHALL validate the canonical schema, enforce `scope.json` (unless `--unsafe-direct-unscoped`), honor `protected_policy_ids` when `scope.json` is provided, run fail-closed traffic-list reference scans (`UNIFI_SCAN_INCOMPLETE`), verify outcomes by post-write read-back without replaying writes, and emit one non-secret `unifi.direct.outcome` JSON audit record on `stderr`.

#### Scenario: Direct write lost response reconciles by read-back

- **WHEN** a direct mutation write fails after the controller may have applied it
- **THEN** Mode 3 SHALL perform read-back verification once without replaying the write, report `succeeded` or `uncertain` accordingly, and emit a `unifi.direct.outcome` JSON record with `level` and `unscoped`

#### Scenario: Direct traffic-list delete blocked by incomplete scan

- **WHEN** a Mode 3 traffic-list delete encounters a missing or shifting `totalCount` during the policy reference scan
- **THEN** the tool SHALL refuse the delete with `UNIFI_SCAN_INCOMPLETE`, perform no controller write, and emit a `unifi.direct.outcome` record with `level: "warning"`

### Requirement: Hard-blocked operations are refused in every security mode

Across Modes 1, 2, and 3 (including `--unsafe-direct-unscoped`), the server and executor SHALL never mutate system-defined firewall policies, mutate default-index (`2147483647`) policies, delete VLANs or networks, delete firewall zones, unadopt devices, or disclose Wi-Fi passphrases, PSKs, RADIUS secrets, or VPN private keys.

#### Scenario: System-defined or default-index policy refused in unscoped Mode 3

- **WHEN** a Mode 3 request with `--unsafe-direct-unscoped` attempts to update or delete a policy with `metadata.origin != "USER_DEFINED"` or `index == 2147483647`
- **THEN** the server SHALL refuse with `UNIFI_TARGET_REFUSED` and issue zero controller writes

#### Scenario: Structural deletion and unadopt have no execution path

- **WHEN** all tools in Modes 1, 2, and 3 are inspected
- **THEN** no tool SHALL expose VLAN/network deletion, firewall zone deletion, or device unadoption

### Requirement: Language-neutral contract suite and runtime resource budgets

The repository SHALL maintain a language-neutral contract suite under `tests/contract/` validating all modes, error codes, selector parity, canonical JSON digests, reference scans, and broker protocol invariants. Each Go binary SHALL stay at or below 20 MiB idle RSS (target ~10–15 MiB) and achieve ~10 ms cold start.

#### Scenario: Full contract suite passes on built static binaries

- **WHEN** `tests/contract/runner.py` runs `tests/contract/cases/*.json` against both built static Go binaries across Mode 1, Mode 2, Mode 3, and synthetic fault injections
- **THEN** 100% of contract cases SHALL pass with zero skipped cases and zero leaked credentials

#### Scenario: Idle RSS and cold start within budget

- **WHEN** `unifi-agent-mcp` and `unifi-firewall-executor` are measured on Linux `amd64` in steady idle state and on `--version` invocation
- **THEN** each binary SHALL use at most 20 MiB idle RSS and cold-start near ~10 ms
