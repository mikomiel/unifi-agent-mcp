# Tasks

## 1. Contract Suite & Canonical JSON Baseline (Refs #44, #46, #47, #48)

- [x] 1.1 Create language-neutral `tests/contract/` kit (synthetic UniFi HTTP fake, synthetic broker mTLS/HTTP fake, `cases/*.json`, `runner.py`) modeled on `mikomiel/vikunja-agent-mcp/tests/contract/`.
- [x] 1.2 Export cross-language canonical JSON SHA-256 golden vectors from Python v0.5.1 `broker.canonical_json` (including `<`, `>`, `&`, non-ASCII runes, whole floats, nested slices, and extended v11 selectors).
- [x] 1.3 Run the baseline v0.5.1 contract subset against the existing Python package to confirm test harness accuracy before Go implementation.

## 2. Go Module, Runtime & Shared Transport (Refs #44)

- [x] 2.1 Initialize `go.mod` (`go 1.27.5`, zero dependencies for the Phase 2 core `internal/{runtime,unifi,policy,broker,firewall}` and `cmd/unifi-firewall-executor`; add `github.com/modelcontextprotocol/go-sdk v1.9.1` when wiring `internal/tools` and `cmd/unifi-agent-mcp`).
- [x] 2.2 Implement `internal/runtime/`: CLI flag handling (`--help`, `--version` with zero config), `*_FILE` mutually exclusive secret loading, strict ASCII int/bool parsers, named configuration errors (`#55`: `<STABLE_CODE>: <SETTING_NAME>: <fixed short reason>`, including controller URL/timeout, broker client settings, `scope.json` field path without value, read-only `UNIFI_MCP_PORT` message without mentioning approval, and a marker-value non-leak test across every secret env var and file), pure-Go systemd `sd_notify` (`READY=1`, `WATCHDOG=1`, `STOPPING=1` honoring `WATCHDOG_PID`/`WATCHDOG_USEC`), and structured JSON stderr logging.
- [x] 2.3 Implement `internal/unifi/` transport: shared persistent `http.Transport` (`Proxy: nil`, TLS 1.2+, `MaxIdleConnsPerHost: 8`), single-PEM unexpired leaf-cert pinning (`VerifyPeerCertificate`), redirect refusal (`http.ErrUseLastResponse`), 1 MiB response cap, path guard (`/v1/`, reject `..`), pagination, and bounded concurrent detail fetches (max 4).
- [x] 2.4 Implement unauthenticated `GET /health` (`{"status":"ok","service":"unifi-agent-mcp"}`) and HTTP transports (`streamable-http`, `http`, `sse`) plus `stdio` with post-bind `sd_notify`. (PR `#76`)

## 3. Nine Curated Read-Only Diagnostic Tools & MCP Annotations (Refs #46, #31)

- [x] 3.1 Port `unifi_config_map`, `unifi_active_clients`, `unifi_firewall_policies` (server-side `?filter=` with automatic unfiltered fallback), and single-pass `unifi_trace_endpoint` (enriched with bounded concurrent `clients/{clientId}` details and `acl-rules` references) preserving `unifi-read.v1`. (PRs `#70`, `#71`)
- [x] 3.2 Implement `unifi_traffic_matching_lists` (#31) with optional `site_id`, `list_type`, and `include_references` cross-reference resolution. (PR `#72`)
- [x] 3.3 Implement `unifi_device_health`, `unifi_wan_vpn_status`, `unifi_wifi_and_dns` (including optional `radius/profiles`), and `unifi_audit_firewall` with strict secret-free allowlists and graceful `partial: true` + `unavailable_relations` degradation. (PR `#72`)
- [x] 3.4 Attach MCP 2026-07-28 `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) to every tool across all modes. (PRs `#74`, `#75`)

## 4. Extended Selectors, Broker Alignment & Structured Executor Logs (Refs #48, #30)

- [x] 4.1 Implement `internal/policy/` canonical JSON encoder verified against Python golden vectors, plus extended v10.6+/v11.1 selectors (`IPV6_IID`, `REGION`, `SITE_TO_SITE_VPN_TUNNEL`, `APPLICATION`, `APPLICATION_CATEGORY`, `DOMAIN`, ICMP/ICMPv6 `typenameFilter`, nullable `timeFilter`), `PolicyScope`, permutation checks, traffic-list validation, fail-closed `scan_references`, and read-back comparison. (PRs `#65`, `#67`)
- [x] 4.2 Implement `internal/broker/`: mTLS client, single `X-UniFi-Executor-Capabilities: policy,reorder,traffic_list` header, 64 KiB response cap, 32 KiB canonical proposal cap, HTTP `429` -> `UNIFI_BROKER_RATE_LIMITED` without body leakage, `GET /v1/unifi/requests` with `404`/`405` -> `UNIFI_BROKER_UNSUPPORTED`, and OpenSSH Ed25519 grant verification (`<= 90 s`). (PRs `#66`, `#67`)
- [x] 4.3 Implement Mode 2 broker tools including `unifi_firewall_list_requests` (#30), bearer-token constant-time SHA-256 auth, and `UNIFI_MCP_ISOLATED_APPROVAL=1` guards. (PRs `#75`, `#76`)
- [x] 4.4 Implement `cmd/unifi-firewall-executor` (one-shot default + `UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS=1..60` daemon) with `level` (`info`/`warning`/`error`) on `unifi.executor.outcome`, structured `unifi.executor.error` JSON on `stderr`, and one-shot exit codes (`#56`: `0` empty/succeeded/refused, `1` broker-unreachable/failed/`uncertain` in `execute` or `reconcile` while finishing remaining queue items, `2` configuration error; daemon mode unchanged). (PR `#68`)
- [ ] 4.5 Track paired `privilege-broker` issue/PR for `GET /v1/unifi/requests` (and optional selector display labels in broker approval UI); verify fail-closed `UNIFI_BROKER_UNSUPPORTED` against `privilege-broker` 0.4.0. *(Fail-closed `UNIFI_BROKER_UNSUPPORTED` is implemented and unit/contract tested; paired `privilege-broker` endpoint remains open.)*

## 5. Mode 3 Unsafe Direct / YOLO & Hard-Blocked Invariants (Refs #47)

- [x] 5.1 Implement Mode 3 double opt-in validation (`--unsafe-direct-writes` + `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK`), refusing missing halves, wrong values, `UNIFI_BROKER_URL`, `UNIFI_MCP_READ_TOKEN*`/`UNIFI_MCP_REQUEST_TOKEN*`, or non-loopback HTTP without `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1` with exit `2`, plus `--unsafe-direct-unscoped` (with and without `UNIFI_FIREWALL_SCOPE_FILE`). (PR `#76`)
- [x] 5.2 Register the seven distinct `*_direct` tools with `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true`, unmistakable startup warning on `stderr`, and `unifi.direct.outcome` structured JSON audit records for every attempt. (PRs `#75`, `#76`)
- [x] 5.3 Verify Mode 3 preserves canonical schema validation, `scope.json` (by default), `protected_policy_ids` when `scope.json` is provided (device/port denylists deferred to #50), fail-closed `UNIFI_SCAN_INCOMPLETE` scans, and single-pass post-write read-back without write replay. (PRs `#75`, `#80`)
- [x] 5.4 Enforce and test hard blocks in Modes 1, 2, and 3 (including `--unsafe-direct-unscoped`): system-defined policies, default-index `2147483647` policies, VLAN/network deletion, firewall zone deletion, device unadoption, and secret disclosure. (PRs `#68`, `#75`, `#80`)

## 6. Packaging, CI, CodeQL, Dependabot & Release Automation (Refs #44)

- [x] 6.1 Add deterministic `scripts/build_wheels.py` building `manylinux_2_17_x86_64.musllinux_1_2_x86_64`, `manylinux_2_17_aarch64.musllinux_1_2_aarch64`, `macosx_13_0_x86_64`, and `macosx_13_0_arm64` static wheels (`SOURCE_DATE_EPOCH`, sorted entries, `0755` perms, `Root-Is-Purelib: false`, both static binaries placed directly in `{dist}.data/scripts/{unifi-agent-mcp,unifi-firewall-executor}` without Python shims, and embedded Go stdlib and third-party license files). (PR `#77`)
- [x] 6.2 Update `.github/workflows/ci.yml` (`go mod tidy -diff`, `go mod verify`, `gofmt`, `go vet`, `go test -race -shuffle=on`, cross-build check, `tests/contract/runner.py`, `public-content`, `dependency-review`). (PRs `#78`, `#79`)
- [x] 6.3 Ensure CodeQL covers Go once `go.mod` lands (automatically via GitHub CodeQL Default Setup, or by updating `.github/workflows/codeql.yml` if Advanced Setup is configured), and update `.github/dependabot.yml` to grouped weekly `gomod` updates (superseding Python `uv` #32). (PR `#79`)
- [x] 6.4 Update `.github/workflows/release.yml` (preserving `permissions: {}` and trusted-publishing `pypi` job) and `release-please-config.json` to emit four attested wheels, `SHA256SUMS`, and immutable GitHub Releases; update `README.md`, `docs/deployment.md`, and `docs/examples/*` with synthetic data only. (PR `#79` for release automation; this PR updates `README.md` and guides.)

## 7. Verification Against Installed Artifacts & Cutover (Refs #44, #46, #47, #48)

- [x] 7.1 Update `tests/contract/cases/*.json` for Go v1 contract changes (`#48` `UNIFI_BROKER_RATE_LIMITED`, `#55` named configuration errors, `#56` one-shot executor exit codes, new v11 diagnostic tools, Mode 3 flags) and run `tests/contract/runner.py` against both static Go binaries across Modes 1, 2, and 3 (100% pass, zero skipped cases, zero secret leakage). (PRs `#78`, `#80`)
- [ ] 7.2 Install the built release wheel in an isolated environment (`uv tool run --isolated --no-config --from dist/*.whl`) and verify both `unifi-agent-mcp --version` / `--help` and `unifi-firewall-executor --version` / `--help` plus `gh attestation verify` procedure on a release candidate. *(Offline wheel build, clean venv install, and `--version` checks are verified via `scripts/build_wheels.py` and `.github/workflows/release-wheels.yml`; `gh attestation verify` awaits the published `v1.0.0` release candidate.)*
- [x] 7.3 Benchmark idle RSS (`<= 20 MiB` per binary, target ~10–15 MiB) and cold start (~10 ms) on Linux `amd64` and record measurements in the PR. (PR `#80`: `3.43 ms` / `2.94 ms` `--version`, `4.22 ms` `stdio`, `10.73 MiB` `stdio` RSS, `10.59 MiB` HTTP RSS, `9.50 MiB` executor RSS.)
- [x] 7.4 Run `python3 scripts/check_estate_identifiers.py`, `gitleaks dir`, `gitleaks git`, and commit-message gitleaks scans; remove legacy Python `src/`, `pyproject.toml`, and `uv.lock` once parity is green and prepare `v1.0.0`. *(Legacy Python package removed in PR `#79`; `v1.0.0` release preparation tracked in PR `#60` awaiting merge.)*
