# UniFi Agent MCP

**Static Go MCP server for UniFi Network** (~10 MiB idle RSS, ~3–4 ms startup, zero Python runtime overhead) with 11 read-only UniFi v11 diagnostic tools (18 with optional read-only Gateway OS SSH) and guarded firewall and traffic matching list management.
Starts read-only by default, with opt-in passkey 2FA approvals via [privilege-broker](https://github.com/mikomiel/privilege-broker) and an opt-in `--unsafe-direct-writes` ("YOLO") mode for disposable labs.

| Mode | Tools | Credential in MCP | Best For | Approval |
| --- | --- | --- | --- | --- |
| **Mode 1: Read-Only** *(default)* | 11 diagnostic *(18 with SSH)* | Viewer API key | Safe inspection, audits, tracing | None needed (no write tools) |
| **Mode 2: Passkey 2FA** *(recommended for writes)* | 21 (11 read + 10 request/status/list; *28 with SSH; read token = 11 / 18*) | Viewer API key only (`write.key` isolated in executor) | Homelab & production firewall changes | WebAuthn passkey via `privilege-broker` `0.12.0+` (`0.4.0+` only with earlier `unifi-agent-mcp` single-operation releases) |
| **Mode 3: Unsafe Direct ("YOLO")** *(not recommended)* | 19 (11 read + 8 `*_direct`; *26 with SSH*) | Site Admin write key | Disposable labs / single-operator opt-in | None (double opt-in + hard blocks + audit log) |

### Why UniFi Agent MCP?

- **Read-only by default:** starts with 11 diagnostic tools (18 with optional Gateway OS SSH) and a **Viewer** API key — zero write tools registered until you opt in.
- **Hardware passkey 2FA, not prompt-only `confirm=true`:** Mode 2 isolates the Site Admin write key inside `unifi-firewall-executor` and requires a WebAuthn passkey approval via [privilege-broker](https://github.com/mikomiel/privilege-broker) bound to the canonical proposal SHA-256.
- **Official Integration API v1/v11, hard-blocked:** returns secret-free allowlisted `unifi-read.v1` envelopes and blocks `SYSTEM_DEFINED` rules, default-index (`2147483647`) rules, VLAN/zone deletion, and device unadoption in every mode.
- **Static Go footprint:** ~10 MiB idle RSS and ~3–4 ms cold start with zero Python runtime overhead.

## Quick Start (30 seconds)

Read-only mode needs only your controller's Integration API URL and a **Viewer** API key. With [uv](https://docs.astral.sh/uv/), add this to your MCP client config:

```json
{
  "mcpServers": {
    "unifi": {
      "command": "uvx",
      "args": ["unifi-agent-mcp"],
      "env": {
        "UNIFI_NETWORK_URL": "https://controller.example.test/proxy/network/integration",
        "UNIFI_NETWORK_API_KEY_FILE": "/path/to/viewer.key"
      }
    }
  }
}
```

The integration targets the official UniFi Network Integration API — see **UniFi Network → Integrations** on your controller or [Ubiquiti's API guide](https://help.ui.com/hc/en-us/articles/30076656117655-Getting-Started-with-the-Official-UniFi-API).

Client-specific configs for **Claude Code**, **Claude Desktop**, **Cursor**, **VS Code** (`${input:...}` secret prompts), **Codex CLI**, and **OpenCode** are in **[docs/clients.md](docs/clients.md)**.

### Let your AI agent set it up

Paste one of these prompts into Claude Code, Codex CLI, OpenCode, or Cursor to have your agent guide setup step by step:

**Quick Read-Only / Unified Gateway Setup (Mode 1, default):**

> Read `docs/agent-setup.md` (Track A) from a pinned release tag (for example `v1.2.0`) or local clone of `https://github.com/mikomiel/unifi-agent-mcp` and help me set up and verify read-only `unifi-agent-mcp`. Ask me first which MCP client, OS, controller URL, and TLS setup I use (and whether I want optional read-only Gateway OS SSH, disabled by default). Help pin a self-signed controller leaf certificate via `unifi-agent-mcp pin-cert` only after I confirm its SHA-256 fingerprint, configure my client with a Viewer API key file, run `--check` / `doctor` with that same environment and credentials, and run a first read-only `unifi_config_map` or `unifi_audit_gateway` audit. Never ask me to paste secrets into chat, never disable TLS verification, and ask before running `sudo` or editing global client configs.

**Full Passkey 2FA Stack (`privilege-broker` `0.12.0+` + `unifi-agent-mcp` Mode 2):**

> Read `docs/agent-setup.md` (Tracks B-0 and B) and `docs/upgrading.md` from a pinned release tag or local clone of `https://github.com/mikomiel/unifi-agent-mcp` and help me deploy or connect `privilege-broker` `0.12.0+` with split-privilege `unifi-agent-mcp` Mode 2. Guide me through hardware WebAuthn passkey enrollment, UniFi reverse-proxy routes (`docs/examples/nginx-unifi-broker.conf` or `docs/examples/Caddyfile-unifi-broker`) with `UNIFI_BROKER_OPERATOR_PROXY_TOKEN`, split Viewer (`unifi-firewall-mcp`) and Site Admin (`unifi-firewall-executor`) API keys, distinct requester/executor mTLS certificates, mirrored `scope.json` and `privilege-broker-unifi-policy.json`, and a harmless disabled-rule passkey canary. Never ask me to paste secrets into chat, never disable TLS verification, and ask before every privileged or host-mutating command.

### Try asking...

- *"Map my UniFi sites, VLANs, firewall zones, switches, and uplinks."*
- *"Why can't client `192.0.2.42` reach the DNS or web server on the other VLAN? Trace it across devices and firewall policies."*
- *"Run a read-only firewall audit and highlight broad allow rules, missing logging, and dangling or unused traffic matching lists."*
- *"Check device health, CPU/memory, uplink rates, and PoE power draw across my switches and access points."*
- *(Mode 2)* *"Draft a disabled firewall rule request allowing `192.0.2.42` to reach TCP `443` in the target zone pair and give me the passkey approval card."*

## Install

UniFi Agent MCP v1 ships static Go binaries (`unifi-agent-mcp` and `unifi-firewall-executor`) inside six platform wheels on [PyPI](https://pypi.org/project/unifi-agent-mcp/):

- `linux/amd64` (`manylinux_2_17_x86_64.musllinux_1_2_x86_64`)
- `linux/arm64` (`manylinux_2_17_aarch64.musllinux_1_2_aarch64`)
- `darwin/amd64` (`macosx_13_0_x86_64`)
- `darwin/arm64` (`macosx_13_0_arm64`)
- `windows/amd64` (`win_amd64`)
- `windows/arm64` (`win_arm64`)

There is no Python runtime overhead when running either binary. Use `uvx unifi-agent-mcp` as above, or install both binaries permanently with `uv tool install unifi-agent-mcp` or `pipx install unifi-agent-mcp`.

Measured Linux `amd64` footprint (PR `#80`):

- Cold start: `3.43 ms` median (`unifi-agent-mcp --version`), `2.94 ms` median (`unifi-firewall-executor --version`), `4.22 ms` median (`stdio` `initialize` + `tools/list`).
- Memory: `10.73 MiB` idle RSS (`13.19 MiB` peak) on `stdio`, `10.59 MiB` idle RSS (`12.96 MiB` peak) on HTTP, and `9.50 MiB` idle/peak RSS for `unifi-firewall-executor` after its first poll.

Each [GitHub release](https://github.com/mikomiel/unifi-agent-mcp/releases) publishes the six platform wheels, standalone release archives (`unifi-agent-mcp_<ver>_<os>_<arch>.tar.gz` / `.zip`), `SHA256SUMS` (plus a release-notes SHA-256 checksum table), build attestations, and a multi-arch OCI image at `ghcr.io/mikomiel/unifi-agent-mcp`:

```sh
gh release download --repo mikomiel/unifi-agent-mcp --pattern '*.whl' --pattern 'unifi-agent-mcp_*' --pattern SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify unifi_agent_mcp-*.whl --repo mikomiel/unifi-agent-mcp
```

For container deployments, see the Compose and Podman Quadlet templates: [docker-compose.readonly.yml](docs/examples/docker-compose.readonly.yml), [docker-compose.mode2.yml](docs/examples/docker-compose.mode2.yml), [unifi-readonly-mcp.container](docs/examples/unifi-readonly-mcp.container), [unifi-firewall-mcp.container](docs/examples/unifi-firewall-mcp.container), and [unifi-firewall-executor.container](docs/examples/unifi-firewall-executor.container).

Official MCP Registry (`server.json`), `.mcpb` bundles, and Homebrew formulas are planned follow-ups (not shipped in `v1.2.0`).

## Configure

Configure `UNIFI_NETWORK_URL` with the controller's HTTPS Integration API base, such as `https://controller.example.test/proxy/network/integration`. Provide the inspection key through `UNIFI_NETWORK_API_KEY` or `UNIFI_NETWORK_API_KEY_FILE` (never both) in the MCP launch environment.

TLS uses the system trust store by default. Set `UNIFI_NETWORK_PINNED_CERT_FILE` to a single verified controller leaf certificate PEM for a self-signed deployment. Set `UNIFI_NETWORK_TIMEOUT_SECONDS` to an integer from `1` to `60` seconds per controller call (default `10`). Startup configuration errors exit with code `2` and identify the offending setting without echoing secret or input values (`<CODE>: <SETTING_NAME>: <reason>`).

`unifi-agent-mcp` serves MCP over `stdio` by default (or set `UNIFI_MCP_TRANSPORT` to `streamable-http`, `http`, or `sse` on a loopback host, or on a non-loopback host with `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1`). Read-only mode refuses `UNIFI_MCP_READ_TOKEN*`, `UNIFI_MCP_REQUEST_TOKEN*`, and `UNIFI_NETWORK_WRITE_KEY*` variables at startup. Over HTTP transports, `GET /health` responds `200` with `{"status": "ok", "service": "unifi-agent-mcp"}` without authentication, and `systemd` `sd_notify` emits `READY=1` after bind, periodic `WATCHDOG=1` heartbeats when `WatchdogSec` is configured, and `STOPPING=1` on shutdown.

Built-in CLI helpers (`unifi-agent-mcp`): `--check` (offline config and cert-pin validation), `doctor [--json]` (live config, TLS, controller, scope, and broker preflight), `pin-cert` (interactive leaf-cert pin with SHA-256 confirmation), `init-scope` (UUID discovery and starter `scope.json` / broker policy), `check-update [--json]` (manual GitHub Releases check), and `--demo` (read-only synthetic UniFi Network 11 server with no controller connection). `unifi-firewall-executor` provides `--check` and `doctor [--json]`.

## Read-only diagnostic tools (Mode 1, default)

When `UNIFI_FIREWALL_SCOPE_FILE` is unset, `unifi-agent-mcp` registers 11 curated read-only diagnostic tools (18 with optional Gateway OS SSH). Every tool carries MCP `ToolAnnotations` (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true`):

| Tool | Purpose |
| --- | --- |
| `unifi_config_map` | Map sites, networks, zones, devices, uplinks, and port state. |
| `unifi_active_clients` | List active clients with inferred network/zone attachment and pagination. |
| `unifi_firewall_policies` | List firewall policies, zones, ordering (`site.ordering` when both zone IDs are passed), and resolved selectors. |
| `unifi_trace_endpoint` | Single-pass trace of active endpoints across devices, networks, client details, firewall policies, and switch ACL rules. |
| `unifi_traffic_matching_lists` | List site traffic matching lists with optional type filter and reverse firewall policy references. |
| `unifi_device_health` | Inspect device state, PoE port telemetry, and latest controller statistics (`uptime_seconds`, CPU/memory/load, heartbeat, uplink rates). |
| `unifi_wan_vpn_status` | Summarize WAN links, VPN servers, and site-to-site VPN tunnels without secrets. |
| `unifi_wifi_and_dns` | Inspect Wi-Fi broadcasts, DNS policies, and RADIUS profile metadata without secrets. |
| `unifi_audit_firewall` | Static read-only audit of firewall policies, zones, traffic matching lists, and ACL rule presence. |
| `unifi_acl_rules` | List secret-free switch ACL rules with optional `site_id` and `enabled` filters. |
| `unifi_audit_gateway` | Five-category composite read-only UniFi Gateway security and health audit (`firewall_hygiene`, `segmentation_logging`, `wifi_dns`, `physical_devices`, `wan_vpn`). |

### Optional read-only Gateway OS SSH (disabled by default)

Setting `UNIFI_GATEWAY_SSH_HOST`, `UNIFI_GATEWAY_SSH_KEY_FILE`, and `UNIFI_GATEWAY_SSH_KNOWN_HOSTS_FILE` (plus optional `UNIFI_GATEWAY_SSH_USER` default `root`, `UNIFI_GATEWAY_SSH_PORT` default `22`, `UNIFI_GATEWAY_SSH_TIMEOUT_SECONDS` default `20`) adds 7 zero-argument read-only tools returning bounded `unifi-gateway-os.v1` envelopes over hardened OpenSSH (`StrictHostKeyChecking=yes`, zero runtime TOFU): `unifi_device_info`, `unifi_uptime`, `unifi_memory_storage`, `unifi_network_interfaces`, `unifi_routes`, `unifi_wireguard_tunnels`, and `unifi_key_processes`. `--demo` refuses `UNIFI_GATEWAY_SSH_*`. The published distroless OCI image (`ghcr.io/mikomiel/unifi-agent-mcp`) contains only the static Go binaries and licenses (no OpenSSH `ssh` binary), so optional Gateway OS SSH requires running natively (`uvx` / standalone archive) or a custom image with OpenSSH `ssh` on `PATH`.

### Built-in MCP prompts

Modes 1 and 3 register 9 read-first prompts (`10` in Mode 2 with `recover-uncertain-request`): `audit-firewall`, `trace-client`, `device-health-check`, `plan-firewall-change`, `audit-gateway`, `audit-vpn-isolation`, `audit-wifi-and-physical`, `audit-iot-segmentation`, and `plan-mode2-migration`.

## Enable firewall requests (Mode 2, recommended for writes)

Set `UNIFI_FIREWALL_SCOPE_FILE` to a JSON file that names what the service and executor may change. It needs a non-empty `targets` array, a non-empty `traffic_list_sites` array, or both. Each target names `site_id`, `source_zone`, and `destination_zone` UUIDs. Admit only intended data zone pairs and keep gateway management pairs outside `targets`. Optional fields:

- `protected_policy_ids`: UUIDs of rules that no request may edit, delete, or move.
- `allow_reorder`: `true` lets a request set the order of user-defined rules in each target zone pair. Requires `targets`. Default is `false`.
- `traffic_list_sites`: UUIDs of sites where requests may create, update, and delete traffic matching lists.
- `traffic_list_exceptions`: object mapping a traffic matching list UUID to an array of rule UUIDs. Updating that list may affect those rules even when they are protected or outside `targets`.

```json
{
  "targets": [
    {
      "site_id": "a1000000-0000-4000-8000-000000000001",
      "source_zone": "a1000000-0000-4000-8000-000000000002",
      "destination_zone": "a1000000-0000-4000-8000-000000000003"
    }
  ],
  "protected_policy_ids": ["a2000000-0000-4000-8000-000000000001"],
  "allow_reorder": true,
  "traffic_list_sites": ["a1000000-0000-4000-8000-000000000001"],
  "traffic_list_exceptions": {
    "a3000000-0000-4000-8000-000000000001": [
      "a2000000-0000-4000-8000-000000000001"
    ]
  }
}
```

Provide distinct, high-entropy `UNIFI_MCP_READ_TOKEN` and `UNIFI_MCP_REQUEST_TOKEN` values (or `UNIFI_MCP_READ_TOKEN_FILE` and `UNIFI_MCP_REQUEST_TOKEN_FILE`, never both), each at least 32 characters. By default, Mode 2 binds loopback on `UNIFI_MCP_PORT` (default `8080`) over `streamable-http` (or `sse` / `http` via `UNIFI_MCP_TRANSPORT`) and requires a TLS frontend for remote clients. The request token grants all 21 tools (11 diagnostic + 10 approval/status/list; 28 with SSH); the read token grants the 11 diagnostic tools (18 with SSH).

A dedicated endpoint can serve the approval tools without MCP bearer tokens by setting `UNIFI_MCP_ISOLATED_APPROVAL=1` on `unifi-agent-mcp`. The CLI refuses `UNIFI_MCP_ISOLATED_APPROVAL=1` if any `UNIFI_MCP_*_TOKEN*` variable is set, or if `UNIFI_MCP_HOST` is non-loopback without `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1`. Restrict that endpoint with transport or host firewall admission. See the [deployment guide](docs/deployment.md), [architecture guide](docs/architecture.md), and blank templates in [examples](https://github.com/mikomiel/unifi-agent-mcp/tree/main/docs/examples).

Configure `UNIFI_BROKER_URL`, `UNIFI_BROKER_CLIENT_CERT_FILE`, `UNIFI_BROKER_CLIENT_KEY_FILE`, and optional `UNIFI_BROKER_CA_FILE` for the caller's broker mTLS identity. Use [privilege-broker](https://github.com/mikomiel/privilege-broker) `0.12.0` or later (`0.4.0+` for earlier single-operation releases; `unifi-firewall-executor` `1.1.0+` requires `0.12.0+` for the `policy_batch` capability token) and mirror `allow_reorder` and `traffic_list_sites` in the broker's UniFi policy.

## Approval tools (Mode 2)

Each proposal tool builds a typed proposal, submits it to the broker, and returns the request ID and approval link without writing to the controller. Proposal tools carry `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: false`, `openWorldHint: true`; status and listing tools carry `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true`.

| Tool | Annotations | Purpose |
| --- | --- | --- |
| `unifi_firewall_create_request` | `readOnly: false`, `destructive: false` | Queue creation of a disabled user-defined rule. |
| `unifi_firewall_update_request` | `readOnly: false`, `destructive: false` | Queue replacement or clearing of fields on a user-defined rule. |
| `unifi_firewall_delete_request` | `readOnly: false`, `destructive: false` | Queue deletion of a user-defined rule. |
| `unifi_firewall_reorder_request` | `readOnly: false`, `destructive: false` | Queue a new user-defined rule order for one zone pair. |
| `unifi_firewall_batch_request` | `readOnly: false`, `destructive: false` | Queue a single-approval batch (`1`–`20` create/update/delete steps + optional `after_order`) for one zone pair. Requires `privilege-broker 0.12.0+`. |
| `unifi_traffic_list_create_request` | `readOnly: false`, `destructive: false` | Queue creation of a traffic matching list. |
| `unifi_traffic_list_update_request` | `readOnly: false`, `destructive: false` | Queue replacement of a list's name and items. |
| `unifi_traffic_list_delete_request` | `readOnly: false`, `destructive: false` | Queue deletion of an unreferenced list. |
| `unifi_firewall_request_status` | `readOnly: true`, `destructive: false` | Read approval and verified execution outcome for one request. |
| `unifi_firewall_list_requests` | `readOnly: true`, `destructive: false` | List bounded non-secret approval request summaries (`GET /v1/unifi/requests`). Requires `privilege-broker 0.12.0+` (fails closed with `UNIFI_BROKER_UNSUPPORTED` on older brokers). |

### Firewall policy & traffic matching list rules

A create or edit uses Integration API field names: `name`, `description`, `action`, `source`, `destination`, `ipProtocolScope`, `connectionStateFilter`, `ipsecFilter`, `schedule`, `loggingEnabled`, and `reportFlowEnabled`. A create always starts disabled. An edit replaces the fields it names, clears the fields listed in `clear`, and keeps the rest. When `reportFlowEnabled` is omitted or cleared, controllers that support flow reporting default it to `true`; pass `reportFlowEnabled: false` to disable it.

In addition to core IP, network, MAC (source only), port, and VPN server selectors, v1 ships typed support for extended UniFi Network `10.6+` / `11.1+` selectors:

- `IPV6_IID`
- `REGION`
- `SITE_TO_SITE_VPN_TUNNEL`
- `APPLICATION` and `APPLICATION_CATEGORY`
- `DOMAIN`
- ICMP / ICMPv6 `typenameFilter`
- Explicit `null` `timeFilter` on schedules

An edit or delete requires an unprotected `USER_DEFINED` rule in a configured zone pair and refuses default-index (`2147483647`) rules.

A reorder specifies the complete new order of user-defined rules in one zone pair as `beforeSystemDefined` and `afterSystemDefined` UUID arrays. It must be a changed permutation of the current order, and protected rules must keep their array and position.

A `policy_batch` bundles `1`–`20` ordered steps (`create` starting disabled with optional `ref:`-prefixed `client_ref`, `update`, `delete`) plus an optional `after_order` for one directed zone pair under one passkey approval and `32 KiB` canonical JSON limit. Pre-flight drift checks run before step `0`; once dispatched, steps run sequentially with per-step read-back and zero automatic retries or rollbacks. Redundant `after_order` writes are skipped (`skipped_already_matched`). Mid-batch errors, timeouts, grant expiry, or panics report `uncertain` with `UNIFI_BATCH_PARTIAL_UNCERTAIN` (or `UNIFI_READBACK_UNVERIFIED` when step `0` fails before verifying any step) and verified-only IDs in `result.batch`: Mode 2 `Execute` recovers and returns the outcome so `RunReady` reports it without exiting mid-queue, while Mode 3 `ExecuteBatchDirect` emits `unifi.direct.outcome` before re-panicking.

A traffic matching list has a `name`, a `type`, and `1` to `2,000` `items` (`PORTS`: `PORT_NUMBER`, `PORT_NUMBER_RANGE`; `IPV4_ADDRESSES`: `IP_ADDRESS`, `SUBNET`, `IP_ADDRESS_RANGE`; `IPV6_ADDRESSES`: `IP_ADDRESS`, `SUBNET`). Addresses are canonicalized; scoped IPv6, subnets with host bits, duplicates, and no-op updates are refused. Updates cannot change `type`.

Both preview and executor scan every firewall policy of the site for references to the list. An incomplete, failed, or truncated scan refuses with `UNIFI_SCAN_INCOMPLETE`. Deletes fail with `UNIFI_TRAFFIC_LIST_REFERENCED` if any policy references the list. Updates fail with `UNIFI_TRAFFIC_LIST_REFERENCED` if a `SYSTEM_DEFINED`, derived, or default-index (`2147483647`) policy references the list, or if a protected/out-of-scope policy references it without a matching `traffic_list_exceptions` entry.

The broker caps canonical JSON proposals at `32 KiB`. Larger proposals fail locally with `UNIFI_INPUT_INVALID` (or `UNIFI_BROKER_REFUSED` if rejected by the broker).

## Mode 3: Opt-In Unsafe Direct (`--unsafe-direct-writes`, not recommended)

For disposable labs or explicit single-operator risk acceptance without passkey approval, `unifi-agent-mcp` supports direct controller writes only with **both** opt-in controls set:

- CLI flag `--unsafe-direct-writes`
- Environment variable `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK`

Missing either half, setting `UNIFI_BROKER_URL`, setting `UNIFI_MCP_ISOLATED_APPROVAL=1`, setting any `UNIFI_MCP_*_TOKEN*` variable, or binding non-loopback HTTP without `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1` fails startup with exit code `2`. By default, Mode 3 still requires `UNIFI_FIREWALL_SCOPE_FILE`. Passing `--unsafe-direct-unscoped` (with `--unsafe-direct-writes`) waives site/zone targeting; if `UNIFI_FIREWALL_SCOPE_FILE` is still supplied, `protected_policy_ids`, `allow_reorder`, and `traffic_list_exceptions` remain enforced.

Mode 3 registers the 11 diagnostic tools plus 8 distinct direct mutation tools (19 total; 26 with SSH; `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true`):

- `unifi_firewall_create_direct`
- `unifi_firewall_update_direct`
- `unifi_firewall_delete_direct`
- `unifi_firewall_reorder_direct`
- `unifi_firewall_batch_direct`
- `unifi_traffic_list_create_direct`
- `unifi_traffic_list_update_direct`
- `unifi_traffic_list_delete_direct`

Mode 3 prints an unmistakable warning to `stderr` at startup, emits a non-secret structured JSON audit line (`unifi.direct.outcome`) on `stderr` for every attempt (including argument/policy refusals), runs one write with no replay, and performs single-pass read-back verification. Hard blocks remain enforced in every mode (including `--unsafe-direct-unscoped`): no `SYSTEM_DEFINED` or default-index (`2147483647`) rule mutations, no VLAN/network deletion, no firewall zone deletion, no device unadoption, and no secret disclosure.

## Run the trusted executor

Run `unifi-firewall-executor` with its own broker mTLS identity and controller credentials. Set `UNIFI_BROKER_EXECUTOR_IDENTITY` to the registered broker identity and `UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE` to the pinned OpenSSH Ed25519 public key. Give only this process `UNIFI_NETWORK_WRITE_KEY` or `UNIFI_NETWORK_WRITE_KEY_FILE`. Supply the same controller URL, trust configuration, and firewall scope file. Validate offline with `--check` or run live preflight checks with `doctor [--json]`.

By default, each invocation drains the bounded approved and recovery queues once without aborting early and exits:

- `0`: queue empty, or every request finished `succeeded` or `refused`.
- `1`: broker unreachable, per-request broker/claim/grant/report error, or any request finished `failed` or `uncertain` (remaining queued items are still drained).
- `2`: configuration error (`<CODE>: <SETTING_NAME>: <reason>` on `stderr`).

Each executed or reconciled request emits one non-secret single-line JSON record (`unifi.executor.outcome`) on `stderr` containing `level` (`info`, `warning`, or `error`), `phase`, `request_id`, `operation`, `state`, `code`, and optional observed ID. Errors emit structured `unifi.executor.error` JSON records on `stderr` (`event`, `level`, `code`, optional `http_status` and `request_id`).

Set `UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS` to an integer from `1` to `60` to run as a continuous polling daemon with `systemd` `sd_notify` readiness (`READY=1`), per-pass watchdog heartbeats (`WATCHDOG=1`), status updates (`STATUS=broker=...`), and clean shutdown (`STOPPING=1`) on `SIGTERM`/`SIGINT`. See [docs/deployment.md](docs/deployment.md), [docs/runbooks.md](docs/runbooks.md), and [systemd unit examples](https://github.com/mikomiel/unifi-agent-mcp/tree/main/docs/examples).

**Upgrade ordering:** upgrade `privilege-broker` to `0.12.0+` **before** upgrading `unifi-firewall-executor`. This executor unconditionally sends `X-UniFi-Executor-Capabilities: policy,reorder,traffic_list,policy_batch` on every work, claim, and recovery call, and `privilege-broker < 0.12.0` rejects unknown capability tokens with HTTP `400` on `GET /v1/unifi/work`. Traffic matching list results carry `observed_list_id`, policy results carry `observed_policy_id`, `policy_batch` results carry bounded `batch` details (mutually exclusive with observed IDs; omitted on batch-less `refused`/`failed` results), and reorder results carry no observed ID. Keep `allow_reorder` and `traffic_list_sites` synchronized with the broker's UniFi policy.

## Agent Skill

This repository bundles an Agent Skill at [`skills/unifi-network/SKILL.md`](skills/unifi-network/SKILL.md) with a read-first diagnostic decision tree, sequential zone-pair rules, passkey approval-card formatting, and `uncertain` recovery steps. See [docs/clients.md#agent-skill](docs/clients.md#agent-skill) to load it into Agent Skills–compatible clients.

## Documentation

- [docs/agent-setup.md](docs/agent-setup.md) — interactive setup and deployment playbook for coding agents (Modes 1–3, guardrails, verification).
- [docs/clients.md](docs/clients.md) — setup guides for Claude Code, Claude Desktop, Cursor, VS Code, Codex CLI, OpenCode, and the bundled Agent Skill.
- [docs/architecture.md](docs/architecture.md) — trust boundaries, Modes 1–3, protocol contracts, error codes, and measured footprint.
- [docs/deployment.md](docs/deployment.md) — split-privilege `systemd`, mTLS, `nftables`, and canary verification guide.
- [docs/unifi-api-reference.md](docs/unifi-api-reference.md) — tool-to-endpoint mapping, degradation rules, and controller quirks.
- [docs/runbooks.md](docs/runbooks.md) — certificate/key rotation, `uncertain` recovery, drift/scan triage, and rollback procedures.
- [docs/upgrading.md](docs/upgrading.md) — version-skew ordering (`privilege-broker` first), release-specific upgrade notes, pre-restart checks, and rollback.

Use [GitHub Issues](https://github.com/mikomiel/unifi-agent-mcp/issues) for defects and feature requests. See [SECURITY.md](SECURITY.md) for private vulnerability reporting.

Licensed under [Apache-2.0](LICENSE).
