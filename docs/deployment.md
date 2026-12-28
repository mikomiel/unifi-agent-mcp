# Split-Privilege Deployment Guide

This guide describes how to deploy `unifi-agent-mcp` v1 (static Go binaries) alongside [privilege-broker](https://github.com/mikomiel/privilege-broker) (`0.12.0` or later for `policy_batch`, `GET /v1/unifi/requests`, and `unifi-firewall-executor` `1.1.0+`; `0.4.0+` for earlier single-operation releases) using dedicated OS accounts, split controller credentials, mTLS broker identities, and network-layer admission.

Blank templates for every file below live under [`docs/examples/`](examples/).

## Architecture

```text
  MCP Client (agent host)
         |
         | streamable-http / sse (admitted by host firewall or loopback TLS)
         v
  unifi-firewall-mcp  (OS user: unifi-firewall-mcp)
    - holds ONLY Viewer API key (UNIFI_NETWORK_API_KEY_FILE)
    - holds requester mTLS client cert + key
    - NO write key, NO signing key
         |
         | POST /v1/unifi/requests (mTLS)
         v
  privilege-broker 0.12.0+ (separate host or container)
    - WebAuthn passkey ceremony bound to canonical proposal SHA-256
    - signs short-lived Ed25519 grant (max 90s)
         ^
         | GET /v1/unifi/work, POST /claim, POST /result (distinct executor mTLS)
         |
  unifi-firewall-executor  (OS user: unifi-firewall-executor)
    - polling daemon (Type=notify + WatchdogSec) or one-shot timer
    - holds Network Site Admin write key (UNIFI_NETWORK_WRITE_KEY_FILE)
    - verifies Ed25519 grant against pinned UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE
         |
         | Integration API HTTPS + pinned leaf cert
         v
  UniFi Network Controller (https://controller.example.test/proxy/network/integration)
```

Keep the requester endpoint (`unifi-firewall-mcp`) and the executor (`unifi-firewall-executor`) under separate OS users with mode `0640`/`0600` credentials so the MCP process can never read the controller write key or executor mTLS private key.

## Choosing an Approval Endpoint Mode

`unifi-agent-mcp` supports two Mode 2 approval transport layouts:

1. **Bearer-token loopback mode (default)**
   - Leave `UNIFI_MCP_ISOLATED_APPROVAL` unset (or `0`).
   - Requires `UNIFI_MCP_READ_TOKEN` and `UNIFI_MCP_REQUEST_TOKEN` (or their `*_FILE` counterparts), each at least 32 characters and distinct.
   - Binds strictly to loopback (`127.0.0.1`, `::1`, or `localhost`). Put a TLS reverse proxy in front if remote clients connect.
2. **Isolated approval-endpoint mode (`UNIFI_MCP_ISOLATED_APPROVAL=1`)**
   - Intended when a dedicated service runs only for admitted requesters (for example, MCP clients that cannot attach custom `Authorization` headers) and admission is enforced by host firewall rules (`nftables`) or an authenticating proxy.
   - Refuses to start (exit code `2`) if any `UNIFI_MCP_READ_TOKEN*` or `UNIFI_MCP_REQUEST_TOKEN*` variable is set.
   - Refuses non-loopback `UNIFI_MCP_HOST` binds unless `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1` is set explicitly.

> **Mode 3 (Unsafe Direct — Not Recommended for Production)**
>
> `--unsafe-direct-writes` paired with `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK` runs direct controller writes from `unifi-agent-mcp` without `privilege-broker` or WebAuthn passkey approval. Avoid Mode 3 on production or shared networks; keep the Site Admin write key isolated in `unifi-firewall-executor`. If used in a disposable lab, note that hard blocks (`SYSTEM_DEFINED` rules, default-index `2147483647` rules, VLAN/zone deletion, device unadoption, and secret disclosure) remain enforced, every attempt writes a non-secret `unifi.direct.outcome` JSON audit record to `stderr`, and `--unsafe-direct-unscoped` waives site/zone targeting while still honoring `protected_policy_ids`, `allow_reorder`, and `traffic_list_exceptions` whenever `UNIFI_FIREWALL_SCOPE_FILE` is provided.

## Step 1: Create Accounts and Install the Package

Create unprivileged system accounts and configuration directories:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin unifi-firewall-mcp
sudo useradd --system --no-create-home --shell /usr/sbin/nologin unifi-firewall-executor
sudo install -d -o root -g root -m 0755 /etc/unifi-agent-mcp
```

Install one exact version from PyPI into an isolated tool directory and expose both static Go binaries under `/usr/local/bin/`:

```sh
sudo env UV_TOOL_DIR=/usr/local/lib/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin \
  uv tool install unifi-agent-mcp==X.Y.Z
unifi-agent-mcp --version
unifi-firewall-executor --version
```

Each [GitHub release](https://github.com/mikomiel/unifi-agent-mcp/releases) publishes six static platform wheels (`linux/amd64` glibc+musl, `linux/arm64` glibc+musl, `darwin/amd64`, `darwin/arm64`, `windows/amd64` / `win_amd64`, `windows/arm64` / `win_arm64`), standalone archives (`unifi-agent-mcp_<ver>_<os>_<arch>.tar.gz` / `.zip`), `SHA256SUMS` (plus a release-notes SHA-256 checksum table), build attestations, and a multi-arch OCI image at `ghcr.io/mikomiel/unifi-agent-mcp`. Verify downloaded artifacts with `gh attestation verify` before installing offline:

```sh
gh release download vX.Y.Z --repo mikomiel/unifi-agent-mcp --pattern '*.whl' --pattern 'unifi-agent-mcp_*' --pattern SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify unifi_agent_mcp-X.Y.Z-*.whl --repo mikomiel/unifi-agent-mcp
```

For container deployments (`docker compose` or Podman Quadlet), adapt the templates under `docs/examples/`:

- [docker-compose.readonly.yml](examples/docker-compose.readonly.yml) — Mode 1 Compose stack
- [docker-compose.mode2.yml](examples/docker-compose.mode2.yml) — split-privilege Mode 2 Compose stack
- [unifi-readonly-mcp.container](examples/unifi-readonly-mcp.container) — Mode 1 Podman Quadlet
- [unifi-firewall-mcp.container](examples/unifi-firewall-mcp.container) — Mode 2 requester Podman Quadlet
- [unifi-firewall-executor.container](examples/unifi-firewall-executor.container) — Mode 2 executor Podman Quadlet

Official MCP Registry (`server.json`), `.mcpb` bundles, and Homebrew formulas are planned follow-ups (not shipped in `v1.2.0`).

Both binaries are static (`CGO_ENABLED=0`) and run without a Python runtime. Typical Linux `amd64` memory footprint is ~10–13 MiB RSS per process (see [architecture.md](architecture.md#measured-footprint--performance-linux-amd64-pr-80)).

## Step 2: Provision Controller Credentials and TLS Pin

On the UniFi controller:

1. Export a controller backup and verify independent local console access.
2. Create a read-only **Viewer** account and API key for inspection (`viewer.key`).
3. Create a dedicated **Network Site Admin** local account and API key for writes (`write.key`). Keep VLANs, Networks, and Zones protected by keeping the write key isolated to `unifi-firewall-executor`.
4. Save the verified controller leaf certificate PEM as `/etc/unifi-agent-mcp/controller-cert.pem` (`root:root 0644`, e.g., via `sudo unifi-agent-mcp pin-cert --url https://controller.example.test --out /etc/unifi-agent-mcp/controller-cert.pem`). It must contain exactly one unexpired `CERTIFICATE` block.

With `systemd >= 250`, keep raw secret files owned `root:root 0600` and project them into each unit with `LoadCredential=` (`%d/unifi-api-key` and `%d/unifi-write-key`):

```text
/etc/unifi-agent-mcp/viewer.key   # mode 0600, root:root — one line, Viewer API key
/etc/unifi-agent-mcp/write.key    # mode 0600, root:root — one line, Site Admin API key
```

If running outside `systemd >= 250` (for example with `EnvironmentFile=` alone or in a container), pass `UNIFI_NETWORK_API_KEY` / `UNIFI_NETWORK_WRITE_KEY` directly, or point `UNIFI_NETWORK_*_KEY_FILE` at a file readable only by that service user (`root:unifi-firewall-mcp 0640` for `viewer.key`, `root:unifi-firewall-executor 0640` for `write.key`) — never expose a `root:root 0600` file via `*_FILE` to an unprivileged process. Never set both `VAR` and `VAR_FILE` at the same time.

## Step 3: Define `scope.json` and Mirror Policy on the Broker

Start from [`docs/examples/scope.json`](examples/scope.json) (or scaffold both files from live UUIDs with `unifi-agent-mcp init-scope`) and write `/etc/unifi-agent-mcp/scope.json` (`root:root 0644`, non-secret policy readable by both services):

- Set `targets` to only the intended data zone pairs (`site_id`, `source_zone`, `destination_zone`). Keep gateway management pairs out of `targets`.
- Add sensitive rules (such as remote administration VPN rules) to `protected_policy_ids`.
- Set `allow_reorder` and `traffic_list_sites` to match the capabilities you want to enable.

Start from [`docs/examples/privilege-broker-unifi-policy.json`](examples/privilege-broker-unifi-policy.json) to configure `UNIFI_BROKER_POLICY_FILE` on the `privilege-broker` (`0.12.0+`) host:

- Keep `requesters` and `executor` CNs/identities strictly distinct.
- Restrict `executor_sources` to the executor host's egress IP(s).
- Keep `targets`, `allow_reorder`, and `traffic_list_sites` synchronized with `/etc/unifi-agent-mcp/scope.json`. The broker refuses operations omitted from its policy, and the executor re-checks `scope.json` locally before applying any signed grant.

## Step 4: Provision mTLS Certificates and Broker Signing Key

Issue two distinct client certificates signed by the broker's client CA:

- `/etc/unifi-agent-mcp/mcp-client.crt` and `mcp-client.key` (`root:unifi-firewall-mcp 0640`)
- `/etc/unifi-agent-mcp/executor-client.crt` and `executor-client.key` (`root:unifi-firewall-executor 0640`)

Copy the broker's server CA bundle to `/etc/unifi-agent-mcp/broker-ca.pem` (`0644`) and the broker's Ed25519 SSH signing public key to `/etc/unifi-agent-mcp/broker-signing.pub` (`0644`). Verify that the signing key begins with `ssh-ed25519`.

## Step 5: Configure Network Admission (`nftables`) for Isolated Mode

When binding `unifi-firewall-mcp` on `0.0.0.0:8958` with `UNIFI_MCP_ISOLATED_APPROVAL=1`, apply an explicit ingress allowlist so only approved agent hosts can reach port `8958`. See [`docs/examples/unifi-firewall-mcp.nft`](examples/unifi-firewall-mcp.nft):

- Replace `198.51.100.10` and `198.51.100.20` with your admitted requester host IPs.
- Load the table with `nft -f /etc/nftables.d/unifi-firewall-mcp.nft` before starting the MCP service.

## Step 6: Install `systemd` Units and Start Services

Copy [`docs/examples/unifi-firewall-mcp.service`](examples/unifi-firewall-mcp.service) and [`docs/examples/unifi-firewall-executor.service`](examples/unifi-firewall-executor.service) into `/etc/systemd/system/`, adjust paths/URLs if needed, then start and verify:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now unifi-firewall-mcp.service unifi-firewall-executor.service
sudo systemctl status unifi-firewall-mcp.service unifi-firewall-executor.service
```

Startup configuration failures exit with code `2` and log named errors without echoing secret or input values (`#55`):

```text
<CODE>: <SETTING_NAME>: <fixed short reason>
```

For example: `UNIFI_MCP_CONFIG: UNIFI_MCP_READ_TOKEN: must be at least 32 characters` or `UNIFI_EXECUTOR_CONFIG: UNIFI_FIREWALL_SCOPE_FILE: invalid at targets.0.site_id: must be a UUID`.

Notes on unit types and executor modes:

- `unifi-firewall-executor.service` runs in daemon mode (`UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS=5`) with `Type=notify` and `WatchdogSec=900s`. It emits `READY=1` after configuration validation, `WATCHDOG=1` and `STATUS=broker=...` after each queue drain pass, `STOPPING=1` on `SIGTERM`/`SIGINT`, `unifi.executor.outcome` JSON records (including `level`), and `unifi.executor.error` JSON records on `stderr` for broker or per-request failures.
- When run **without** `UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS` (for example via a `systemd` timer), `unifi-firewall-executor` drains the bounded queue once and exits (`#56`):
  - `0`: queue empty, or every request finished `succeeded` or `refused` with no errors.
  - `1`: broker unreachable, per-request error, or any request finished `failed` or `uncertain` (remaining queued items are still drained).
  - `2`: configuration error.
- `unifi-firewall-mcp.service` runs with `Type=notify` and `WatchdogSec=120s` (emitting `READY=1` after the HTTP socket binds, `WATCHDOG=1` heartbeats, and `STOPPING=1` on shutdown) and serves an unauthenticated `GET /health` probe returning `{"status":"ok","service":"unifi-agent-mcp"}`.

### Executor Structured Logs and Sample Alerts

`unifi-firewall-executor.service` emits single-line, non-secret JSON records on `stderr` and updates `systemd` status after each pass:

| Event / Signal | Key Fields | Purpose |
| --- | --- | --- |
| `unifi.executor.broker` | `level` (`info`/`error`), `state` (`reachable`/`unreachable`), optional `code`, optional `http_status` | Emitted once on initial reachability check and on each reachable/unreachable transition. |
| `unifi.executor.outcome` | `level` (`info`/`warning`/`error`), `phase` (`execute`/`reconcile`), `request_id`, `operation`, `state`, `code`, optional `observed_policy_id`/`observed_list_id`/`batch` | One record per executed or reconciled request. |
| `unifi.executor.error` | `level` (`error`), `code`, optional `http_status`, optional `request_id` | Emitted on broker pass or per-request failures (repeated identical pass errors are throttled to once per `60` s in daemon mode). |
| `systemd` `STATUS=` | `broker=reachable\|unreachable last_ok=<RFC3339\|none> [last_error=<CODE>]` | Visible in `systemctl status unifi-firewall-executor.service`. |

Sample alerts (adapt job/unit labels to your collector; `journald` equivalents use `journalctl -u unifi-firewall-executor.service`):

1. **Sustained broker outage (no `reachable` transition after `unreachable` for >= 5 min):**

   ```yaml
   alert: UnifiExecutorBrokerUnreachable
   expr: |
     max_over_time(count_over_time({unit="unifi-firewall-executor.service"} |= `"event":"unifi.executor.broker"` |= `"state":"unreachable"` [5m])[5m:1m]) > 0
     unless
     count_over_time({unit="unifi-firewall-executor.service"} |= `"event":"unifi.executor.broker"` |= `"state":"reachable"` [5m]) > 0
   for: 5m
   annotations:
     summary: "unifi-firewall-executor cannot reach privilege-broker"
     description: "Check systemctl status unifi-firewall-executor.service for last_ok and last_error, plus the last unifi.executor.error http_status."
   ```

2. **Uncertain execution outcome (requires read-only live reconciliation, never blind retry):**

   ```yaml
   alert: UnifiExecutorOutcomeUncertain
   expr: |
     count_over_time({unit="unifi-firewall-executor.service"} |= `"event":"unifi.executor.outcome"` |= `"state":"uncertain"` [5m]) > 0
   annotations:
     summary: "unifi-firewall-executor recorded an uncertain outcome (UNIFI_READBACK_UNVERIFIED or UNIFI_BATCH_PARTIAL_UNCERTAIN)"
     description: "Follow docs/runbooks.md section 4 to inspect live controller state before submitting a new proposal."
   ```

## Step 7: Smoke-Test and Canary Verification

1. Run preflight validation before sending changes using each service's own environment and credentials (not a bare operator shell). For `EnvironmentFile=` setups based on [`unifi-firewall-mcp.env.example`](examples/unifi-firewall-mcp.env.example) and [`unifi-firewall-executor.env.example`](examples/unifi-firewall-executor.env.example):

   ```sh
   sudo systemd-run --wait --pipe --collect -p User=unifi-firewall-mcp \
     -p EnvironmentFile=/etc/unifi-agent-mcp/mcp.env \
     /usr/local/bin/unifi-agent-mcp --check
   sudo systemd-run --wait --pipe --collect -p User=unifi-firewall-mcp \
     -p EnvironmentFile=/etc/unifi-agent-mcp/mcp.env \
     /usr/local/bin/unifi-agent-mcp doctor --json
   sudo systemd-run --wait --pipe --collect -p User=unifi-firewall-executor \
     -p EnvironmentFile=/etc/unifi-agent-mcp/executor.env \
     /usr/local/bin/unifi-firewall-executor --check
   sudo systemd-run --wait --pipe --collect -p User=unifi-firewall-executor \
     -p EnvironmentFile=/etc/unifi-agent-mcp/executor.env \
     /usr/local/bin/unifi-firewall-executor doctor --json
   ```

   For units using inline `Environment=` and `LoadCredential=` (as in the `.service` templates above), pass the same `-p Environment=...` and `-p LoadCredential=...` properties (or add `ExecStartPre=/usr/local/bin/unifi-agent-mcp --check` / `ExecStartPre=/usr/local/bin/unifi-firewall-executor --check` in the unit). For container deployments, run the check inside the configured container (for example `docker compose run --rm unifi-readonly-mcp --check`).
2. Connect an MCP client using [`docs/examples/mcp-client.json`](examples/mcp-client.json) and call `unifi_config_map` and `unifi_firewall_policies`. Replace `203.0.113.10` with the MCP server host IP (and ensure the client host IP is admitted in `admitted_clients_v4`); for local `unifi-readonly` `stdio` inspection, supply a Viewer API key readable by the client user (or `UNIFI_NETWORK_API_KEY_FILE` pointing to a client-readable file, never a `root:root 0600` server secret).
3. Confirm refusals first (no broker submission or controller write):
   - Try updating a `SYSTEM_DEFINED` or `protected_policy_ids` policy (`UNIFI_TARGET_REFUSED`).
4. Propose creating a **disabled** test rule inside an admitted `targets` pair (`unifi_firewall_create_request`), approve via the returned passkey `approval_url`, and confirm `unifi_firewall_request_status` reaches `succeeded` / `UNIFI_VERIFIED`.
5. Delete the temporary test rule via `unifi_firewall_delete_request` + passkey approval and confirm the baseline policy count matches.

### Paired `privilege-broker` Version for `policy_batch`

`unifi-firewall-executor` unconditionally advertises `X-UniFi-Executor-Capabilities: policy,reorder,traffic_list,policy_batch` on every work, claim, and recovery call. **Upgrade `privilege-broker` before upgrading `unifi-firewall-executor`**: `privilege-broker < 0.12.0` rejects unknown capability tokens with HTTP `400`, which would block every `GET /v1/unifi/work` call (all Mode 2 execution) if the executor is upgraded first. Deploy `privilege-broker` `0.12.0` or later (which implements `GET /v1/unifi/requests`, the typed `policy_batch` proposal schema, single-page batch approval UI, capability gating on `work`/`claim`/`recovery`, and bounded `result.batch` storage) first, then roll out the updated executor and MCP server. Submitting `policy_batch` to an older broker fails closed with `UNIFI_BROKER_REFUSED` or `UNIFI_BROKER_UNSUPPORTED` (HTTP `405`) and performs zero controller writes.
