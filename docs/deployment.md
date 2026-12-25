# Split-Privilege Deployment Guide

This guide describes how to deploy `unifi-agent-mcp` alongside [privilege-broker](https://github.com/mikomiel/privilege-broker) (`0.4.0` or later) using dedicated OS accounts, split controller credentials, mTLS broker identities, and network-layer admission.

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
  privilege-broker 0.4.0+ (separate host or container)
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

`unifi-agent-mcp` supports two approval-mode transport layouts:

1. **Bearer-token loopback mode (default)**
   - Leave `UNIFI_MCP_ISOLATED_APPROVAL` unset (or `0`).
   - Requires `UNIFI_MCP_READ_TOKEN` and `UNIFI_MCP_REQUEST_TOKEN` (or their `*_FILE` counterparts), each at least 32 characters and distinct.
   - Binds strictly to loopback (`127.0.0.1`, `::1`, or `localhost`). Put a TLS reverse proxy in front if remote clients connect.
2. **Isolated approval-endpoint mode (`UNIFI_MCP_ISOLATED_APPROVAL=1`)**
   - Intended when a dedicated service runs only for admitted requesters (for example, MCP clients that cannot attach custom `Authorization` headers) and admission is enforced by host firewall rules (`nftables`) or an authenticating proxy.
   - Refuses to start if any `UNIFI_MCP_READ_TOKEN*` or `UNIFI_MCP_REQUEST_TOKEN*` variable is set.
   - Refuses non-loopback `UNIFI_MCP_HOST` binds unless `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1` is set explicitly.

## Step 1: Create Accounts and Install the Package

Create unprivileged system accounts and configuration directories:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin unifi-firewall-mcp
sudo useradd --system --no-create-home --shell /usr/sbin/nologin unifi-firewall-executor
sudo install -d -o root -g root -m 0755 /etc/unifi-agent-mcp
```

Install one exact version from PyPI into an isolated environment and expose both commands under `/usr/local/bin/`:

```sh
sudo env UV_TOOL_DIR=/usr/local/lib/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin UV_PYTHON_INSTALL_DIR=/usr/local/lib/uv-python \
  uv tool install unifi-agent-mcp==X.Y.Z
unifi-agent-mcp --version
```

Each GitHub release has the same wheel with a build attestation. Check it with `gh attestation verify` before you install the file on a host without access to PyPI.

## Step 2: Provision Controller Credentials and TLS Pin

On the UniFi controller:

1. Export a controller backup and verify independent local console access.
2. Create a read-only **Viewer** account and API key for inspection (`viewer.key`).
3. Create a dedicated **Network Site Admin** local account and API key for writes (`write.key`). Keep VLANs, Networks, and Zones protected by keeping the write key isolated to `unifi-firewall-executor`.
4. Save the verified controller leaf certificate PEM as `/etc/unifi-agent-mcp/controller-cert.pem` (`root:root 0644`).

With `systemd >= 250`, keep raw secret files owned `root:root 0600` and project them into each unit with `LoadCredential=` (`%d/unifi-api-key` and `%d/unifi-write-key`):

```text
/etc/unifi-agent-mcp/viewer.key   # mode 0600, root:root — one line, Viewer API key
/etc/unifi-agent-mcp/write.key    # mode 0600, root:root — one line, Site Admin API key
```

If running outside `systemd >= 250` (for example with `EnvironmentFile=` alone or in a container), pass `UNIFI_NETWORK_API_KEY` / `UNIFI_NETWORK_WRITE_KEY` directly, or point `UNIFI_NETWORK_*_KEY_FILE` at a file readable only by that service user (`root:unifi-firewall-mcp 0640` for `viewer.key`, `root:unifi-firewall-executor 0640` for `write.key`) — never expose a `root:root 0600` file via `*_FILE` to an unprivileged process. Never set both `VAR` and `VAR_FILE` at the same time.

## Step 3: Define `scope.json` and Mirror Policy on the Broker

Start from [`docs/examples/scope.json`](examples/scope.json) and write `/etc/unifi-agent-mcp/scope.json` (`root:root 0644`, non-secret policy readable by both services):

- Set `targets` to only the intended data zone pairs (`site_id`, `source_zone`, `destination_zone`). Keep gateway management pairs out of `targets`.
- Add sensitive rules (such as remote administration VPN rules) to `protected_policy_ids`.
- Set `allow_reorder` and `traffic_list_sites` to match the capabilities you want to enable.

Start from [`docs/examples/privilege-broker-unifi-policy.json`](examples/privilege-broker-unifi-policy.json) to configure `UNIFI_BROKER_POLICY_FILE` on the `privilege-broker` (`0.4.0+`) host:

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

Notes on unit types:

- `unifi-firewall-executor.service` runs in daemon mode (`UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS=5`) with `Type=notify` and `WatchdogSec=900s`. It emits `READY=1` after configuration validation, `WATCHDOG=1` after each queue drain pass, `STOPPING=1` on `SIGTERM`/`SIGINT`, and one non-secret single-line JSON outcome record (`unifi.executor.outcome`) on `stderr` for each executed or reconciled request, including `"level"` (`"info"` for `succeeded`, `"warning"` for `refused`, `"error"` for `failed`, `uncertain`, or unknown states) for structured log routing and alerting.
- `unifi-firewall-mcp.service` runs with `Type=notify` and `WatchdogSec=120s` (emitting `READY=1` after the HTTP socket binds, `WATCHDOG=1` heartbeats, and `STOPPING=1` on shutdown) and serves an unauthenticated `GET /health` probe returning `{"status":"ok","service":"unifi-agent-mcp"}`.

## Step 7: Smoke-Test and Canary Verification

1. Connect an MCP client using [`docs/examples/mcp-client.json`](examples/mcp-client.json) and call `unifi_config_map` and `unifi_firewall_policies`. Replace `203.0.113.10` with the MCP server host IP (and ensure the client host IP is admitted in `admitted_clients_v4`); for local `unifi-readonly` stdio inspection, supply a Viewer API key readable by the client user (or `UNIFI_NETWORK_API_KEY_FILE` pointing to a client-readable file, never a `root:root 0600` server secret).
2. Confirm refusals first (no broker submission or controller write):
   - Try updating a `SYSTEM_DEFINED` or `protected_policy_ids` policy (`UNIFI_TARGET_REFUSED`).
3. Propose creating a **disabled** test rule inside an admitted `targets` pair (`unifi_firewall_create_request`), approve via the returned passkey `approval_url`, and confirm `unifi_firewall_request_status` reaches `succeeded` / `UNIFI_VERIFIED`.
4. Delete the temporary test rule via `unifi_firewall_delete_request` + passkey approval and confirm the baseline policy count matches.
