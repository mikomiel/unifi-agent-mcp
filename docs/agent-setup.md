# Agent-Assisted Setup & Deployment Playbook

Interactive setup guide designed for a user's coding or operations agent (Claude Code, Codex CLI, OpenCode, Cursor, or similar) to install and verify `unifi-agent-mcp` across common environments.

> **Supply-chain hygiene:** Fetch this file from a **pinned release tag** (for example `v1.1.0`) or a verified local clone rather than blindly following an unpinned branch URL. Inspect any command before approving it.

## Hard Safety Rules for the Installing Agent

Follow every rule below without exception:

1. **Default to Mode 1 (Read-Only).** Configure Mode 2 (`privilege-broker 0.12.0+`) only when the user explicitly asks for guarded firewall or traffic-list writes. Never suggest or enable Mode 3 (`--unsafe-direct-writes`) unless the user explicitly asks for disposable-lab YOLO mode and acknowledges the risk.
2. **Never ask for, read, print, or echo secrets in chat.** Instruct the user to write API keys (`viewer.key`, `write.key`) and bearer tokens directly outside chat using a `chmod 600` file, VS Code `${input:...}`, or `systemd` `LoadCredential=`. Never commit API keys or tokens into `.mcp.json`, `.cursor/mcp.json`, or `.vscode/mcp.json`.
3. **Never disable TLS verification.** For self-signed controllers, extract only the single leaf certificate PEM, show `subject`, `issuer`, validity dates, and `SHA-256` fingerprint for explicit human confirmation, and save it to `UNIFI_NETWORK_PINNED_CERT_FILE`.
4. **Ask before every host-mutating or privileged action:** `sudo`, `useradd`, package installation, `systemd` unit installation, `nftables` rules, and edits to global MCP client config files.
5. **Preserve Mode 2 credential separation:** `unifi-firewall-mcp` holds only the **Viewer** key and requester mTLS cert/key; `unifi-firewall-executor` holds the **Site Admin** write key, a distinct executor mTLS cert/key, and the pinned `UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE`. Never set both `VAR` and `VAR_FILE` at the same time.
6. **Verify every step** before reporting setup complete.

## Step 1 — Setup Interview

Ask these 4 short questions before running any command or editing any file:

1. **MCP client(s):** Claude Code, Claude Desktop, Cursor, VS Code, Codex CLI, or OpenCode?
2. **OS / deployment target:** macOS, Linux desktop, Linux server (`systemd`), or Windows?
   *(Native Windows wheels are not yet shipped — tracked in issue `#98`. On Windows today, run an MCP client inside WSL2 using the Linux wheel.)*
3. **Security mode:**
   - **Mode 1 — Read-Only** *(default)*: 9 diagnostic tools, Viewer key only.
   - **Mode 2 — Passkey 2FA** *(recommended for writes)*: 19 tools via `privilege-broker 0.12.0+` and `unifi-firewall-executor`.
   - **Mode 3 — Unsafe Direct ("YOLO")** *(disposable lab only, not recommended)*: 17 tools (`*_direct`), double opt-in required.
4. **Controller URL and TLS trust:** base Integration API URL (`https://controller.example.test/proxy/network/integration`) and whether it uses a system-trusted CA or a self-signed certificate.

## Step 2 — Execute the Matching Setup Track

Use existing client snippets in [clients.md](clients.md), split-privilege setup details in [deployment.md](deployment.md), and blank templates in [`docs/examples/`](examples/) instead of inventing new config formats. All addresses below are synthetic placeholders (`controller.example.test`, `broker.example.test`, `127.0.0.1:8080/mcp`, `192.0.2.x`, `198.51.100.x`).

### Track A — Local Mode 1 (Read-Only via `uvx`)

1. **Check runtime:** confirm `uvx` is installed, then verify the binary version:

   ```sh
   uvx unifi-agent-mcp --version
   ```

2. **Optional self-signed TLS leaf pin:** if the controller uses a self-signed certificate, fetch the server leaf certificate (read-only) and show the fingerprint to the user for manual verification before writing any file:

   ```sh
   openssl s_client -showcerts -connect controller.example.test:443 \
     -servername controller.example.test </dev/null 2>/dev/null \
     | openssl x509 -out /tmp/unifi-leaf-candidate.pem
   openssl x509 -in /tmp/unifi-leaf-candidate.pem \
     -noout -subject -issuer -dates -fingerprint -sha256
   ```

   After the user confirms the fingerprint matches their controller, move `/tmp/unifi-leaf-candidate.pem` to a permanent readable path (for example `~/.config/unifi-agent-mcp/controller-cert.pem`, mode `0644`) and set `UNIFI_NETWORK_PINNED_CERT_FILE`. Confirm the file holds exactly one `CERTIFICATE` block (not a full chain). Remove the temp file if rejected.

3. **Viewer API key (user action outside chat):** instruct the user to create a read-only **Viewer** key under **UniFi Network → Integrations** and save it without trailing commentary:

   ```sh
   mkdir -p ~/.config/unifi-agent-mcp && chmod 700 ~/.config/unifi-agent-mcp
   # Run outside chat (do not paste the key into the agent prompt):
   read -rs KEY && printf '%s\n' "$KEY" > ~/.config/unifi-agent-mcp/viewer.key && unset KEY
   chmod 600 ~/.config/unifi-agent-mcp/viewer.key
   ```

   For VS Code, prefer `"inputs"` with `"password": true` (`${input:unifi_api_key}`) as shown in [clients.md#vs-code](clients.md#vs-code).

4. **Configure the MCP client:** after user confirmation, apply the exact snippet for the chosen client from [clients.md](clients.md). Keep `UNIFI_MCP_READ_TOKEN*`, `UNIFI_MCP_REQUEST_TOKEN*`, and `UNIFI_NETWORK_WRITE_KEY*` unset in Mode 1 (the CLI refuses them with exit code `2`).

5. **Verify:** restart the MCP client and run `unifi_config_map`. Confirm the response contains `"schema": "unifi-read.v1"` and note any `partial`, `truncated`, or `unavailable_relations` values.

   Optionally install the bundled Agent Skill [`skills/unifi-network/SKILL.md`](../skills/unifi-network/SKILL.md) per [clients.md#agent-skill](clients.md#agent-skill).

### Track B — Split-Privilege Mode 2 (`systemd` Linux Server + `privilege-broker 0.12.0+`)

Follow [deployment.md](deployment.md) and [`docs/examples/`](examples/) step by step. Always upgrade or deploy `privilege-broker` to **`0.12.0+` before** deploying `unifi-firewall-executor`.

1. **Discover UUIDs read-only:** using Track A (`unifi_config_map`), collect `site_id` and `source_zone` / `destination_zone` UUIDs. Admit only intended data zone pairs into `targets`; keep gateway management pairs outside `targets`.
2. **Create OS accounts and install a pinned release** (confirm before running `sudo`):
   - Create `unifi-firewall-mcp` and `unifi-firewall-executor` system users (`nologin`, no home dir).
   - Install one exact version via `uv tool install unifi-agent-mcp==X.Y.Z` (or verify downloaded GitHub release wheels with `sha256sum -c SHA256SUMS --ignore-missing` and `gh attestation verify ... --repo mikomiel/unifi-agent-mcp`).
   - Confirm `unifi-agent-mcp --version` and `unifi-firewall-executor --version`.
3. **Provision credentials outside chat (user action):**
   - `viewer.key` (Viewer API key) and `write.key` (Network Site Admin API key), stored `root:root 0600` under `/etc/unifi-agent-mcp/` and projected with `systemd >= 250` `LoadCredential=`.
   - Outside `systemd >= 250`, make each file readable only by its owning service user (`0640 root:unifi-firewall-mcp` / `0640 root:unifi-firewall-executor`).
   - Verified leaf certificate PEM (`/etc/unifi-agent-mcp/controller-cert.pem`, `0644 root:root`) if self-signed.
4. **Author `scope.json` and mirror broker policy:**
   - Start from [`docs/examples/scope.json`](examples/scope.json) and [`docs/examples/privilege-broker-unifi-policy.json`](examples/privilege-broker-unifi-policy.json).
   - Keep requester and executor mTLS identities strictly distinct; restrict `executor_sources` to the executor host's egress IP(s); mirror `targets`, `allow_reorder`, and `traffic_list_sites` on both sides.
   - Pin the broker's OpenSSH Ed25519 signing public key as `UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE`.
5. **Choose the Mode 2 HTTP auth layout:**
   - **Bearer-token loopback mode (default):** bind `127.0.0.1` (default port `8080`, path `/mcp`) with two distinct, >= 32-character tokens (`UNIFI_MCP_READ_TOKEN*` for 9 diagnostic tools, `UNIFI_MCP_REQUEST_TOKEN*` for all 19 tools). Place a TLS reverse proxy in front for remote clients.
   - **Isolated approval-endpoint mode (`UNIFI_MCP_ISOLATED_APPROVAL=1`):** omits MCP bearer tokens for clients that cannot send `Authorization` headers; forbids every `UNIFI_MCP_*_TOKEN*` variable. Restrict access with host firewall rules ([`docs/examples/unifi-firewall-mcp.nft`](examples/unifi-firewall-mcp.nft)) or a proxy; non-loopback binds also require `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1`.
6. **Install `systemd` units:** adapt [`docs/examples/unifi-firewall-mcp.service`](examples/unifi-firewall-mcp.service) and [`docs/examples/unifi-firewall-executor.service`](examples/unifi-firewall-executor.service). Set `UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS` (`1`–`60`) for continuous daemon mode, or leave unset for one-shot drain (e.g., via a timer).
7. **Verify before declaring done:**
   - `GET http://127.0.0.1:8080/health` returns HTTP `200` with `{"status": "ok", "service": "unifi-agent-mcp"}`.
   - Tool inventory returns **19 tools** on the request endpoint (or **9 tools** with `UNIFI_MCP_READ_TOKEN`).
   - One-shot `unifi-firewall-executor` drain exits `0` on an empty queue.
   - Run one harmless canary: queue a disabled rule via `unifi_firewall_create_request`, approve via passkey, confirm `UNIFI_VERIFIED`, then delete the canary via `unifi_firewall_delete_request` + passkey approval.

### Track C — Disposable Lab Mode 3 (`--unsafe-direct-writes`, Not Recommended)

Configure Mode 3 **only** if the user explicitly opts into disposable-lab direct writes without passkey approval:

1. Require both opt-in halves: CLI flag `--unsafe-direct-writes` **and** env var `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK`.
2. Keep `UNIFI_FIREWALL_SCOPE_FILE` loaded unless the user also explicitly requests `--unsafe-direct-unscoped` (hard blocks on `SYSTEM_DEFINED` rules, default-index `2147483647` rules, VLAN/zone deletion, device unadoption, and secret disclosure still apply in every mode).
3. Ensure `UNIFI_BROKER_URL`, `UNIFI_MCP_ISOLATED_APPROVAL=1`, and all `UNIFI_MCP_*_TOKEN*` variables are **unset** (startup refuses them with exit code `2`).
4. Verify the unmistakable startup warning appears on `stderr`, the server exposes **17 tools** (9 read + 8 `*_direct`), and attempts emit single-line JSON `unifi.direct.outcome` records on `stderr`.

## Step 3 — Troubleshooting Quick Reference

| Symptom / Code | Likely Cause | Fix |
| --- | --- | --- |
| Exit code `2` (`<CODE>: <SETTING_NAME>: <reason>`) | Invalid/missing env var, `VAR` + `VAR_FILE` both set, short/matching bearer tokens, or disallowed Mode 1/3 variable | Check only the named setting; keep secrets out of logs when inspecting. |
| `UNIFI_API_NOT_CONFIGURED` or HTTP `404` | Wrong `UNIFI_NETWORK_URL` base path or plain HTTP | Use `https://<controller>/proxy/network/integration` with no query string or fragment. |
| `UNIFI_TLS_FAILED` | Untrusted self-signed cert, chain PEM instead of leaf, or expired pin | Save exactly **one** unexpired leaf `CERTIFICATE` block in `UNIFI_NETWORK_PINNED_CERT_FILE`. |
| HTTP `401` on Mode 2 `/mcp` | Missing or wrong `Authorization: Bearer <token>` | Send `UNIFI_MCP_REQUEST_TOKEN` (19 tools) or `UNIFI_MCP_READ_TOKEN` (9 tools), unless `UNIFI_MCP_ISOLATED_APPROVAL=1` is intended. |
| `UNIFI_BROKER_UNSUPPORTED` or HTTP `400` on `GET /v1/unifi/work` | `privilege-broker` older than `0.12.0` | Upgrade `privilege-broker` to `0.12.0+` before running `unifi-firewall-executor` `1.1.0+`. |

For certificate/key rotation, `UNIFI_POLICY_CHANGED` drift, `UNIFI_READBACK_UNVERIFIED`, or `UNIFI_BATCH_PARTIAL_UNCERTAIN` recovery, see [runbooks.md](runbooks.md).
