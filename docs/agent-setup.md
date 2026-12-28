# Agent-Assisted Setup & Deployment Playbook

Interactive setup guide designed for a user's coding or operations agent (Claude Code, Codex CLI, OpenCode, Cursor, or similar) to install and verify `unifi-agent-mcp` across common environments.

> **Supply-chain hygiene:** Fetch this file from a **pinned release tag** (for example `v1.2.0`) or a verified local clone rather than blindly following an unpinned branch URL. Inspect any command before approving it.

## Hard Safety Rules for the Installing Agent

Follow every rule below without exception:

1. **Default to Mode 1 (Read-Only).** Configure Mode 2 (`privilege-broker` `0.12.0+`) only when the user explicitly asks for guarded firewall or traffic-list writes. Never suggest or enable Mode 3 (`--unsafe-direct-writes`) unless the user explicitly asks for disposable-lab direct mode and acknowledges the risk.
2. **Never ask for, read, print, or echo secrets in chat.** Instruct the user to write API keys (`viewer.key`, `write.key`), bearer tokens, SSH keys, and proxy tokens (`UNIFI_BROKER_OPERATOR_PROXY_TOKEN`) directly outside chat using a `chmod 600` file, VS Code `${input:...}`, or `systemd` `LoadCredential=`. Never commit credentials into `.mcp.json`, `.cursor/mcp.json`, or `.vscode/mcp.json`.
3. **Never disable TLS verification.** For self-signed controllers, extract only the single leaf certificate PEM, show `subject`, `issuer`, validity dates, and `SHA-256` fingerprint for explicit human confirmation, and save it to `UNIFI_NETWORK_PINNED_CERT_FILE`.
4. **Never trust SSH host keys on first use (no runtime TOFU).** When configuring optional Gateway OS SSH (disabled by default), require a pre-verified `known_hosts` file before enabling SSH.
5. **Ask before every host-mutating or privileged action:** `sudo`, `useradd`, package installation, reverse-proxy changes, `systemd` unit installation, `nftables` rules, and edits to global MCP client config files.
6. **Preserve Mode 2 credential separation:** `unifi-firewall-mcp` holds only the **Viewer** key and requester mTLS cert/key; `unifi-firewall-executor` holds the **Site Admin** write key, a distinct executor mTLS cert/key, and the pinned `UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE`. Never set both `VAR` and `VAR_FILE` at the same time.
7. **Verify every step** before reporting setup complete.

## Step 1 — Setup Interview

Ask these 5 short questions before running any command or editing any file:

1. **MCP client(s):** Claude Code, Claude Desktop, Cursor, VS Code, Codex CLI, or OpenCode?
2. **OS / deployment target:** macOS, Linux desktop, Linux server (`systemd` or container), or Windows?
   *(Native Windows wheels `win_amd64` and `win_arm64` work directly via `uvx` / `pip`; WSL2 with the Linux wheel also remains supported.)*
3. **Security mode:**
   - **Mode 1 — Read-Only** *(default)*: 11 diagnostic tools (`18` with optional Gateway OS SSH), Viewer key only.
   - **Mode 2 — Passkey 2FA** *(recommended for writes)*: 21 tools (`28` with SSH; read token = `11` / `18`) via `privilege-broker` `0.12.0+` and `unifi-firewall-executor`.
   - **Mode 3 — Unsafe Direct ("YOLO")** *(disposable lab only, not recommended)*: 19 tools (`11` read + `8` `*_direct`; `26` with SSH), double opt-in required.
4. **Controller URL and TLS trust:** base Integration API URL (`https://controller.example.test/proxy/network/integration`) and whether it uses a system-trusted CA or a self-signed certificate.
5. **Optional components (only if requested):**
   - For Mode 2: do you already run `privilege-broker` `0.12.0+`, or should we walk through deploying it first (Track B-0)?
   - For Mode 1/2 diagnostics: do you want optional read-only Gateway OS SSH (disabled by default)?

## Step 2 — Execute the Matching Setup Track

Use existing client snippets in [clients.md](clients.md), split-privilege setup details in [deployment.md](deployment.md), upgrade guidance in [upgrading.md](upgrading.md), and blank templates in [`docs/examples/`](examples/) instead of inventing new config formats. All addresses below are synthetic placeholders (`controller.example.test`, `broker.example.test`, `gateway.example.test`, `127.0.0.1:8080/mcp`, `192.0.2.x`, `198.51.100.x`).

### Track A — Local Mode 1 (Read-Only) + Optional Gateway OS SSH

1. **Check runtime:** confirm `uvx` is installed, then verify the binary version:

   ```sh
   uvx unifi-agent-mcp --version
   ```

2. **Optional self-signed TLS leaf pin:**
   - Create the config directory first if it does not exist:

     ```sh
     mkdir -p ~/.config/unifi-agent-mcp && chmod 700 ~/.config/unifi-agent-mcp
     ```

   - **Primary (`v1.2.0+`):** run `unifi-agent-mcp pin-cert` to fetch the leaf certificate, display its identity and SHA-256 fingerprint for interactive confirmation, and write a single `CERTIFICATE` block atomically (use `--yes` only after confirming the fingerprint out-of-band in non-interactive sessions):

     ```sh
     unifi-agent-mcp pin-cert --url https://controller.example.test \
       --out ~/.config/unifi-agent-mcp/controller-cert.pem
     ```

   - **Fallback (`v1.1.x` or manual inspection):** fetch the server leaf certificate (read-only) and show the fingerprint to the user for explicit confirmation before writing any permanent file:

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

4. **Configure the MCP client (or `systemd` service):**
   - For local `stdio` clients, apply the exact snippet from [clients.md](clients.md) after user confirmation. Keep `UNIFI_MCP_READ_TOKEN*`, `UNIFI_MCP_REQUEST_TOKEN*`, and `UNIFI_NETWORK_WRITE_KEY*` unset in Mode 1 (startup refuses them with exit code `2`).
   - For a hardened read-only Linux `systemd` HTTP service, adapt [`docs/examples/unifi-readonly-mcp.service`](examples/unifi-readonly-mcp.service) (loopback default `127.0.0.1:8080`, `Type=notify`, `LoadCredential=`). Because that unit sets `ProtectHome=true` and runs as a dedicated `unifi-readonly-mcp` user, create that system account and place the key at `/etc/unifi-agent-mcp/viewer.key` (mode `0600`, `root:root`) instead of `~/.config/...`; remove `UNIFI_NETWORK_PINNED_CERT_FILE` if the controller uses a system-trusted CA.

5. **Verify:**
   - Run offline validation (`unifi-agent-mcp --check`) and live preflight checks (`unifi-agent-mcp doctor --json`) **with the same environment variables and API key file used by the client or `systemd` service** — not in an empty shell (for `systemd` units using `LoadCredential=`, pass matching `-p User=` / `-p Environment=` / `-p LoadCredential=` or `EnvironmentFile=` via `sudo systemd-run --wait --pipe --collect`; see [deployment.md#step-7-smoke-test-and-canary-verification](deployment.md#step-7-smoke-test-and-canary-verification)). `--demo` serves synthetic UniFi Network 11 data offline for smoke-testing clients without a controller; `check-update [--json]` checks GitHub Releases manually. *(On `v1.1.0`, these helpers are absent.)*
   - Restart the MCP client and call `unifi_config_map` (or `unifi_audit_gateway`). Confirm the response contains `"schema":"unifi-read.v1"` and note any `partial`, `truncated`, or `unavailable_relations` values. Over HTTP, `GET http://127.0.0.1:8080/health` returns HTTP `200` with `{"status":"ok","service":"unifi-agent-mcp"}`.

   Optionally install the bundled Agent Skill [`skills/unifi-network/SKILL.md`](../skills/unifi-network/SKILL.md) per [clients.md#agent-skill](clients.md#agent-skill).

### Track B-0 — Deploy or Attach `privilege-broker` (`0.12.0+`)

Complete this track before Track B. Always deploy or upgrade `privilege-broker` to **`0.12.0+` before** deploying `unifi-firewall-executor` `1.1.0+` (see [upgrading.md](upgrading.md#version-skew-policy)).

1. **Deploy or confirm `privilege-broker` `0.12.0+`:**
   - For a new broker host, follow [`privilege-broker/docs/first-installation.md`](https://github.com/mikomiel/privilege-broker/blob/main/docs/first-installation.md) (pin to a release tag such as `v0.12.0`). Run the broker on a **separate host or VM** with no agent running on it.
   - On an existing `0.12.0+` broker, verify readiness and updater status using the broker's owning runbooks:
     - Readiness: `podman exec privilege-broker privilege-broker-state ready` (requires `PVE_BROKER_MONITORING_TOKEN_FILE` configured on the broker; see [`privilege-broker/docs/configuration.md#readiness`](https://github.com/mikomiel/privilege-broker/blob/main/docs/configuration.md#readiness)).
     - Updates: `/usr/local/lib/privilege-broker-updater/bin/privilege-broker-updater check --pin <FILE> --container <NAME>` (see [`privilege-broker/docs/updater.md`](https://github.com/mikomiel/privilege-broker/blob/main/docs/updater.md); `privilege-broker-updater doctor` shipped in `privilege-broker` `v0.13.0`, see [`docs/upgrading.md#changes-in-0130`](https://github.com/mikomiel/privilege-broker/blob/v0.13.0/docs/upgrading.md#changes-in-0130)).
2. **Add UniFi reverse-proxy routes (split browser vs mTLS agent ports):**
   - Adapt [`docs/examples/nginx-unifi-broker.conf`](examples/nginx-unifi-broker.conf) or [`docs/examples/Caddyfile-unifi-broker`](examples/Caddyfile-unifi-broker) for `broker.example.test`.
   - Keep port `443` (browser) without client certificates: require operator authentication on `^/v1/unifi/requests/[^/]+/(approval|approval/options|denial|status)$`, strip incoming `X-Unifi-Broker-Operator`, inject the trusted header from a root-owned `0600` secret file, and pass `Origin` verbatim.
   - Keep port `8443` (mTLS agent) with strict client CA verification (`ssl_verify_client on` / `require_and_verify`): forward `Component-Version` and `X-UniFi-Executor-Capabilities`, inject verified identity/source headers, strip `X-Unifi-Broker-Operator`, and return `404` on `/ready`, `/metrics`, and approval pages.
3. **Configure `UNIFI_BROKER_OPERATOR_PROXY_TOKEN` (user action outside chat):**
   - Generate a dedicated random secret of at least `32` characters on the broker (`UNIFI_BROKER_OPERATOR_PROXY_TOKEN`) and place the matching header value in the proxy's root-owned `0600` include file (never in git, chat, or shared env files).
4. **Enroll a WebAuthn passkey:**
   - Complete passkey enrollment on the configured `PVE_BROKER_ORIGIN` (`https://broker.example.test/v1/broker/enroll/<ENROLLMENT_ID>`), confirm sign-in works at `/`, then set `PVE_BROKER_ENROLLMENT_ENABLED=false` and restart the broker service.
5. **Issue distinct mTLS credentials and export public trust files:**
   - Issue **separate** client certificates/keys signed by the broker's private CA for `unifi-firewall-mcp` and `unifi-firewall-executor`.
   - Copy `broker-ca.pem` and the broker's OpenSSH Ed25519 signing public key (`broker-signing.pub`, starting with `ssh-ed25519`) to `/etc/unifi-agent-mcp/` on the Mode 2 host (`0644`).

### Track B — Split-Privilege Mode 2 (`unifi-firewall-mcp` + `unifi-firewall-executor`)

Follow [deployment.md](deployment.md) and [`docs/examples/`](examples/) step by step.

1. **Discover UUIDs read-only and scaffold scope files:**
   - **Primary (`v1.2.0+`):** run `unifi-agent-mcp init-scope [--out-scope <path>] [--out-broker-policy <path>] [--site-id <uuid> --source-zone <uuid> --destination-zone <uuid>]` with the Viewer API key configured. Without the target triple, it writes a fail-closed empty `targets` array and prints discovered site/zone UUIDs to `stderr`; it refuses to overwrite existing files.
   - **Fallback (`v1.1.x`):** using Track A (`unifi_config_map`), collect `site_id` and `source_zone` / `destination_zone` UUIDs and author both files from the examples below. Admit only intended data zone pairs into `targets`; keep gateway management pairs outside `targets`.
2. **Create OS accounts and install a pinned release** (confirm before running `sudo`):
   - Create `unifi-firewall-mcp` and `unifi-firewall-executor` system users (`nologin`, no home dir).
   - Install one exact version via `uv tool install unifi-agent-mcp==X.Y.Z` (or verify downloaded GitHub release wheels / standalone `tar.gz`/`.zip` archives with `sha256sum -c SHA256SUMS --ignore-missing` and `gh attestation verify unifi_agent_mcp-X.Y.Z-*.whl --repo mikomiel/unifi-agent-mcp`, or run `ghcr.io/mikomiel/unifi-agent-mcp`).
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
   - **Bearer-token loopback mode (default):** bind `127.0.0.1` (default port `8080`, path `/mcp`) with two distinct, >= 32-character tokens (`UNIFI_MCP_READ_TOKEN*` for 11 diagnostic tools / `18` with SSH, `UNIFI_MCP_REQUEST_TOKEN*` for all 21 tools / `28` with SSH). Place a TLS reverse proxy in front for remote clients.
   - **Isolated approval-endpoint mode (`UNIFI_MCP_ISOLATED_APPROVAL=1`):** omits MCP bearer tokens for clients that cannot send `Authorization` headers; forbids every `UNIFI_MCP_*_TOKEN*` variable. Restrict access with host firewall rules ([`docs/examples/unifi-firewall-mcp.nft`](examples/unifi-firewall-mcp.nft)) or a proxy; non-loopback binds also require `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1`.
6. **Install `systemd` units:** adapt [`docs/examples/unifi-firewall-mcp.service`](examples/unifi-firewall-mcp.service) and [`docs/examples/unifi-firewall-executor.service`](examples/unifi-firewall-executor.service). Set `UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS` (`1`–`60`) for continuous daemon mode, or leave unset for one-shot drain (e.g., via a timer).
7. **Verify before declaring done:**
   - Run `unifi-agent-mcp --check`, `unifi-agent-mcp doctor --json`, `unifi-firewall-executor --check`, and `unifi-firewall-executor doctor --json` **using each service's own environment and credentials** (via `sudo systemd-run --wait --pipe --collect` with matching `-p User=` / `-p EnvironmentFile=` or `-p Environment=` + `-p LoadCredential=`, as shown in [deployment.md#step-7-smoke-test-and-canary-verification](deployment.md#step-7-smoke-test-and-canary-verification)) to verify config, TLS pin expiry, controller auth, scope UUIDs, signing key, and broker mTLS reachability. *(On `v1.1.0`, these helpers are absent.)*
   - `GET http://127.0.0.1:8080/health` returns HTTP `200` with `{"status":"ok","service":"unifi-agent-mcp"}`.
   - Tool inventory returns **21 tools** on the request endpoint (`28` with SSH), or **11 tools** with `UNIFI_MCP_READ_TOKEN` (`18` with SSH).
   - One-shot `unifi-firewall-executor` drain exits `0` on an empty queue.
   - Run one harmless canary: queue a disabled rule via `unifi_firewall_create_request`, approve via passkey, confirm `UNIFI_VERIFIED`, then delete the canary via `unifi_firewall_delete_request` + passkey approval.

### Track C — Disposable Lab Mode 3 (`--unsafe-direct-writes`, Not Recommended)

Configure Mode 3 **only** if the user explicitly opts into disposable-lab direct writes without passkey approval:

1. Require both opt-in halves: CLI flag `--unsafe-direct-writes` **and** env var `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK`.
2. Keep `UNIFI_FIREWALL_SCOPE_FILE` loaded unless the user also explicitly requests `--unsafe-direct-unscoped` (hard blocks on `SYSTEM_DEFINED` rules, default-index `2147483647` rules, VLAN/zone deletion, device unadoption, and secret disclosure still apply in every mode).
3. Ensure `UNIFI_BROKER_URL`, `UNIFI_MCP_ISOLATED_APPROVAL=1`, and all `UNIFI_MCP_*_TOKEN*` variables are **unset** (startup refuses them with exit code `2`).
4. Verify the unmistakable startup warning appears on `stderr`, the server exposes **19 tools** (11 read + 8 `*_direct`; `26` with SSH), and attempts emit single-line JSON `unifi.direct.outcome` records on `stderr`.

### Optional Module — Read-Only Gateway OS SSH (Disabled by Default)

Optional read-only Gateway OS SSH inspection adds 7 zero-argument tools (`unifi_device_info`, `unifi_uptime`, `unifi_memory_storage`, `unifi_network_interfaces`, `unifi_routes`, `unifi_wireguard_tunnels`, `unifi_key_processes`) returning `unifi-gateway-os.v1` envelopes (`8,192`-byte truncation, `8,256`-byte refusal, sensitive-material marker refusal).

- **Environment variables** (commented example in [`docs/examples/unifi-readonly-mcp.service`](examples/unifi-readonly-mcp.service)):
  - Required when enabled: `UNIFI_GATEWAY_SSH_HOST`, `UNIFI_GATEWAY_SSH_KEY_FILE`, `UNIFI_GATEWAY_SSH_KNOWN_HOSTS_FILE`. Setting any secondary variable without `UNIFI_GATEWAY_SSH_HOST` fails startup with exit code `2`.
  - Optional: `UNIFI_GATEWAY_SSH_USER` (default `root`), `UNIFI_GATEWAY_SSH_PORT` (default `22`, `1`–`65535`), `UNIFI_GATEWAY_SSH_TIMEOUT_SECONDS` (default `20`, `1`–`60` s).
- **Strict `known_hosts` pinning:** runs OpenSSH with `StrictHostKeyChecking=yes`, `UpdateHostKeys=no`, `GlobalKnownHostsFile=<nullDev>`, `IdentitiesOnly=yes`, `BatchMode=yes`, `ForwardAgent=no`, `ClearAllForwardings=yes`, and `PermitLocalCommand=no` (**zero runtime TOFU**; unknown or changed host keys fail closed).
- **Least privilege:** uses a dedicated read-only SSH account and key (`LoadCredential=` / `0600` file), strictly separate from UniFi Integration API keys. Leaving `UNIFI_GATEWAY_SSH_*` unset keeps SSH disabled; `--demo` refuses `UNIFI_GATEWAY_SSH_*`. The published distroless OCI image (`ghcr.io/mikomiel/unifi-agent-mcp`) contains only the static Go binaries and licenses (no OpenSSH `ssh` binary), so optional Gateway OS SSH requires running natively (`uvx` / standalone archive) or a custom image with OpenSSH `ssh` on `PATH`.

## Step 3 — Troubleshooting Quick Reference

| Symptom / Code | Likely Cause | Fix |
| --- | --- | --- |
| Exit code `2` (`<CODE>: <SETTING_NAME>: <reason>`) | Invalid/missing env var, `VAR` + `VAR_FILE` both set, short/matching bearer tokens, or disallowed Mode 1/3 variable | Check only the named setting; keep secrets out of logs when inspecting. |
| `UNIFI_API_NOT_CONFIGURED` or HTTP `404` | Wrong `UNIFI_NETWORK_URL` base path or plain HTTP | Use `https://<controller>/proxy/network/integration` with no query string or fragment. |
| `UNIFI_TLS_FAILED` | Untrusted self-signed cert, chain PEM instead of leaf, or expired pin | Save exactly **one** unexpired leaf `CERTIFICATE` block in `UNIFI_NETWORK_PINNED_CERT_FILE`. |
| HTTP `401` on Mode 2 `/mcp` | Missing or wrong `Authorization: Bearer <token>` | Send `UNIFI_MCP_REQUEST_TOKEN` (21 tools; 28 with SSH) or `UNIFI_MCP_READ_TOKEN` (11 tools; 18 with SSH), unless `UNIFI_MCP_ISOLATED_APPROVAL=1` is intended. |
| `UNIFI_BROKER_UNSUPPORTED` or HTTP `400` on `GET /v1/unifi/work` | `privilege-broker` older than `0.12.0` | Upgrade `privilege-broker` to `0.12.0+` before running `unifi-firewall-executor` `1.1.0+` (see [upgrading.md](upgrading.md)). |
| `UNIFI_BROKER_CONFIG: ComponentVersion` | Invalid build-time version string passed to `broker.Config.ComponentVersion` | Rebuild with a `1`–`64` character ASCII version matching `^[A-Za-z0-9._+/!-]{1,64}$` (no spaces or control characters). |
| `Component-Version` missing or shown as `unknown` in broker | Proxy stripped header, or broker does not yet recognize UniFi component names | Forward `Component-Version` on port `8443` (see [nginx](examples/nginx-unifi-broker.conf) / [Caddy](examples/Caddyfile-unifi-broker)). Current released `privilege-broker` (`v0.12.0` / `v0.13.0`) accepts the header safely without rejecting requests, tracks only `bridge`/`worker`, and maps `unifi-mcp`/`unifi-executor` to `unknown` until a later broker release adds them. |
| HTTP `403` on UniFi approval page or passkey decision | Missing/duplicated `X-Unifi-Broker-Operator`, mismatched `UNIFI_BROKER_OPERATOR_PROXY_TOKEN`, or altered `Origin` | Ensure port `443` strips caller `X-Unifi-Broker-Operator`, injects the single secret header only after operator auth, and passes `Origin` unchanged. |

For certificate/key rotation, `UNIFI_POLICY_CHANGED` drift, `UNIFI_READBACK_UNVERIFIED`, or `UNIFI_BATCH_PARTIAL_UNCERTAIN` recovery, see [runbooks.md](runbooks.md).
