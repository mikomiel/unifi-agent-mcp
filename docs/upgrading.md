# Upgrading `unifi-agent-mcp`

Upgrade guide for Mode 1 (read-only), Mode 2 (split-privilege with [privilege-broker](https://github.com/mikomiel/privilege-broker)), and Mode 3 (disposable lab) installations. For certificate/key rotation and `uncertain` outcome recovery, see [runbooks.md](runbooks.md).

## Version-Skew Policy

**Always upgrade `privilege-broker` before upgrading `unifi-firewall-executor`.**

| Component Mix | Result | Action |
| --- | --- | --- |
| `privilege-broker >= 0.12.0` + `unifi-agent-mcp` / `unifi-firewall-executor` `1.1.0+` | Supported | Normal operation, including `policy_batch` and `GET /v1/unifi/requests`. |
| `privilege-broker < 0.12.0` + `unifi-firewall-executor` `1.1.0+` | **Broken (all Mode 2 execution blocked)** | `unifi-firewall-executor` `1.1.0+` unconditionally sends `X-UniFi-Executor-Capabilities: policy,reorder,traffic_list,policy_batch` on every `GET /v1/unifi/work`, `/claim`, and `/recovery` call. `privilege-broker < 0.12.0` rejects unknown capability tokens with HTTP `400`. Upgrade `privilege-broker` first. |
| `privilege-broker < 0.12.0` + `unifi-agent-mcp` `1.1.0+` (`unifi_firewall_list_requests` / `policy_batch`) | Fails closed | `unifi_firewall_list_requests` returns `UNIFI_BROKER_UNSUPPORTED` (HTTP `404`/`405`). `policy_batch` returns `UNIFI_BROKER_REFUSED` or `UNIFI_BROKER_UNSUPPORTED` with zero controller writes. |
| `privilege-broker >= 0.12.0` + `unifi-agent-mcp` / `unifi-firewall-executor` `1.0.x` | Single-op only | Existing single-operation requests keep working; `policy_batch` requests will not be claimed by a `1.0.x` executor and will expire. |
| Older `privilege-broker` + `Component-Version` header (`v1.2.0+` / `main`) | Safe | `Component-Version` is optional metadata (`unifi-mcp/<ver>` or `unifi-executor/<ver>`). Current released `privilege-broker` safely accepts the header, tracks `bridge`/`worker`, and maps `unifi-mcp`/`unifi-executor` to `unknown` until a later broker release adds them; reverse proxies should forward it on port `8443`. |

## Pre-Restart Checks

Run these checks before restarting running services:

1. **Drain or pause submissions (precaution):** wait until no Mode 2 approval is pending or awaiting pickup if convenient. (Restarting `unifi-firewall-executor` does not lose in-flight approvals — broker state persists and recovery reconciles previously claimed requests.)
2. **Verify release artifacts** when installing from GitHub Releases (six platform wheels including `win_amd64`/`win_arm64`, standalone `tar.gz`/`.zip` archives, `SHA256SUMS`, release-notes SHA-256 checksum table, and multi-arch OCI image `ghcr.io/mikomiel/unifi-agent-mcp`):

   ```sh
   gh release download vX.Y.Z --repo mikomiel/unifi-agent-mcp --pattern '*.whl' --pattern 'unifi-agent-mcp_*' --pattern SHA256SUMS
   sha256sum -c SHA256SUMS --ignore-missing
   gh attestation verify unifi_agent_mcp-X.Y.Z-*.whl --repo mikomiel/unifi-agent-mcp
   ```

3. **Install one pinned version** (adjust tool dirs if using system-wide `/usr/local/bin`):

   ```sh
   sudo env UV_TOOL_DIR=/usr/local/lib/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin \
     uv tool install unifi-agent-mcp==X.Y.Z
   ```

4. **Confirm both installed binaries report the target version:**

   ```sh
   unifi-agent-mcp --version
   unifi-firewall-executor --version
   ```

5. **Run preflight checks (`v1.2.0+`):** validate config and cert-pin expiry offline with `--check` and run live controller/scope/broker checks with `doctor [--json]` **under each service's own environment and credentials** (not an empty shell — for `systemd` units, use `sudo systemd-run --wait --pipe --collect` with matching `-p User=` / `-p EnvironmentFile=` or `-p Environment=` + `-p LoadCredential=`, as shown in [deployment.md#step-7-smoke-test-and-canary-verification](deployment.md#step-7-smoke-test-and-canary-verification)). Check release availability manually with `unifi-agent-mcp check-update [--json]`. *(These helpers were not present in `v1.1.0`; on `v1.1.0`, use `--version`, `GET /health`, and a one-shot executor drain.)*

## Release-Specific Notes

### From `v1.1.0` to `v1.2.0`

No breaking config or `privilege-broker` skew changes vs `v1.1.0` (`privilege-broker >= 0.12.0` remains mandatory before upgrading `unifi-firewall-executor`):

- **Expanded read-only diagnostics:** `11` curated tools (adds `unifi_acl_rules` and `unifi_audit_gateway`), making Mode 1 `11` tools (`18` with SSH), Mode 2 `21` tools (`28` with SSH; read token `11`/`18`), and Mode 3 `19` tools (`26` with SSH).
- **Opt-in Gateway OS SSH (disabled by default):** `7` zero-argument read-only tools returning `unifi-gateway-os.v1` envelopes over hardened OpenSSH (`StrictHostKeyChecking=yes`, zero runtime TOFU) when `UNIFI_GATEWAY_SSH_*` is configured.
- **Prompts & CLI helpers:** `5` new gateway audit prompts (`9` total in Modes 1/3, `10` in Mode 2), plus `--check`, `doctor [--json]`, `pin-cert`, `init-scope`, `check-update [--json]`, and `--demo` (and executor `--check` / `doctor [--json]`).
- **Distribution:** adds native Windows wheels (`win_amd64`, `win_arm64`), standalone release archives (`tar.gz`/`.zip` + `SHA256SUMS` + release-notes checksum table + `gh attestation verify`), multi-arch GHCR OCI image (`ghcr.io/mikomiel/unifi-agent-mcp`), and container templates under `docs/examples/`. Official MCP Registry (`server.json`), `.mcpb`, and Homebrew remain planned follow-ups.

### From `v1.0.x` to `v1.1.0`

1. **Upgrade `privilege-broker` to `0.12.0+` first** following [`privilege-broker/docs/upgrading.md`](https://github.com/mikomiel/privilege-broker/blob/main/docs/upgrading.md#from-0110-to-0120). Make the SQLite backup before starting `0.12.0`.
2. **Verify reverse-proxy allowlists:** if your TLS frontend permits only listed HTTP methods or paths on port `8443`, permit `GET /v1/unifi/requests` and forward `X-UniFi-Executor-Capabilities` and `Component-Version` (see [nginx-unifi-broker.conf](examples/nginx-unifi-broker.conf) and [Caddyfile-unifi-broker](examples/Caddyfile-unifi-broker)).
3. **Review `targets`:** `privilege-broker` `0.12.0+` enables `policy_batch` (up to 20 policy changes in one approval) for every zone pair already listed in `targets`, and gates batch reordering with `allow_reorder`. Confirm `targets` contains only intended data zone pairs.
4. **Upgrade `unifi-agent-mcp` and `unifi-firewall-executor`**, restart services, and verify:
   - `GET http://127.0.0.1:<port>/health` returns HTTP `200` with `{"status":"ok","service":"unifi-agent-mcp"}`.
   - Mode 2 request endpoint exposes **19 tools** (including `unifi_firewall_batch_request` and `unifi_firewall_list_requests`).
   - `systemctl status unifi-firewall-executor.service` shows `broker=reachable`.

### From `v0.x` (Python) to `v1.0.0+` (Go)

`v1.0.0` replaced the Python runtime package (`src/unifi_agent_mcp/`, `pyproject.toml`, `uv.lock`) with static `CGO_ENABLED=0` Go binaries (`unifi-agent-mcp` and `unifi-firewall-executor`) shipped inside platform wheels.

| Change | Action |
| --- | --- |
| Zero Python runtime required | Remove legacy Python venv/dependency workarounds, `pip` extras, and `PYTHONDONTWRITEBYTECODE=1` from custom `systemd` units (the units in [examples/](examples/) omit it). |
| Strict `systemd` notification & hardening | Update unit files to `Type=notify`, `WatchdogSec=`, `RestartPreventExitStatus=2`, and `LoadCredential=` as shown in [unifi-firewall-mcp.service](examples/unifi-firewall-mcp.service), [unifi-firewall-executor.service](examples/unifi-firewall-executor.service), and [unifi-readonly-mcp.service](examples/unifi-readonly-mcp.service). |
| Strict config validation (exit code `2`) | Ensure `VAR` and `VAR_FILE` are never both set, and confirm `UNIFI_NETWORK_PINNED_CERT_FILE` holds **exactly one** unexpired leaf `CERTIFICATE` block (not a chain). Startup errors print `<CODE>: <SETTING_NAME>: <reason>` without echoing secret values. |
| Mode 2 `privilege-broker` requirement | Upgrade `privilege-broker` to `0.12.0+` if installing `v1.1.0+`. (`0.4.0+` worked only with earlier single-operation releases.) |
| Native Windows | Native Windows wheels (`win_amd64`, `win_arm64`) ship starting in `v1.2.0` via `uvx` / `pip` (WSL2 Linux wheels also remain supported). |

## Rollback

If an upgrade of `unifi-agent-mcp` / `unifi-firewall-executor` misbehaves:

1. **Revert to the previous pinned wheel version:**

   ```sh
   sudo env UV_TOOL_DIR=/usr/local/lib/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin \
     uv tool install unifi-agent-mcp==PREV.Y.Z
   unifi-agent-mcp --version
   unifi-firewall-executor --version
   ```

2. **Restart the affected service(s) for your mode:**

   ```sh
   # Mode 1 (systemd read-only service):
   sudo systemctl restart unifi-readonly-mcp.service

   # Mode 2 (split-privilege):
   sudo systemctl restart unifi-firewall-mcp.service unifi-firewall-executor.service
   ```

   For local `stdio` clients, restart the MCP client instead.

3. **Verify recovery:**
   - `GET http://127.0.0.1:<port>/health` returns HTTP `200` with `{"status":"ok","service":"unifi-agent-mcp"}`.
   - `systemctl status unifi-firewall-executor.service` shows `broker=reachable` with no new exit-code-`2` config failures.
   - Check `journalctl -u unifi-firewall-executor.service` for any `unifi.executor.outcome` with `"state":"uncertain"` and follow [runbooks.md section 4](runbooks.md#4-executor-recovery-after-uncertain-unifi_readback_unverified-or-one-shot-exit-code-1) before re-submitting changes.

**In-flight approvals:** restarting or rolling back `unifi-firewall-executor` does **not** lose in-flight approvals. Pending, approved, and claimed requests stay in `privilege-broker`'s database, and the executor reconciles previously claimed requests through `GET /v1/unifi/work` and `/recovery` on restart.

**Rolling back `privilege-broker` below `0.12.0`:** first downgrade `unifi-firewall-executor` to `v1.0.x` (so it stops sending the `policy_batch` capability token), then restore the pre-`0.12.0` SQLite backup following [`privilege-broker/docs/upgrading.md#return-to-0110`](https://github.com/mikomiel/privilege-broker/blob/main/docs/upgrading.md#return-to-0110).
