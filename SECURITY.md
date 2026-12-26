# Security

Use [GitHub private vulnerability reporting](https://github.com/mikomiel/unifi-agent-mcp/security/advisories/new) for suspected vulnerabilities. Include the affected version, reproduction steps using synthetic data, and the possible impact. Keep credentials and private controller details out of reports.

Use a dedicated credential for each deployment. Require authentication for change requests. Keep the UniFi write credential accessible only to the executor that applies operator-approved changes.

## Operating Modes & Security Posture

`unifi-agent-mcp` supports three explicit operating modes. Modes never mix silently; conflicting flags or environment variables fail startup with exit code `2`.

- **Mode 1: Read-Only (Default).** Holds only a read-only Viewer API key and registers 9 inspection tools (`unifi_config_map`, `unifi_active_clients`, `unifi_firewall_policies`, `unifi_trace_endpoint`, `unifi_traffic_matching_lists`, `unifi_device_health`, `unifi_wan_vpn_status`, `unifi_wifi_and_dns`, `unifi_audit_firewall`). Zero write tools are registered, and the server refuses `UNIFI_NETWORK_WRITE_KEY*` or approval token settings at startup.
- **Mode 2: Passkey 2FA via `privilege-broker` (Strongly Recommended for Writes).** Splits privileges across two OS accounts: `unifi-firewall-mcp` holds only the Viewer key and requester mTLS credentials and submits typed proposals (`UNIFI_BROKER_URL`), while `unifi-firewall-executor` alone holds the Site Admin write key and distinct executor mTLS credentials. Each change requires a WebAuthn passkey approval on [privilege-broker](https://github.com/mikomiel/privilege-broker) bound to the canonical proposal SHA-256, verified against a short-lived Ed25519 grant (`<= 90s`), followed by live drift re-check and post-write read-back verification.
- **Mode 3: Unsafe Direct (`--unsafe-direct-writes`, Not Recommended for Production).** Intended only for disposable labs or explicit single-operator risk acceptance without human 2FA. Keeps the write key directly inside the MCP process and exposes 7 distinct `*_direct` tools (`destructiveHint: true`). Requires an explicit double opt-in (`--unsafe-direct-writes` **and** `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK`), refuses startup if combined with `UNIFI_BROKER_URL` or `UNIFI_MCP_ISOLATED_APPROVAL=1`, emits a startup warning and structured non-secret `unifi.direct.outcome` JSON audit records on `stderr`, and still enforces hard blocks in every mode (including `--unsafe-direct-unscoped`): no `SYSTEM_DEFINED` or default-index (`2147483647`) rule mutations, no VLAN/network deletion, no firewall zone deletion, no device unadoption, and no Wi-Fi passphrase or secret disclosure.

See [docs/architecture.md](docs/architecture.md) for trust boundaries and protocol bounds, and [docs/deployment.md](docs/deployment.md) for split-privilege `systemd`, mTLS, and `nftables` setup.
