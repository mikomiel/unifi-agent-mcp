## Why

`unifi-firewall-executor` only exits after one drain pass, and the `unifi-agent-mcp` CLI only runs approval mode with bearer tokens on loopback and reads credentials from environment variables. Deployers running hardened `systemd` services on separate accounts have to maintain custom polling loops, `sd_notify` datagram helpers, isolated-endpoint transport wrappers, and undocumented configuration templates outside the upstream repository.

## What Changes

- Add opt-in daemon polling (`UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS=1..60`) and dependency-free `sd_notify` (`READY=1`, `WATCHDOG=1`, `STOPPING=1`) to `unifi_agent_mcp.executor`, keeping one-shot execution as the default. [Issue #20](https://github.com/mikomiel/unifi-agent-mcp/issues/20)
- Add `UNIFI_MCP_ISOLATED_APPROVAL`, `UNIFI_MCP_TRANSPORT`, `UNIFI_MCP_HOST`, and `UNIFI_MCP_ALLOW_UNAUTHENTICATED` controls to `unifi_agent_mcp.server:main()`, failing closed on incompatible bearer tokens or unapproved wide binds. [Issue #20](https://github.com/mikomiel/unifi-agent-mcp/issues/20)
- Support `*_FILE` file-backed secrets (`UNIFI_NETWORK_API_KEY_FILE`, `UNIFI_NETWORK_WRITE_KEY_FILE`, `UNIFI_MCP_READ_TOKEN_FILE`, `UNIFI_MCP_REQUEST_TOKEN_FILE`) compatible with `systemd` `LoadCredential`. [Issue #20](https://github.com/mikomiel/unifi-agent-mcp/issues/20)
- Add a split-privilege deployment guide (`docs/deployment.md`) and standardized blank configuration/unit examples (`docs/examples/*`). [Issue #20](https://github.com/mikomiel/unifi-agent-mcp/issues/20)

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `unifi-network-mcp`: executor daemon loop with `sd_notify`, CLI isolated approval mode and transport controls, `*_FILE` credential loading, and reference deployment examples.

## Impact

- Default behaviors remain unchanged: `unifi-agent-mcp` defaults to read-only `stdio` (or loopback bearer-token approval mode when scoped), and `unifi-firewall-executor` defaults to one-shot drain.
- Isolated CLI mode delegates requester admission to the deployer's network or host firewall controls; `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1` makes any non-loopback unauthenticated bind explicit and refuses mixed token configuration.
- File-backed credentials refuse simultaneous direct env and `*_FILE` configuration, empty files, and unreadable paths with exit code `2` and zero secret output.
