## 1. Runtime helpers, file secrets, and executor daemon

- [x] 1.1 Add stdlib runtime helpers (`parse_bool_env`, `parse_int_env`, `read_secret_env`, `sd_notify`) in `src/unifi_agent_mcp/_runtime.py`. [Issue #20](https://github.com/mikomiel/unifi-agent-mcp/issues/20)
- [x] 1.2 Add `parse_interval`, `serve()`, signal handlers, and `UNIFI_NETWORK_WRITE_KEY_FILE` support to `src/unifi_agent_mcp/executor.py`, preserving one-shot default execution.

## 2. Isolated approval CLI and transport guards

- [x] 2.1 Add `UNIFI_MCP_ISOLATED_APPROVAL`, `UNIFI_MCP_TRANSPORT`, `UNIFI_MCP_HOST`, `UNIFI_MCP_ALLOW_UNAUTHENTICATED`, and `*_FILE` credential/token support to `src/unifi_agent_mcp/server.py`.

## 3. Documentation, blank examples, and synthetic tests

- [x] 3.1 Add `docs/deployment.md`, `docs/examples/*` (scope, broker policy, env files, systemd units, nftables table, MCP client JSON), and README documentation.
- [x] 3.2 Add synthetic unit tests covering CLI modes, `*_FILE` secrets, daemon loop / `sd_notify`, and example parity, and verify local pytest, ruff, and public-content scans.
