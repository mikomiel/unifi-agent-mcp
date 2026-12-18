# UniFi Network MCP

## ADDED Requirements

### Requirement: CLI entrypoints accept file-backed credentials exclusively with direct values

Both `unifi-agent-mcp` and `unifi-firewall-executor` SHALL accept `*_FILE` environment variables (`UNIFI_NETWORK_API_KEY_FILE`, `UNIFI_NETWORK_WRITE_KEY_FILE`, `UNIFI_MCP_READ_TOKEN_FILE`, `UNIFI_MCP_REQUEST_TOKEN_FILE`) compatible with `systemd` `LoadCredential`. Each variable pair (`NAME` and `NAME_FILE`) SHALL reject simultaneous non-empty values, empty files, and unreadable files, exiting with code `2` without printing secret material.

#### Scenario: Credential read from file

- **WHEN** `UNIFI_NETWORK_WRITE_KEY_FILE` or `UNIFI_NETWORK_API_KEY_FILE` points to a non-empty UTF-8 file and its un-suffixed variable is unset
- **THEN** the entrypoint SHALL strip surrounding whitespace and pass that credential directly to the controller client without leaking it to logs or stderr

#### Scenario: Ambiguous or empty credential source

- **WHEN** both `NAME` and `NAME_FILE` are non-empty, or `NAME_FILE` is empty or missing
- **THEN** startup SHALL exit `2` with its stable configuration error line and zero secret content

### Requirement: CLI supports explicit isolated-approval mode and transport controls

`unifi-agent-mcp` SHALL retain authenticated loopback HTTP approval mode as its default when `UNIFI_FIREWALL_SCOPE_FILE` is configured, and SHALL support `UNIFI_MCP_ISOLATED_APPROVAL=1` as an explicit opt-in that validates non-loopback admission (`UNIFI_MCP_ALLOW_UNAUTHENTICATED=1`), transport selection (`streamable-http`, `http`, `sse`, `stdio`), and absence of bearer tokens.

#### Scenario: Isolated approval with bearer tokens configured

- **WHEN** `UNIFI_MCP_ISOLATED_APPROVAL=1` is combined with any non-empty `UNIFI_MCP_READ_TOKEN*` or `UNIFI_MCP_REQUEST_TOKEN*`
- **THEN** `unifi-agent-mcp` SHALL refuse startup with exit `2`

#### Scenario: Non-loopback unauthenticated bind without opt-in

- **WHEN** `UNIFI_MCP_HOST` is non-loopback for an HTTP transport and neither bearer authentication nor `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1` is active
- **THEN** `unifi-agent-mcp` SHALL refuse startup with exit `2`

#### Scenario: Authenticated approval rejects stdio and wide binds

- **WHEN** `UNIFI_FIREWALL_SCOPE_FILE` is set without `UNIFI_MCP_ISOLATED_APPROVAL=1` and `UNIFI_MCP_TRANSPORT=stdio` or `UNIFI_MCP_HOST=0.0.0.0`
- **THEN** `unifi-agent-mcp` SHALL refuse startup with exit `2`

### Requirement: Executor supports opt-in polling daemon mode with systemd notifications

`unifi-firewall-executor` SHALL execute one queue drain by default, and SHALL run a bounded polling loop (`UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS=1..60`) when configured, emitting `READY=1`, per-pass `WATCHDOG=1`, and clean-exit `STOPPING=1` datagrams to `NOTIFY_SOCKET`.

#### Scenario: Transient backend failure during daemon loop

- **WHEN** `run_ready` raises `UniFiApiError` on one polling pass
- **THEN** `serve` SHALL log only `error.code` to stderr, emit `WATCHDOG=1`, and continue to the next pass

#### Scenario: Unexpected error terminates daemon without retry

- **WHEN** `run_ready` raises a non-`UniFiApiError` exception
- **THEN** `serve` SHALL NOT emit `WATCHDOG=1` or `STOPPING=1` and SHALL propagate the exception immediately

### Requirement: Repository provides validated blank deployment templates

The repository SHALL provide a split-privilege deployment guide (`docs/deployment.md`) and blank synthetic configuration, systemd unit, `nftables`, and client templates under `docs/examples/` whose JSON schemas match the package and `privilege-broker` 0.4.0 contracts.

#### Scenario: Scope and broker policy templates stay aligned

- **WHEN** `docs/examples/scope.json` and `docs/examples/privilege-broker-unifi-policy.json` are validated
- **THEN** `scope.json` SHALL parse cleanly as `PolicyScope`, `privilege-broker-unifi-policy.json` SHALL declare distinct requester and executor identities, and both files SHALL agree on `targets`, `allow_reorder`, and `traffic_list_sites`
