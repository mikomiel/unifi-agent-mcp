# UniFi Network MCP

## Purpose

Provide a portable, read-only UniFi Network inspection surface and optional operator-approved firewall management for configured deployments.

## Requirements

### Requirement: Inspection is the default

The installed MCP SHALL expose normalized site, client, firewall policy, and endpoint inspection. It SHALL preserve its versioned result envelope and cap responses.

#### Scenario: Default tool discovery

- **WHEN** the package starts with only controller inspection configuration
- **THEN** the MCP SHALL list the four inspection tools and issue fixed HTTPS GET requests when called

### Requirement: Policy inspection returns complete selectors

The firewall policy inspection SHALL return every nested selector value the controller reports for the supported selector families: protocol and preset names, protocol numbers, MAC addresses, VPN server, network, region, application, and tunnel identifiers, IPv6 interface identifiers, and the schedule. It SHALL report whether matched flows are reported, and SHALL omit every field outside its allowlist.

#### Scenario: Selectors of a rich policy

- **WHEN** the controller returns policies whose selectors carry a named protocol, a TCP and UDP preset, MAC addresses, VPN server IDs, network IDs, a traffic-matching-list reference, and a weekly schedule
- **THEN** the result SHALL contain the protocol and preset names, the MAC addresses, the VPN server and network IDs, the list reference, the repeat days, the time window, and `report_flow_enabled`

#### Scenario: Field outside the allowlist

- **WHEN** a nested selector object carries a field that the allowlist does not name
- **THEN** the result SHALL omit that field

### Requirement: Approved operations are typed and scoped

When approval support is configured, the MCP SHALL expose typed requests to create, update, delete, and reorder user-defined firewall policies and to create, update, and delete traffic-matching lists, plus a status request. Each request SHALL stay inside the configured scope. The broker SHALL bind approval to the proposed change and ordering.

#### Scenario: Protected target or missing broker

- **WHEN** an authorized request targets a protected policy or the broker cannot receive it
- **THEN** the service SHALL report the refusal and perform no write

#### Scenario: Request inside the scope

- **WHEN** a typed request inside the configured scope reaches the broker
- **THEN** the service SHALL return the request ID and the approval link and SHALL perform no controller write before the operator approves

#### Scenario: Operation outside the scope

- **WHEN** a reorder or traffic-matching-list request names a site or zone pair outside the configured scope, or the scope does not allow that operation
- **THEN** the service SHALL refuse the request and perform no write

### Requirement: Approval tools can be isolated by explicit opt-in

By default, the MCP SHALL register the approval tools only on a server with an authentication provider and SHALL require the approval scope on each tool. When a deployer explicitly opts in to an isolated endpoint, the MCP SHALL register the same tools without a scope check on a server that has no authentication provider, and SHALL refuse the opt-in when a provider is present. The deployer's transport or network admission SHALL restrict that endpoint to approved requesters.

#### Scenario: Default without authentication

- **WHEN** approval support is configured on a server that has no authentication provider and no opt-in
- **THEN** the MCP SHALL refuse to register the approval tools

#### Scenario: Isolated endpoint

- **WHEN** a deployer opts in with approval support configured and no authentication provider
- **THEN** the MCP SHALL list the inspection tools and the approval tools and SHALL accept approval requests without an MCP token

#### Scenario: Opt-in beside an authentication provider

- **WHEN** the opt-in is combined with an authentication provider
- **THEN** the MCP SHALL refuse to register the approval tools, so an inspection-only token cannot reach them

#### Scenario: Opt-in without approval support

- **WHEN** the opt-in is set and approval support is not configured
- **THEN** the MCP SHALL refuse to start

#### Scenario: Packaged launcher

- **WHEN** the packaged launcher starts in approval mode
- **THEN** it SHALL require distinct inspection and request tokens and SHALL NOT use the opt-in

### Requirement: Policy requests use typed canonical selectors

Create and update requests SHALL use typed models of the supported Integration API policy profile: action, IP protocol scope, source and destination selectors with match-opposite, connection states, IPsec filter, logging, flow reporting, and schedule. The MCP SHALL canonicalize addresses, and SHALL refuse a family that disagrees with the IP version, scoped IPv6, duplicate members, and a traffic-matching list that is missing or has an incompatible type.

#### Scenario: Request with several selectors

- **WHEN** a request combines an action, a named protocol, a network source, a destination subnet with a port range, a connection state, and a weekly schedule
- **THEN** the proposal SHALL carry the canonical typed policy body and the broker SHALL bind approval to it

#### Scenario: Address family mismatch

- **WHEN** an IPv6 address appears in a rule whose IP version is IPv4
- **THEN** the MCP SHALL refuse the request and perform no write

#### Scenario: Scoped IPv6 or duplicate member

- **WHEN** an address carries an IPv6 zone suffix or a selector names the same member twice
- **THEN** the MCP SHALL refuse the request and perform no write

#### Scenario: Missing or incompatible list

- **WHEN** a selector names a traffic-matching list that does not exist or whose type does not fit the selector
- **THEN** the MCP SHALL refuse the request and perform no write

### Requirement: Create is disabled and update replaces named fields

Every created policy SHALL start disabled. An update SHALL replace or clear only the named top-level fields of an admitted user-defined policy, and SHALL be refused when the current policy uses a construct outside the supported profile. The MCP SHALL strip `id`, `index`, and `metadata` from every body it sends to the controller.

#### Scenario: Created policy is disabled

- **WHEN** a create request is previewed
- **THEN** the proposed policy SHALL be disabled

#### Scenario: Update clears a field

- **WHEN** an update clears the schedule of an admitted user-defined policy
- **THEN** the proposal SHALL omit the schedule and keep every other field

#### Scenario: Unsupported current construct

- **WHEN** the current policy uses a construct outside the supported profile
- **THEN** the MCP SHALL refuse the update and perform no write

### Requirement: Read-back compares meaning and exact order

The executor SHALL compare read-back state without regard to the order of unordered arrays: address and port items, connection states, and the network, MAC address, VPN server, and schedule day lists. It SHALL require the exact order of every ordering array.

#### Scenario: Reordered members

- **WHEN** the controller returns the approved network IDs in a different order
- **THEN** read-back SHALL verify the change

#### Scenario: Changed ordering

- **WHEN** the controller's policy order differs from the approved order
- **THEN** read-back SHALL report uncertainty and SHALL NOT report success

### Requirement: Reorder is an exact permutation

A reorder request SHALL name the complete user-defined order of one zone pair and SHALL be a changed permutation of the current order. Each protected policy SHALL keep its current position. The executor SHALL write the order and verify the exact result by read-back.

#### Scenario: Valid reorder

- **WHEN** a request moves one unprotected policy to a new position in the current order
- **THEN** the preview SHALL carry the complete new order and the executor SHALL verify that exact order after the write

#### Scenario: Not a permutation

- **WHEN** a request omits, adds, or repeats a policy ID, or equals the current order
- **THEN** the MCP SHALL refuse the request and perform no write

#### Scenario: Protected policy moved

- **WHEN** a request would change the position of a protected policy
- **THEN** the MCP SHALL refuse the request and perform no write

#### Scenario: Order changed since approval

- **WHEN** the current order differs from the approved order at execution
- **THEN** the executor SHALL refuse the change and perform no write

### Requirement: Traffic-matching list requests are typed and canonical

A traffic-matching list request SHALL accept only the item types the Integration API defines for the list type: ports and port ranges for PORTS, addresses, ranges, and subnets for IPV4_ADDRESSES, and addresses and subnets for IPV6_ADDRESSES. The MCP SHALL canonicalize addresses, SHALL refuse scoped IPv6, and SHALL refuse a change that leaves the canonical list unchanged.

#### Scenario: Valid list update

- **WHEN** a request replaces the items of a PORTS list with valid ports and a port range
- **THEN** the proposal SHALL carry the complete write body and the broker SHALL bind approval to it

#### Scenario: IPv6 range

- **WHEN** a request puts an address range in an IPV6_ADDRESSES list
- **THEN** the MCP SHALL refuse the request and perform no write

#### Scenario: Semantic no-op

- **WHEN** a request would leave the canonical content of the list unchanged
- **THEN** the MCP SHALL refuse the request and perform no write

### Requirement: Traffic-matching list changes scan every reference

The MCP at preview, and the executor immediately before execution, SHALL scan every firewall policy of the site for references to the list, and SHALL fail closed on any error, truncation, or incomplete page set. A delete SHALL be refused while any policy references the list. An update SHALL be refused when a system-defined, derived, or sentinel-index policy references the list, or when a protected or out-of-scope policy does, unless an operator exception names that list and policy.

#### Scenario: Unreferenced delete

- **WHEN** a complete scan finds no policy that references the list
- **THEN** the delete SHALL proceed to operator approval

#### Scenario: Referenced delete

- **WHEN** any policy references the list
- **THEN** the MCP SHALL refuse the delete and perform no write

#### Scenario: Protected reference with an exception

- **WHEN** a protected policy references the list and an operator exception names that list and policy
- **THEN** the update SHALL proceed to operator approval

#### Scenario: System-defined reference

- **WHEN** a system-defined, derived, or sentinel-index policy references the list
- **THEN** the MCP SHALL refuse the update even when an exception exists

#### Scenario: Incomplete scan

- **WHEN** a scan page fails, is truncated, or leaves the page set incomplete
- **THEN** the MCP SHALL refuse the request and perform no write

#### Scenario: Reference first seen at execution

- **WHEN** a policy starts to reference the list after approval and before the write
- **THEN** the executor SHALL refuse the change and perform no write

### Requirement: The executor observes the result

The executor SHALL verify the broker grant, target policy, and current state before applying a change. It SHALL read back the controller and report the observed result or uncertainty.

#### Scenario: Lost write response

- **WHEN** a controller write might have been applied before the response was lost
- **THEN** the executor SHALL reconcile by read-back without replaying the write

### Requirement: The executor declares capabilities and reconciles by read-back

The executor SHALL send one `X-UniFi-Executor-Capabilities: policy,reorder,traffic_list` header on every work, claim, and recovery request. It SHALL report `observed_list_id` for a traffic-matching list result and no observed ID for a reorder, and SHALL reconcile every operation by read-back without a second write.

#### Scenario: Capability header

- **WHEN** the executor requests work, claims a request, or fetches a recovery proposal
- **THEN** the request SHALL carry exactly one capability header with the value `policy,reorder,traffic_list`

#### Scenario: Traffic-list and reorder results

- **WHEN** the executor verifies a traffic-matching list change or a reorder
- **THEN** the list result SHALL carry `observed_list_id` and the reorder result SHALL carry no observed ID

#### Scenario: Recovery of a consumed claim

- **WHEN** the broker lists a consumed claim for recovery
- **THEN** the executor SHALL resolve it by controller reads, report the observed result or uncertainty, and perform no second write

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
