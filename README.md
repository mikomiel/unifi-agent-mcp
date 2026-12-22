# UniFi Agent MCP

UniFi Agent MCP lets agents inspect UniFi Network sites and firewall policies through the Model Context Protocol.

The service starts in read-only mode. An opt-in approval mode lets authorized callers request changes to user-defined firewall rules, to the order of those rules in a zone pair, and to traffic matching lists. An operator approves the exact proposed change before a dedicated executor applies it and reads back the result. [Privilege Broker](https://github.com/mikomiel/privilege-broker)

The integration targets the UniFi Network Integration API. Find the API reference for your installed version under **UniFi Network → Integrations**. [Ubiquiti's API guide](https://help.ui.com/hc/en-us/articles/30076656117655-Getting-Started-with-the-Official-UniFi-API)

## Install

The package is on [PyPI](https://pypi.org/project/unifi-agent-mcp/) and needs
Python 3.12 or later. With [uv](https://docs.astral.sh/uv/), an MCP client can
start the server without a separate installation:

```json
{
  "mcpServers": {
    "unifi": {
      "command": "uvx",
      "args": ["unifi-agent-mcp"],
      "env": {
        "UNIFI_NETWORK_URL": "https://controller.example.test/proxy/network/integration",
        "UNIFI_NETWORK_API_KEY_FILE": "/path/to/viewer.key"
      }
    }
  }
}
```

For a permanent installation of both commands, run
`uv tool install unifi-agent-mcp` or `pipx install unifi-agent-mcp`.

Each [GitHub release](https://github.com/mikomiel/unifi-agent-mcp/releases) has
the same files as PyPI, with `SHA256SUMS` and a build attestation:

```sh
gh release download --repo mikomiel/unifi-agent-mcp --pattern '*.whl'
gh attestation verify unifi_agent_mcp-*.whl --repo mikomiel/unifi-agent-mcp
```

## Configure

Configure `UNIFI_NETWORK_URL` with
the controller's HTTPS Integration API base, such as
`https://controller.example.test/proxy/network/integration`. Provide the
inspection key through `UNIFI_NETWORK_API_KEY` or `UNIFI_NETWORK_API_KEY_FILE`
(never both) in the MCP launch environment.
TLS uses the system trust store by default. Set `UNIFI_NETWORK_PINNED_CERT_FILE`
to the verified controller leaf certificate for a self-signed deployment.
Set `UNIFI_NETWORK_TIMEOUT_SECONDS` to a value from 1 to 60 seconds per
controller call. The default is 10 seconds.

The `unifi-agent-mcp` command serves MCP over stdio by default (or set
`UNIFI_MCP_TRANSPORT` to `streamable-http`, `http`, or `sse` on a loopback
host, or on a wider host with `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1`). Read-only
mode refuses `UNIFI_MCP_READ_TOKEN*` or `UNIFI_MCP_REQUEST_TOKEN*` variables at
startup. Over HTTP transports, `GET /health` responds `200` with
`{"status": "ok", "service": "unifi-agent-mcp"}` without authentication, and
`systemd` `sd_notify` emits `READY=1` after the socket binds, periodic
`WATCHDOG=1` heartbeats when `WatchdogSec` is configured, and `STOPPING=1` on
shutdown. The default mode exposes configuration, active clients, firewall
policy inspection (including `site["ordering"]` when both `source_zone_id` and
`destination_zone_id` are supplied), and endpoint tracing.
[Firewall management for the first release](https://github.com/mikomiel/unifi-agent-mcp/issues/3)

## Enable firewall requests

Set `UNIFI_FIREWALL_SCOPE_FILE` to a JSON file that names what the
service and the executor may change. It needs a non-empty `targets`
array, a non-empty `traffic_list_sites` array, or both. Each target names
`site_id`, `source_zone`, and `destination_zone` UUIDs. Admit only
intended data zone pairs. Keep gateway management pairs outside the
configured targets. The other fields are optional:

- `protected_policy_ids`: UUIDs of rules that no request may edit,
  delete, or move.
- `allow_reorder`: `true` lets a request set the order of the
  user-defined rules in each target zone pair. It needs `targets`. The
  default is `false`.
- `traffic_list_sites`: UUIDs of the sites where a request may create,
  update, and delete traffic matching lists.
- `traffic_list_exceptions`: an object that maps a traffic matching list
  UUID to an array of rule UUIDs. An update of that list may reach those
  rules even when they are protected or outside the targets.

```json
{
  "targets": [
    {
      "site_id": "a1000000-0000-4000-8000-000000000001",
      "source_zone": "a1000000-0000-4000-8000-000000000002",
      "destination_zone": "a1000000-0000-4000-8000-000000000003"
    }
  ],
  "protected_policy_ids": ["a2000000-0000-4000-8000-000000000001"],
  "allow_reorder": true,
  "traffic_list_sites": ["a1000000-0000-4000-8000-000000000001"],
  "traffic_list_exceptions": {
    "a3000000-0000-4000-8000-000000000001": [
      "a2000000-0000-4000-8000-000000000001"
    ]
  }
}
```

Provide distinct, high-entropy `UNIFI_MCP_READ_TOKEN` and
`UNIFI_MCP_REQUEST_TOKEN` values (or `UNIFI_MCP_READ_TOKEN_FILE` and
`UNIFI_MCP_REQUEST_TOKEN_FILE`, never both). By default, the enabled MCP binds
loopback on `UNIFI_MCP_PORT` (default 8080) over `streamable-http` (or `sse` /
`http` via `UNIFI_MCP_TRANSPORT`) and requires a TLS frontend for remote
clients. The request token can submit and inspect operator-approved
requests on the shared MCP. The read token grants inspection.

A dedicated endpoint can serve the approval tools without MCP bearer tokens by
setting `UNIFI_MCP_ISOLATED_APPROVAL=1` on the `unifi-agent-mcp` CLI (or calling
`create_server(..., approval=..., isolated_approval=True)` in Python). The
CLI refuses `UNIFI_MCP_ISOLATED_APPROVAL=1` if any `UNIFI_MCP_*_TOKEN*`
variable is set, or if `UNIFI_MCP_HOST` is non-loopback without an explicit
`UNIFI_MCP_ALLOW_UNAUTHENTICATED=1`. The tools then carry no scope check, so
the deployer's transport or host firewall admission must restrict that endpoint
to approved requesters. See the [deployment guide](https://github.com/mikomiel/unifi-agent-mcp/blob/main/docs/deployment.md) and
blank templates in [examples](https://github.com/mikomiel/unifi-agent-mcp/tree/main/docs/examples).

Configure `UNIFI_BROKER_URL`, `UNIFI_BROKER_CLIENT_CERT_FILE`,
`UNIFI_BROKER_CLIENT_KEY_FILE`, and the optional `UNIFI_BROKER_CA_FILE`
for the caller's broker mTLS identity. Requests return a broker approval
link and request ID. The status tool reports approval and verified
execution separately. Use [privilege-broker](https://github.com/mikomiel/privilege-broker)
0.4.0 or later, which implements the UniFi approval family with reorder
and traffic matching list operations. The broker applies its own UniFi
policy. Mirror `allow_reorder` and `traffic_list_sites` there, because
the broker refuses an operation that its policy does not enable.

## Approval requests

Each request tool builds a typed proposal, sends it to the broker, and
returns the request ID and the approval link. No tool writes to the
controller, and every request must stay inside the scope file.

| Tool | Request |
| --- | --- |
| `unifi_firewall_create_request` | Create a disabled rule. |
| `unifi_firewall_update_request` | Replace or clear fields of a user-defined rule. |
| `unifi_firewall_delete_request` | Delete a user-defined rule. |
| `unifi_firewall_reorder_request` | Set the order of the user-defined rules in one zone pair. |
| `unifi_traffic_list_create_request` | Create a traffic matching list. |
| `unifi_traffic_list_update_request` | Replace the name and items of a list. |
| `unifi_traffic_list_delete_request` | Delete a list that no rule references. |
| `unifi_firewall_request_status` | Read the approval and the verified outcome. |

A create or an edit of a rule uses the Integration API field names:
`name`, `description`, `action`, `source`, `destination`,
`ipProtocolScope`, `connectionStateFilter`, `ipsecFilter`, `schedule`,
`loggingEnabled`, and `reportFlowEnabled`. A create always starts
disabled. An edit replaces the fields it names, clears the fields it
lists in `clear`, and keeps the rest. When `reportFlowEnabled` is omitted
or cleared, UniFi Network controllers that support flow reporting default
it to `true`; set `reportFlowEnabled` to `false` to disable it. The rule profile is a closed subset
of the API. The service refuses a selector outside it (domain, region,
application, site-to-site tunnel, and ICMP type filters) and an edit of a
rule that already holds one. An edit or a delete needs an unprotected
user-defined rule in a configured zone pair.

A reorder names the complete new order of the user-defined rules of one
zone pair as `beforeSystemDefined` and `afterSystemDefined` arrays of rule
UUIDs, the way the controller reports it. It must be a changed
permutation of the current order. A protected rule keeps its array and its
position. The executor writes the order through the ordering endpoint and
accepts the result only when the controller reports exactly that order.

A traffic matching list has a `name`, a `type`, and 1 to 2,000 `items`. A
`PORTS` list takes `PORT_NUMBER` and `PORT_NUMBER_RANGE` items. An
`IPV4_ADDRESSES` list takes `IP_ADDRESS`, `SUBNET`, and
`IP_ADDRESS_RANGE` items. An `IPV6_ADDRESSES` list takes `IP_ADDRESS` and
`SUBNET` items. The service canonicalizes addresses. It refuses scoped
IPv6, a subnet with host bits, a repeated item, and a request that leaves
the list unchanged. An update cannot change the type.

A list can be shared by rules in any zone pair. The service scans every
firewall policy of the site for references to the list when it builds the
request, and the executor scans again just before it writes. A scan that
fails, truncates, or returns an incomplete set of pages refuses the change
with `UNIFI_SCAN_INCOMPLETE`. A delete is refused while any policy
references the list. An update is refused when a system-defined, derived,
or default-index policy references the list, or when a protected policy or
a policy outside the configured zone pairs does. Both refusals report
`UNIFI_TRAFFIC_LIST_REFERENCED`. With `traffic_list_exceptions`, the
operator accepts a protected or out-of-scope rule for one list. No
exception covers a system-defined, derived, or default-index policy. The
scan sees only the policies that the Integration API returns, and the API
has no conditional write, so a reference that appears after the final scan
goes unnoticed.

The broker refuses a proposal over 32 KiB of canonical JSON. An update
carries the current list and the new one, so a list of several hundred
items can reach the limit. The service then refuses the request with
`UNIFI_INPUT_INVALID`, and a refusal by the broker reports
`UNIFI_BROKER_REFUSED`.

## Run the trusted executor

Run `unifi-firewall-executor` with its own broker mTLS identity and
controller credentials. Set `UNIFI_BROKER_EXECUTOR_IDENTITY` to the
registered broker identity and `UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE`
to the pinned OpenSSH Ed25519 public key. Give only this process
`UNIFI_NETWORK_WRITE_KEY` or `UNIFI_NETWORK_WRITE_KEY_FILE`. Supply the same
controller URL, trust configuration, and firewall scope.

By default, each invocation drains the bounded approved queue once and exits.
Each executed or reconciled request emits one non-secret single-line JSON
outcome record (`unifi.executor.outcome`) on `stderr`.
Set `UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS` to an integer from `1` to `60`
to run as a continuous polling daemon with `systemd` `sd_notify` readiness
(`READY=1`), per-pass watchdog heartbeats (`WATCHDOG=1`), and clean shutdown
(`STOPPING=1`) on `SIGTERM`/`SIGINT`. See [the deployment guide](https://github.com/mikomiel/unifi-agent-mcp/blob/main/docs/deployment.md)
and [systemd unit examples](https://github.com/mikomiel/unifi-agent-mcp/tree/main/docs/examples).

The executor needs privilege-broker 0.4.0 or later. It sends the header
`X-UniFi-Executor-Capabilities: policy,reorder,traffic_list` on each work,
claim, and recovery request. The broker lists, grants, and recovers a
reorder or list operation only for an executor that sends it. A traffic
matching list result carries `observed_list_id`, and a reorder result
carries no observed ID. The executor applies only what its own scope file
allows, so keep `allow_reorder` and `traffic_list_sites` the same as in
the broker's UniFi policy.

Use [GitHub Issues](https://github.com/mikomiel/unifi-agent-mcp/issues) for defects and feature requests. See [SECURITY.md](https://github.com/mikomiel/unifi-agent-mcp/blob/main/SECURITY.md) for private vulnerability reporting.

Licensed under [Apache-2.0](https://github.com/mikomiel/unifi-agent-mcp/blob/main/LICENSE).
