## Why

Agents that inspect firewall policies lose nested selector values such as protocol names and MAC addresses, so they cannot describe or reproduce a rule. Approval requests can only create disabled IPv4 zone-to-zone rules and edit four fields. The approval tools also demand an MCP bearer provider, which blocks a deployment that admits requesters at a dedicated endpoint. privilege-broker 0.4.0 adds reorder and traffic-matching-list operations that this package cannot yet request or execute.

## What Changes

- Return complete nested selectors and the flow-reporting state from firewall policy inspection. [Issue #10](https://github.com/mikomiel/unifi-agent-mcp/issues/10)
- Let an embedding application serve the approval tools on an isolated endpoint by explicit opt-in. The default and the packaged launcher keep authenticated tools. [Issue #10](https://github.com/mikomiel/unifi-agent-mcp/issues/10)
- Accept typed full policy selectors in create and update requests, and compare read-back without regard to the order of unordered arrays. [Issue #11](https://github.com/mikomiel/unifi-agent-mcp/issues/11)
- Add zone-pair reorder requests and traffic-matching-list create, update, and delete requests, guarded by a complete policy reference scan. [Issue #12](https://github.com/mikomiel/unifi-agent-mcp/issues/12)
- Speak the privilege-broker 0.4.0 executor protocol: a capability header and an observed list ID in traffic-list results. [Issue #12](https://github.com/mikomiel/unifi-agent-mcp/issues/12)

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `unifi-network-mcp`: richer inspection results, an explicit isolated approval endpoint, full policy selectors, zone-pair ordering, traffic-matching lists, and the 0.4.0 executor protocol.

## Impact

The package keeps one inspection surface and one approval surface. Trust boundaries that change:

- The isolated endpoint moves requester admission for the approval tools from the MCP bearer tokens to the deployer's transport or network controls. The deployer carries that duty, and the opt-in is never the default.
- Reorder and traffic-matching-list changes widen the approved write surface. Each needs operator approval and configured scope. A list change also needs a complete reference scan, because a list can be shared by policies outside the configured zone pairs.
- The executor alone holds the controller write credential. It sends a capability header, and the broker exposes the new operations only to an executor that sends it.

The broker operation contract is tracked in [privilege-broker](https://github.com/mikomiel/privilege-broker).
