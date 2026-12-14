## Context

The first release creates disabled IPv4 zone-to-zone rules, edits four fields, and deletes user-defined rules. Inspection allowlists nested keys so unknown controller fields never reach an agent. The UniFi Network 11.1.61 Integration API accepts a richer policy body, writes the user-defined order of one zone pair, and manages traffic-matching lists. [Ubiquiti Network API](https://developer.ui.com/network/v11.1.61/openapi.json)

## Decisions

- Keep the inspection allowlist and extend it with the nested keys the controller returns: protocol and preset names, protocol numbers, MAC addresses, VPN server, region, application, category, and tunnel identifiers, IPv6 interface identifiers, and the schedule keys. Report `report_flow_enabled` beside `logging_enabled`. A key outside the list stays dropped.
- Add the isolated endpoint as an explicit keyword on `create_server` and `register_firewall_tools`, never as a relaxed default. The opt-in registers the same tools without a scope check and refuses an authentication provider on the same server, because a provider would let an inspection-only token reach tools that carry no scope. The deployer's transport or network admission restricts the endpoint. The packaged launcher keeps its two tokens.
- Model the write body as a closed typed subset of the Integration API policy schema. Build every update from the current policy so an unlisted field is never dropped silently, and refuse the update when the current policy holds a construct outside the subset. Strip `id`, `index`, and `metadata` before a write. Keep every create disabled so its inserted order can be verified.
- Canonicalize addresses when the request is built, so the approved proposal, the write, and the read-back share one spelling. Refuse a family that disagrees with the IP version, scoped IPv6, and duplicate members.
- Compare read-back after sorting the unordered arrays by canonical value. Never sort an ordering array: its order is the outcome.
- Write a reorder as the complete user-defined order of one zone pair through the ordering endpoint. Accept only a changed permutation of the current order. Protected policies keep their positions, because a reorder that moves one would let an agent reprioritize rules the operator excluded.
- Treat a traffic-matching list as shared state. A change can alter policies outside the configured zone pairs, so the reference scan covers every policy of the site, runs at preview and again immediately before execution, and fails closed on any error, truncation, or incomplete page set. A list that a system-defined, derived, or sentinel-index policy references is never changed. An operator exception names one list and one policy, and covers only a protected or out-of-scope reference.
- Send one capability header on every work, claim, and recovery request. Report an observed list ID for traffic-list operations and none for a reorder. Resolve a consumed claim by controller reads alone.

## Trade-offs

The published PUT and DELETE operations accept no conditional header, so the controller cannot reject a stale write. A policy that starts to reference a list after the final scan, or a UI edit after the last read, can still land. The second scan narrows the window, and read-back records any mismatch as an uncertain result.

A closed subset refuses policies that the controller UI can build. Widening the subset is a later change. Refusing is safer than a replacement that silently drops a field.

An embedding application that opts in to the isolated endpoint owns requester admission. The package cannot check it, so the documentation states the assumption and the default stays fail-closed.

The modified requirement belongs to `first-unifi-mcp`. Archive that change first, or the archive of this change refuses the modification.
