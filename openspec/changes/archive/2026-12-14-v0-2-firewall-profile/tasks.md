## 1. Complete inspection and the isolated approval endpoint

- [x] 1.1 Add the missing nested selector keys to the inspection allowlist and report `report_flow_enabled`. Verify with synthetic controller responses for each selector family, including a field outside the allowlist. [Issue #10](https://github.com/mikomiel/unifi-agent-mcp/issues/10)
- [x] 1.2 Add the explicit isolated endpoint opt-in to `create_server` and `register_firewall_tools`. Verify the default refusal, the isolated tool listing without a token, the refusal beside an authentication provider, and the refusal without approval support.
- [x] 1.3 Document the opt-in and its admission assumption in the README. Verify the packaged launcher still refuses to start approval mode without both tokens.

## 2. Full policy selectors in approval requests

- [x] 2.1 Add typed models for the supported policy profile: action, IP protocol scope, source and destination selectors, connection states, IPsec filter, logging, flow reporting, and schedule. Verify each selector family against a fake controller. [Issue #11](https://github.com/mikomiel/unifi-agent-mcp/issues/11)
- [x] 2.2 Canonicalize addresses and refuse a mismatched address family, scoped IPv6, duplicate members, and a missing or incompatible traffic-matching list. Verify each refusal performs no write.
- [x] 2.3 Keep every create disabled. Let an update replace or clear top-level fields, refuse an unsupported current construct, and strip `id`, `index`, and `metadata`. Verify field replacement, field clearing, and the refusal.
- [x] 2.4 Compare read-back without regard to the order of unordered arrays. Verify that reordered members succeed and a changed ordering array does not.

## 3. Zone-pair ordering and traffic-matching lists

- [x] 3.1 Add proposal models that mirror the broker 0.4.0 wire schema, and the scope settings `allow_reorder`, `traffic_list_sites`, and the per-list exception set. Verify against fake broker responses. [Issue #12](https://github.com/mikomiel/unifi-agent-mcp/issues/12)
- [x] 3.2 Add reorder requests: an exact changed permutation, protected policies in place, a write through the ordering endpoint, and an exact read-back. Verify success, every refusal, and a lost response.
- [x] 3.3 Add traffic-matching list requests with the item types of each list type, canonical addresses, no scoped IPv6, and a semantic no-op refusal. Verify each refusal.
- [x] 3.4 Scan every policy of the site for references at preview and again immediately before execution, failing closed on an error, truncation, or an incomplete page set. Verify the delete, update, exception, and system-defined refusals, and a reference first seen at execution.
- [x] 3.5 Send the capability header on work, claim, and recovery requests, report `observed_list_id` for traffic-list results and no observed ID for a reorder, and reconcile every operation by read-back. Verify the header shape, the result fields, and recovery without a second write.
- [ ] 3.6 Exercise the executor with broker 0.4.0. Verify operator approval, exact payload binding, and the recorded outcome for each operation. (Archived: policy create/update/reorder/delete and refusal checks were verified against `privilege-broker` 0.4.0 during `v0.2.0` (#16) / `v0.2.1` (#19) rollout; traffic-list create/update/delete live writes remain covered by synthetic tests only.)
