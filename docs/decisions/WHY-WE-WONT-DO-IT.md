# Why we won't do it

These are things this project does not do on purpose. An agent proposes and the
maintainer decides. An entry is never rewritten; a new entry supersedes it.

## WONT-001: No removal of VLANs, zones, devices or system rules

- **Status:** active, 2026-12-23
- **Decision:** In every mode, including direct writes, we never delete VLANs or
  firewall zones and never unadopt devices. We never change or delete system-defined or
  default rules.
- **Why:** A mistake could cut off the whole network, together with the way to repair
  it.
- **Rejected:** not recorded
- **Evidence:** [SECURITY.md](../../SECURITY.md), [Go v1
  design](../../openspec/changes/go-v1-unifi-mcp/design.md), pull request #52.
- **Revisit when:** not recorded

## WONT-002: No automatic retry or rollback of writes

- **Status:** active, 2026-12-26
- **Decision:** After the first controller write is sent, the executor never retries it
  and never writes to undo it. A partial or unknown result is reported as uncertain, to
  be checked with read-only calls.
- **Why:** The UniFi API has no transaction, so a partial result must be shown, not
  guessed.
- **Rejected:** Automatic retries and compensating rollback.
- **Evidence:** [SECURITY.md](../../SECURITY.md), [batch
  proposal](../../openspec/changes/add-firewall-policy-batch/proposal.md), pull request
  #93.
- **Revisit when:** not recorded
