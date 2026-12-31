# Why we do it

These are the choices this project keeps. An agent proposes and the maintainer decides.
An entry is never rewritten; a new entry supersedes it.

## WHY-001: Read-only is the default

- **Status:** active, 2026-11-18
- **Decision:** Read-only mode is the default. It registers only diagnostic tools and
  uses a Viewer key. Every write path needs an explicit opt-in.
- **Why:** No write tool exists until the deployer enables writes.
- **Rejected:** not recorded
- **Evidence:** [README.md](../../README.md), [SECURITY.md](../../SECURITY.md), pull
  request #5.
- **Revisit when:** not recorded

## WHY-002: Writes need passkey approval and a separate executor

- **Status:** active, 2026-11-18
- **Decision:** In the recommended mode, the server sends typed proposals to
  privilege-broker for passkey approval. Only a separate executor holds the UniFi write
  key.
- **Why:** The agent never holds the write key. An approval covers exactly one proposal.
- **Rejected:** A prompt-only `confirm=true`.
- **Evidence:** [README.md](../../README.md), [architecture](../architecture.md), pull
  request #5.
- **Revisit when:** not recorded

## WHY-003: Direct writes are a separate mode with their own tool names

- **Status:** active, 2026-12-23
- **Decision:** Writes without a broker need a flag and an acknowledgement variable.
  Their tools are named `*_direct`, not like the approval request tools.
- **Why:** An agent must not mistake an immediate change for a request for approval.
- **Rejected:** Reusing the `*_request` tool names in direct mode.
- **Evidence:** [SECURITY.md](../../SECURITY.md), [Go v1
  design](../../openspec/changes/go-v1-unifi-mcp/design.md), pull request #52.
- **Revisit when:** not recorded

## WHY-004: New firewall rules start disabled

- **Status:** active, 2026-11-18
- **Decision:** Every firewall rule that the server creates starts disabled. Enabling it
  takes a separate update.
- **Why:** The order of the new rule can be checked before the rule takes effect.
- **Rejected:** Creating a rule with `enabled: true`.
- **Evidence:** [first
  design](../../openspec/changes/archive/2026-11-18-first-unifi-mcp/design.md),
  [SECURITY.md](../../SECURITY.md), pull request #5.
- **Revisit when:** not recorded

## WHY-005: Go static binaries replaced Python

- **Status:** active, 2026-12-23
- **Decision:** Version 1.0.0 replaced the Python runtime with two static Go binaries.
  The Python source was removed, not maintained beside them.
- **Why:** Two implementations mean double work and drift. The Python runtime also added
  overhead.
- **Rejected:** Maintaining both the Python and the Go implementation.
- **Evidence:** [Go v1 design](../../openspec/changes/go-v1-unifi-mcp/design.md), pull
  requests #52 and #79.
- **Revisit when:** not recorded
