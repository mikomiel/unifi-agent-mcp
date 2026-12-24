# Language-neutral contract suite

These files verify `unifi-agent-mcp` and `unifi-firewall-executor` through their
external boundaries: MCP stdio JSON-RPC, MCP streamable-http JSON-RPC,
`GET /health`, the executor CLI, a synthetic HTTPS UniFi Integration API server,
and a synthetic mTLS HTTPS `privilege-broker` server.

This suite locks the `v0.5.1` external contract baseline so the Go v1 migration
can verify parity across every existing boundary and extend the declarative JSON
cases when new v1 tools, Mode 3 flags, and `#48` behavior land.

## Layout

| File | Purpose |
|---|---|
| `fixtures.py` | Ephemeral TLS certificates, Ed25519 signing keys (generated at runtime with `openssl`), synthetic IDs, and canonical JSON helpers |
| `fakes.py` | Stdlib HTTPS fake UniFi Integration API and mTLS `privilege-broker` servers |
| `runner.py` | Stdlib-only runner executing JSON cases across stdio, streamable-http, `/health`, executor CLI, and startup-refusal boundaries |
| `test_contract_suite.py` | Pytest bridge so `uv run pytest -q` runs the contract suite automatically |
| `cases/reads.json` | `unifi-read.v1` envelopes, allowlist normalization, partial/unavailable degradation, filtering, and endpoint tracing |
| `cases/errors.json` | Stable controller and broker error codes, 3xx redirect refusal, 1 MiB response cap, and TLS pin mismatch |
| `cases/firewall.json` | Firewall create (always disabled), update (replace + `clear`), delete, reorder (permutation + protected pinning), request status, and scope/token enforcement |
| `cases/traffic_lists.json` | Traffic matching list create/update/delete, incomplete-scan refusal (`UNIFI_SCAN_INCOMPLETE`), and reference refusal (`UNIFI_TRAFFIC_LIST_REFERENCED`) |
| `cases/executor.json` | Ed25519 claim verification, `X-UniFi-Executor-Capabilities`, `reportFlowEnabled` default `true`, `UNIFI_POLICY_CHANGED`, recovery reconciliation, and structured `unifi.executor.outcome` stderr logs |
| `cases/startup.json` | Startup refusals across read-only, isolated-approval, and authenticated-approval modes, plus unauthenticated `GET /health` |

## Requirements

- Python 3.12+ (runner, fakes, and fixtures use only the standard library;
  testing the Python target requires its environment via `uv run`, while
  standalone Go binaries can be tested directly with `--server-cmd` and
  `--executor-cmd`)
- `openssl` on `PATH` (used at runtime to generate ephemeral TLS certificates
  and Ed25519 signing keys inside a temporary directory; no private keys are
  committed to Git)

## Running

```bash
# Default: resolves unifi-agent-mcp and unifi-firewall-executor from the active uv environment
uv run python tests/contract/runner.py

# Target alternate binaries (for example, Go v1 builds)
python3 tests/contract/runner.py \
  --server-cmd /path/to/unifi-agent-mcp \
  --executor-cmd /path/to/unifi-firewall-executor

# Environment variable overrides
UNIFI_CONTRACT_SERVER_CMD=/path/to/unifi-agent-mcp \
UNIFI_CONTRACT_EXECUTOR_CMD=/path/to/unifi-firewall-executor \
python3 tests/contract/runner.py

# Filter cases or inspect the suite
python3 tests/contract/runner.py --list
python3 tests/contract/runner.py --only 'executor:'
python3 tests/contract/runner.py --json
```

Through pytest:

```bash
uv run pytest -q tests/contract/test_contract_suite.py
```

## Case format

Every JSON file under `cases/` contains `{"cases": [...]}`. Each case defines:

- `id`: stable identifier (`<suite>:<slug>`)
- `kind`: one of:
  - `mcp_tool`: calls an MCP tool over `stdio` or `streamable-http`
  - `http_health`: sends `GET /health` (and optionally `POST /health`) without authentication
  - `executor`: runs `unifi-firewall-executor` once against the fake broker and fake controller
  - `startup_refusal`: launches `unifi-agent-mcp` (or `unifi-firewall-executor` when `"target": "executor"`) with invalid environment config and checks non-zero exit + stderr code
- `profile` (for `mcp_tool` and `http_health`):
  - `readonly-stdio`
  - `readonly-http`
  - `approval-bearer-http`
  - `approval-isolated-http`
  - `wrong-pin-stdio`
- `token`: for `approval-bearer-http`, `"request"` (default) or `"read"` or `"none"`
- `controller_faults`, `controller_state`: optional fault injection / state overrides for the synthetic UniFi controller
- `broker_faults`: optional fault injection for the synthetic `privilege-broker`
- `expect` / `error_contains`: assertions using structural matching (`$exact`, `$contains`, `$absent`, `$any`, `$length`, `$absent_keys_recursive`). Plain JSON objects check declared keys as a subset and plain JSON arrays assert that each expected item matches at least one returned item; wrap arrays or objects in `{"$exact": ...}` (as used for tool lists, controller writes, broker reports, and executor outcomes) to require exact length and membership.

`${NAME}` placeholders inside JSON values resolve to the synthetic UUIDs and
identifiers defined in `fixtures.TEMPLATE_VARS`.

## Performance

Cases sharing a server profile reuse one running server process and reset the
in-memory fake controller and broker state between cases. Server profiles start
in parallel while isolated executor and startup-refusal subprocess checks run
concurrently in a bounded worker pool, keeping full suite execution under 5
seconds while exercising real external process, transport, TLS, and Ed25519
boundaries.

## Notes on v0.5.1 vs planned #48 behavior

- In `v0.5.1`, `broker.py` maps HTTP `429` from the broker to
  `UNIFI_BROKER_UNAVAILABLE`. The contract case `errors:broker-rate-limited-429`
  verifies this current `v0.5.1` contract and carries a `note` referencing
  issue `#48`, which plans to emit `UNIFI_BROKER_RATE_LIMITED` in a future
  release.
- All identifiers, domains (`*.example.test`), IPs (`192.0.2.*`,
  `198.51.100.*`, `203.0.113.*`), MACs (`02:00:00:00:00:*`), and UUIDs are
  strictly synthetic.
