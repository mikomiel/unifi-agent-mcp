# Language-neutral contract suite

These files verify the Go v1 `unifi-agent-mcp` and `unifi-firewall-executor`
binaries through their external boundaries: MCP stdio JSON-RPC, MCP
streamable-http JSON-RPC, `GET /health`, the executor CLI, a synthetic HTTPS
UniFi Integration API server, and a synthetic mTLS HTTPS `privilege-broker`
server.

## Layout

| File | Purpose |
|---|---|
| `fixtures.py` | Ephemeral TLS certificates, Ed25519 signing keys (generated at runtime with `openssl`), synthetic IDs, and canonical JSON helpers |
| `fakes.py` | Stdlib HTTPS fake UniFi Integration API and mTLS `privilege-broker` servers |
| `runner.py` | Stdlib-only runner executing JSON cases across stdio, streamable-http, `/health`, executor CLI, Mode 3 direct writes, startup refusals, and CLI subcommands |
| `measure.py` | Stdlib-only Linux `/proc` benchmark measuring cold-start latency and idle/peak RSS for server and executor binaries |
| `cases/reads.json` | `unifi-read.v1` envelopes, allowlist normalization, partial/unavailable degradation, filtering, and endpoint tracing |
| `cases/errors.json` | Stable controller and broker error codes (including `UNIFI_BROKER_RATE_LIMITED` on HTTP `429`), 3xx redirect refusal, 1 MiB response cap, and TLS pin mismatch |
| `cases/firewall.json` | Mode 2 firewall create (always disabled), update (replace + `clear`), delete, reorder (permutation + protected pinning), request status/listing (including `status` filtering and multi-item decoding), and scope/token enforcement |
| `cases/direct.json` | Mode 3 unsafe direct write tool list, `ToolAnnotations`, startup warning banner, create/update/delete/reorder/traffic-list writes with `unifi.direct.outcome` JSON audit events, scope refusals, unscoped waiver with hard-blocks preserved, and incomplete-scan refusal |
| `cases/traffic_lists.json` | Traffic matching list create/update/delete, incomplete-scan refusal (`UNIFI_SCAN_INCOMPLETE`), and reference refusal (`UNIFI_TRAFFIC_LIST_REFERENCED`) |
| `cases/executor.json` | Ed25519 claim verification, `X-UniFi-Executor-Capabilities`, `reportFlowEnabled` default `true`, `UNIFI_POLICY_CHANGED`, recovery reconciliation, and structured `unifi.executor.outcome` / `unifi.executor.error` stderr logs |
| `cases/startup.json` | `--version`/`--help` zero-config checks, named config errors, startup refusals across read-only, isolated-approval, bearer-approval, and Mode 3 direct modes, plus unauthenticated `GET /health` |
| `cases/cli.json` | `--check` (server and executor, including expired-pin refusal), `doctor --json` (Mode 1, Mode 2, invalid config, and executor), `pin-cert`, and `init-scope` (stdout fail-closed template, file writes, and non-overwrite refusal) |

## Requirements

- Python 3.12+ (runner, measure, fakes, and fixtures use only the standard
  library)
- Built `unifi-agent-mcp` and `unifi-firewall-executor` binaries on `PATH` or
  supplied via `--server-cmd`/`--executor-cmd` (or `UNIFI_CONTRACT_SERVER_CMD` /
  `UNIFI_CONTRACT_EXECUTOR_CMD`)
- `openssl` on `PATH` (used at runtime to generate ephemeral TLS certificates
  and Ed25519 signing keys inside a temporary directory; no private keys are
  committed to Git)
- Linux `/proc/<pid>/status` for `measure.py`

## Running

```bash
# Target built Go v1 binaries
python3 tests/contract/runner.py \
  --server-cmd /path/to/unifi-agent-mcp \
  --executor-cmd /path/to/unifi-firewall-executor

# Environment variable overrides
UNIFI_CONTRACT_SERVER_CMD=/path/to/unifi-agent-mcp \
UNIFI_CONTRACT_EXECUTOR_CMD=/path/to/unifi-firewall-executor \
python3 tests/contract/runner.py

# Filter cases or inspect the suite
python3 tests/contract/runner.py --list
python3 tests/contract/runner.py --only 'direct:'
python3 tests/contract/runner.py --json

# Benchmark cold-start latency and idle/peak RSS (Linux /proc)
python3 tests/contract/measure.py \
  --server-cmd /path/to/unifi-agent-mcp \
  --executor-cmd /path/to/unifi-firewall-executor \
  --assert-idle-rss-mib 20
```

## Case format

Every JSON file under `cases/` contains `{"cases": [...]}`. Each case defines:

- `id`: stable identifier (`<suite>:<slug>`)
- `kind`: one of:
  - `mcp_tool`: calls an MCP tool over `stdio` or `streamable-http`
  - `http_health`: sends `GET /health` (and optionally `POST /health`) without authentication
  - `executor`: runs `unifi-firewall-executor` once against the fake broker and fake controller
  - `startup_refusal`: launches `unifi-agent-mcp` (or `unifi-firewall-executor` when `"target": "executor"`) with optional `args_cli` and checks exit code (default `2`), `stdout_contains`, `stderr_contains`, and `stderr_excludes`
  - `cli`: runs one CLI invocation or a sequential `steps` array (default exit code `0`, per-step `target`/`env`/`args_cli`) against optional synthetic servers (`use_unifi`, `use_broker`) and asserts CLI output and filesystem effects: `stdin_pipe`, `stdout_contains`, `stderr_contains`, `stderr_excludes`, `expect_stdout_json`, `expect_files_json`, `expect_files_unchanged`, and `expect_pem_cert_file`
- `profile` (for `mcp_tool` and `http_health`):
  - `readonly-stdio`
  - `readonly-http`
  - `approval-bearer-http`
  - `approval-isolated-http`
  - `direct-scoped-stdio`
  - `direct-unscoped-stdio`
  - `wrong-pin-stdio`
- `token`: for `approval-bearer-http`, `"request"` (default) or `"read"` or `"none"`
- `controller_faults`, `controller_state`: optional fault injection / state overrides for the synthetic UniFi controller
- `broker_faults`: optional fault injection for the synthetic `privilege-broker`
- `expect` / `error_contains`: assertions using structural matching (`$exact`, `$contains`, `$absent`, `$any`, `$length`, `$absent_keys_recursive`). Plain JSON objects check declared keys as a subset and plain JSON arrays assert that each expected item matches at least one returned item; wrap arrays or objects in `{"$exact": ...}` to require exact length and membership.
- `expect_tool_annotations`: asserts MCP `ToolAnnotations` per tool name (with `"*"` as the default matcher)
- `expect_startup_stderr_contains`: asserts substrings on the stdio profile's captured startup stderr banner
- `expect_direct_outcomes`: drains the stdio stderr cursor before calling a Mode 3 tool and asserts `unifi.direct.outcome` JSON lines emitted by that call
- `expect_executor_errors`: asserts `unifi.executor.error` JSON lines on executor stderr
- `expect_controller_writes`: asserts non-`GET` `[method, path]` pairs sent to the fake UniFi controller
- `args_cli` / `stdout_contains`: optional CLI arguments and stdout substring assertions for `startup_refusal` and `cli` cases (including `--version`, `--help`, `--check`, `doctor`, `pin-cert`, and `init-scope`)

`${NAME}` placeholders inside JSON values resolve to the synthetic UUIDs and
identifiers defined in `fixtures.TEMPLATE_VARS`, plus file/credential
placeholders in `startup_refusal` and `cli` cases (`${CASE_DIR}`,
`${CONTROLLER_URL}`, `${BROKER_URL}`, `${EXPIRED_CERT}`, and PKI/key fixtures).

## Performance

Cases sharing a server profile reuse one running server process and reset the
in-memory fake controller and broker state between cases. Server profiles start
in parallel while isolated executor and startup-refusal subprocess checks run
concurrently in a bounded worker pool, keeping full suite execution fast while
exercising real external process, transport, TLS, and Ed25519 boundaries.

All identifiers, domains (`*.example.test`), IPs (`192.0.2.*`,
`198.51.100.*`, `203.0.113.*`), MACs (`02:00:00:00:00:*`), and UUIDs are
strictly synthetic.
