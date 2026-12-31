# UniFi Agent MCP agent instructions

Build a portable UniFi Network MCP under Apache-2.0. Use GitHub pull requests against `main` to integrate changes.

## Checks

Run these checks from the repository root before a public push. They require the Go version in `go.mod`, Python 3.12, and Gitleaks.

```sh
python3 scripts/check_estate_identifiers.py
gitleaks dir --redact=100 --no-banner .
gitleaks git --redact=100 --no-banner --log-opts='--all' .
git log --all --format=%B | gitleaks stdin --redact=100 --no-banner
```

Run the Go v1 checks declared in [CI](.github/workflows/ci.yml):

```sh
go mod tidy -diff
go mod verify
gofmt -l .
go vet ./...
go test -race -shuffle=on -timeout 120s ./...
python3 tests/contract/runner.py \
  --server-cmd /path/to/unifi-agent-mcp \
  --executor-cmd /path/to/unifi-firewall-executor
ruff check .
python -m pytest -q --strict-config --strict-markers tests
```

## Project boundaries

Before a design change, read `docs/decisions/`. If the task conflicts with an active entry, stop and ask the maintainer.

Use the UniFi Network Integration API. Mode 1 (read-only) is the default. Mode 2 (recommended broker-gated writes) submits typed proposals for user-defined firewall rules and traffic matching lists to the broker, giving the trusted executor sole access to the UniFi write credential. Mode 3 (`--unsafe-direct-writes`, requiring `UNIFI_MCP_UNSAFE_DIRECT_WRITES=I_UNDERSTAND_THE_RISK`) is opt-in and non-default for direct writes without a broker.

Keep credentials and deployment configuration outside the package. Use synthetic fixtures. Scan the full public commit range for private identifiers and secrets, including messages and generated files.

## Pull requests

Use an isolated branch and attach exact-head CI evidence to the pull request. The [contribution guide](CONTRIBUTING.md) describes which changes need a maintainer merge. A maintainer authorizes each release by merging its release pull request.

Use [OpenSpec](openspec/config.yaml) to record intended behavior and acceptance checks. Use the [security policy](SECURITY.md) for vulnerability reports. Report checks as PASS, FAIL, NOT RUN, or UNAVAILABLE and distinguish repository changes from deployment evidence.
