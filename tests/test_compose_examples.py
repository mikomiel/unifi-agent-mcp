"""Validate Docker Compose deployment templates under docs/examples/."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "docs" / "examples"
EXPECTED_IMAGE = "ghcr.io/mikomiel/unifi-agent-mcp:1.2.0"
PRIVATE_IPV4_RE = re.compile(
    r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"
)
URL_RE = re.compile(r"https?://[^\s\"']+")


def _active_lines(text: str) -> list[str]:
    return [
        line
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def _parse_compose_top_level(text: str) -> dict[str, dict[str, list[str]]]:
    top: dict[str, dict[str, list[str]]] = {}
    top_key = ""
    child_key = ""
    for line in _active_lines(text):
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if indent == 0 and stripped.endswith(":"):
            top_key = stripped[:-1]
            top.setdefault(top_key, {})
            child_key = ""
        elif indent == 2 and stripped.endswith(":"):
            child_key = stripped[:-1]
            top.setdefault(top_key, {}).setdefault(child_key, [])
        elif child_key:
            top[top_key][child_key].append(stripped)
    return top


def _parse_compose_env(lines: list[str]) -> dict[str, str]:
    env: dict[str, str] = {}
    in_env = False
    for line in lines:
        if line == "environment:":
            in_env = True
            continue
        if in_env:
            if line.startswith("-") or line.endswith(":"):
                in_env = False
                continue
            key, sep, val = line.partition(":")
            if sep:
                env[key.strip()] = val.strip().strip('"')
    return env


def _assert_synthetic_hosts(text: str) -> None:
    assert not PRIVATE_IPV4_RE.search(text)
    for url in URL_RE.findall(text):
        parsed = urlsplit(url.rstrip(".,);"))
        host = parsed.hostname or ""
        if parsed.scheme == "http" and host == "127.0.0.1" and parsed.path == "/health":
            continue
        assert host.endswith(".example.test"), f"non-synthetic host: {host}"
    for match in re.finditer(r"UNIFI_GATEWAY_SSH_HOST[=:]\s*\"?([^\s\"]+)", text):
        assert match.group(1).endswith(".example.test")


def _assert_compose_service_hardening(lines: list[str]) -> None:
    assert f"image: {EXPECTED_IMAGE}" in lines
    assert 'user: "65532:65532"' in lines
    assert "read_only: true" in lines
    assert "cap_drop: [ALL]" in lines
    assert "security_opt: [no-new-privileges:true]" in lines
    assert "restart: unless-stopped" in lines


def test_compose_readonly_template_stays_least_privilege() -> None:
    compose_text = (EXAMPLES_DIR / "docker-compose.readonly.yml").read_text(
        encoding="utf-8"
    )
    assert "@sha256:" in compose_text
    _assert_synthetic_hosts(compose_text)
    active = "\n".join(_active_lines(compose_text))
    for forbidden in (
        "0.0.0.0",
        "UNIFI_MCP_ALLOW_UNAUTHENTICATED",
        "UNIFI_NETWORK_WRITE_KEY",
        "UNIFI_MCP_READ_TOKEN",
        "UNIFI_MCP_REQUEST_TOKEN",
        "UNIFI_MCP_ISOLATED_APPROVAL",
        "UNIFI_FIREWALL_SCOPE_FILE",
        "UNIFI_BROKER_",
        "UNIFI_GATEWAY_SSH_",
    ):
        assert forbidden not in active, f"unexpected {forbidden} in readonly compose"
    assert "/run/secrets/unifi_viewer_key" in active
    assert ":ro" in active
    for var in (
        "UNIFI_GATEWAY_SSH_HOST",
        "UNIFI_GATEWAY_SSH_USER",
        "UNIFI_GATEWAY_SSH_KEY_FILE",
        "UNIFI_GATEWAY_SSH_KNOWN_HOSTS_FILE",
    ):
        assert var in compose_text

    compose = _parse_compose_top_level(compose_text)
    assert list(compose["services"]) == ["unifi-readonly-mcp"]
    svc = compose["services"]["unifi-readonly-mcp"]
    _assert_compose_service_hardening(svc)
    assert "network_mode: host" in svc
    assert not any(line.startswith("ports:") for line in svc)
    env = _parse_compose_env(svc)
    assert env["UNIFI_MCP_HOST"] == "127.0.0.1"
    assert (
        env["UNIFI_NETWORK_URL"]
        == "https://controller.example.test/proxy/network/integration"
    )
    assert "file: ./secrets/viewer.key" in "\n".join(
        compose["secrets"]["unifi_viewer_key"]
    )


def test_compose_mode2_template_separates_privileges() -> None:
    compose_text = (EXAMPLES_DIR / "docker-compose.mode2.yml").read_text(
        encoding="utf-8"
    )
    assert "@sha256:" in compose_text
    _assert_synthetic_hosts(compose_text)
    assert "UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS=" not in compose_text
    assert 'restart: "no"' in compose_text

    compose = _parse_compose_top_level(compose_text)
    assert set(compose["services"]) == {
        "unifi-firewall-mcp",
        "unifi-firewall-executor",
    }
    expected_secrets = {
        "unifi_viewer_key": "file: ./secrets/viewer.key",
        "mcp_client_key": "file: ./secrets/mcp-client.key",
        "mcp_read_token": "file: ./secrets/mcp-read.token",
        "mcp_request_token": "file: ./secrets/mcp-request.token",
        "unifi_write_key": "file: ./secrets/write.key",
        "executor_client_key": "file: ./secrets/executor-client.key",
    }
    for name, expected_line in expected_secrets.items():
        assert expected_line in "\n".join(compose["secrets"][name])

    mcp = compose["services"]["unifi-firewall-mcp"]
    executor = compose["services"]["unifi-firewall-executor"]
    _assert_compose_service_hardening(mcp)
    _assert_compose_service_hardening(executor)
    assert "network_mode: host" in mcp
    assert not any(line.startswith("ports:") for line in mcp)

    mcp_env = _parse_compose_env(mcp)
    assert mcp_env["UNIFI_MCP_HOST"] == "127.0.0.1"
    assert mcp_env["UNIFI_BROKER_URL"] == "https://broker.example.test"
    assert (
        mcp_env["UNIFI_NETWORK_URL"]
        == "https://controller.example.test/proxy/network/integration"
    )
    assert mcp_env["UNIFI_MCP_READ_TOKEN_FILE"] == "/run/secrets/mcp_read_token"
    assert mcp_env["UNIFI_MCP_REQUEST_TOKEN_FILE"] == "/run/secrets/mcp_request_token"
    assert "UNIFI_MCP_ALLOW_UNAUTHENTICATED" not in mcp_env
    assert "UNIFI_MCP_ISOLATED_APPROVAL" not in mcp_env

    mcp_text = "\n".join(mcp)
    assert "0.0.0.0" not in mcp_text
    for required in (
        "/run/secrets/unifi_viewer_key",
        "mcp-client.crt",
        "/run/secrets/mcp_client_key",
        "UNIFI_FIREWALL_SCOPE_FILE",
        "UNIFI_BROKER_CA_FILE",
    ):
        assert required in mcp_text
    for forbidden in (
        "UNIFI_NETWORK_WRITE_KEY",
        "write.key",
        "unifi_write_key",
        "executor-client.crt",
        "executor-client.key",
        "executor_client_key",
        "UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE",
        "broker-signing.pub",
        "UNIFI_MCP_ALLOW_UNAUTHENTICATED",
        "UNIFI_MCP_ISOLATED_APPROVAL",
        "unifi-firewall-executor",
    ):
        assert forbidden not in mcp_text, f"unexpected {forbidden} in firewall-mcp"

    exec_env = _parse_compose_env(executor)
    assert exec_env["UNIFI_BROKER_URL"] == "https://broker.example.test"
    assert (
        exec_env["UNIFI_NETWORK_URL"]
        == "https://controller.example.test/proxy/network/integration"
    )
    assert exec_env["UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS"] == "5"
    assert exec_env["UNIFI_BROKER_EXECUTOR_IDENTITY"] == "unifi-firewall-executor"

    exec_text = "\n".join(executor)
    for required in (
        "/run/secrets/unifi_write_key",
        "executor-client.crt",
        "/run/secrets/executor_client_key",
        "UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE",
        "broker-signing.pub",
        "UNIFI_FIREWALL_SCOPE_FILE",
        "UNIFI_BROKER_CA_FILE",
    ):
        assert required in exec_text
    for forbidden in (
        "UNIFI_NETWORK_API_KEY",
        "viewer.key",
        "unifi_viewer_key",
        "mcp-client.crt",
        "mcp-client.key",
        "mcp_client_key",
        "mcp-read.token",
        "mcp-request.token",
        "mcp_read_token",
        "mcp_request_token",
        "UNIFI_MCP_",
    ):
        assert forbidden not in exec_text, f"unexpected {forbidden} in executor"
    assert 'entrypoint: ["/usr/local/bin/unifi-firewall-executor"]' in executor
    assert not any(line.startswith("ports:") for line in executor)
