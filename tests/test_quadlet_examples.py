"""Validate Podman Quadlet templates and service comments under docs/examples/."""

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


def _parse_quadlet_sections(text: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current = ""
    for line in _active_lines(text):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            current = stripped[1:-1]
            sections.setdefault(current, [])
            continue
        sections.setdefault(current, []).append(stripped)
    return sections


def _parse_quadlet_env(lines: list[str]) -> dict[str, str]:
    env: dict[str, str] = {}
    for line in lines:
        if line.startswith("Environment="):
            key, sep, val = line.removeprefix("Environment=").partition("=")
            if sep:
                env[key.strip()] = val.strip()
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


def _assert_quadlet_hardening(sections: dict[str, list[str]]) -> None:
    container = sections["Container"]
    service = sections["Service"]
    assert f"Image={EXPECTED_IMAGE}" in container
    assert "User=65532" in container
    assert "Group=65532" in container
    assert "ReadOnly=true" in container
    assert "DropCapability=ALL" in container
    assert "NoNewPrivileges=true" in container
    assert "Restart=on-failure" in service
    assert "RestartPreventExitStatus=2" in service


def _assert_rootful_and_rootless_docs(text: str, unit: str) -> None:
    assert "sudo podman secret create" in text
    assert f"sudo systemctl daemon-reload && sudo systemctl start {unit}" in text
    assert "podman secret create" in text
    assert f"systemctl --user daemon-reload && systemctl --user start {unit}" in text
    assert "~/.config/unifi-agent-mcp/" in text


def test_readonly_service_comments_match_current_tool_counts() -> None:
    readonly_unit = (EXAMPLES_DIR / "unifi-readonly-mcp.service").read_text(
        encoding="utf-8"
    )
    assert "11 diagnostic tools" in readonly_unit
    assert "18 with optional Gateway OS SSH" in readonly_unit
    assert "9 diagnostic tools" not in readonly_unit
    assert "planned for v1.2.0+" not in readonly_unit


def test_quadlet_readonly_unit_stays_least_privilege() -> None:
    text = (EXAMPLES_DIR / "unifi-readonly-mcp.container").read_text(encoding="utf-8")
    assert "@sha256:" in text
    _assert_synthetic_hosts(text)
    _assert_rootful_and_rootless_docs(text, "unifi-readonly-mcp")

    active = "\n".join(_active_lines(text))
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
        assert forbidden not in active, f"unexpected {forbidden} in readonly quadlet"
    assert "/run/secrets/unifi_viewer_key" in active
    assert ":ro" in active
    for var in (
        "UNIFI_GATEWAY_SSH_HOST",
        "UNIFI_GATEWAY_SSH_USER",
        "UNIFI_GATEWAY_SSH_KEY_FILE",
        "UNIFI_GATEWAY_SSH_KNOWN_HOSTS_FILE",
    ):
        assert var in text

    sections = _parse_quadlet_sections(text)
    _assert_quadlet_hardening(sections)
    container = sections["Container"]
    assert "Network=host" in container
    assert not any(line.startswith("PublishPort=") for line in container)
    env = _parse_quadlet_env(container)
    assert env["UNIFI_MCP_HOST"] == "127.0.0.1"
    assert (
        env["UNIFI_NETWORK_URL"]
        == "https://controller.example.test/proxy/network/integration"
    )
    assert "Secret=unifi_viewer_key," in "\n".join(container)


def test_quadlet_mode2_units_separate_privileges() -> None:
    mcp_text = (EXAMPLES_DIR / "unifi-firewall-mcp.container").read_text(
        encoding="utf-8"
    )
    exec_text = (EXAMPLES_DIR / "unifi-firewall-executor.container").read_text(
        encoding="utf-8"
    )
    for text, unit in (
        (mcp_text, "unifi-firewall-mcp"),
        (exec_text, "unifi-firewall-executor"),
    ):
        assert "@sha256:" in text
        _assert_synthetic_hosts(text)
        _assert_rootful_and_rootless_docs(text, unit)

    mcp_sections = _parse_quadlet_sections(mcp_text)
    exec_sections = _parse_quadlet_sections(exec_text)
    _assert_quadlet_hardening(mcp_sections)
    _assert_quadlet_hardening(exec_sections)

    mcp_container = mcp_sections["Container"]
    exec_container = exec_sections["Container"]
    assert "Network=host" in mcp_container
    assert not any(line.startswith("PublishPort=") for line in mcp_container)

    mcp_env = _parse_quadlet_env(mcp_container)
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

    mcp_joined = "\n".join(mcp_container)
    assert "0.0.0.0" not in mcp_joined
    for required in (
        "/run/secrets/unifi_viewer_key",
        "mcp-client.crt",
        "/run/secrets/mcp_client_key",
        "UNIFI_FIREWALL_SCOPE_FILE",
        "UNIFI_BROKER_CA_FILE",
    ):
        assert required in mcp_joined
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
        assert forbidden not in mcp_joined, f"unexpected {forbidden} in firewall-mcp"

    exec_env = _parse_quadlet_env(exec_container)
    assert exec_env["UNIFI_BROKER_URL"] == "https://broker.example.test"
    assert (
        exec_env["UNIFI_NETWORK_URL"]
        == "https://controller.example.test/proxy/network/integration"
    )
    assert exec_env["UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS"] == "5"
    assert exec_env["UNIFI_BROKER_EXECUTOR_IDENTITY"] == "unifi-firewall-executor"

    exec_joined = "\n".join(exec_container)
    for required in (
        "/run/secrets/unifi_write_key",
        "executor-client.crt",
        "/run/secrets/executor_client_key",
        "UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE",
        "broker-signing.pub",
        "UNIFI_FIREWALL_SCOPE_FILE",
        "UNIFI_BROKER_CA_FILE",
    ):
        assert required in exec_joined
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
        assert forbidden not in exec_joined, f"unexpected {forbidden} in executor"
    assert "Entrypoint=/usr/local/bin/unifi-firewall-executor" in exec_container
    assert not any(line.startswith("PublishPort=") for line in exec_container)
