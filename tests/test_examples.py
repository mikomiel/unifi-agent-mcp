"""Validate standardized deployment templates under docs/examples/."""

from __future__ import annotations

import json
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


def _parse_compose_top_level(text: str) -> dict[str, dict[str, list[str]]]:
    """Split Compose services and secrets blocks using stdlib indentation parsing."""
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


def _assert_compose_service_hardening(lines: list[str]) -> None:
    joined = "\n".join(lines)
    assert 'user: "65532:65532"' in lines
    assert "read_only: true" in lines
    assert "cap_drop: [ALL]" in lines
    assert "security_opt: [no-new-privileges:true]" in lines
    assert "restart: unless-stopped" in lines
    assert f"image: {EXPECTED_IMAGE}" in joined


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


def test_example_scope_and_broker_policy_align() -> None:
    scope_data = json.loads((EXAMPLES_DIR / "scope.json").read_text(encoding="utf-8"))
    assert scope_data["targets"]
    assert scope_data["protected_policy_ids"]
    assert scope_data["allow_reorder"] is True
    assert scope_data["traffic_list_sites"]

    broker_policy = json.loads(
        (EXAMPLES_DIR / "privilege-broker-unifi-policy.json").read_text(
            encoding="utf-8"
        )
    )
    assert set(broker_policy) >= {
        "requesters",
        "executor",
        "executor_sources",
        "targets",
        "allow_reorder",
        "traffic_list_sites",
    }
    assert broker_policy["executor"] not in broker_policy["requesters"]
    assert broker_policy["executor_sources"]

    for shared_key in ("targets", "allow_reorder", "traffic_list_sites"):
        assert broker_policy[shared_key] == scope_data[shared_key]


def test_example_mcp_client_json_is_valid() -> None:
    client_cfg = json.loads(
        (EXAMPLES_DIR / "mcp-client.json").read_text(encoding="utf-8")
    )
    servers = client_cfg["mcpServers"]
    assert "unifi-readonly" in servers
    assert "unifi-firewall" in servers


def test_example_systemd_units_declare_expected_service_types() -> None:
    readonly_unit = (EXAMPLES_DIR / "unifi-readonly-mcp.service").read_text(
        encoding="utf-8"
    )
    mcp_unit = (EXAMPLES_DIR / "unifi-firewall-mcp.service").read_text(
        encoding="utf-8"
    )
    executor_unit = (EXAMPLES_DIR / "unifi-firewall-executor.service").read_text(
        encoding="utf-8"
    )
    for unit in (readonly_unit, mcp_unit, executor_unit):
        assert "Type=notify\n" in unit
        assert "WatchdogSec=" in unit
        assert "PYTHONDONTWRITEBYTECODE" not in unit

    assert "UNIFI_MCP_ISOLATED_APPROVAL=1\n" in mcp_unit
    assert "UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS=" in executor_unit
    readonly_active = "\n".join(
        line
        for line in readonly_unit.splitlines()
        if not line.lstrip().startswith("#")
    )
    assert "UNIFI_NETWORK_WRITE_KEY" not in readonly_active
    assert "UNIFI_MCP_READ_TOKEN" not in readonly_active
    assert "UNIFI_MCP_REQUEST_TOKEN" not in readonly_active
    assert "ProtectHome=true\n" in readonly_unit
    assert "LoadCredential=unifi-api-key:/etc/unifi-agent-mcp/viewer.key\n" in readonly_unit


def test_example_broker_proxy_templates_preserve_security_invariants() -> None:
    nginx_conf = (EXAMPLES_DIR / "nginx-unifi-broker.conf").read_text(
        encoding="utf-8"
    )
    assert "ssl_verify_client      on;" in nginx_conf
    assert "proxy_pass_request_headers off;" in nginx_conf
    assert "proxy_set_header Component-Version             $http_component_version;" in nginx_conf
    assert (
        "proxy_set_header X-UniFi-Executor-Capabilities "
        "$http_x_unifi_executor_capabilities;"
    ) in nginx_conf
    assert "include /etc/nginx/broker/unifi-operator-header.conf;" in nginx_conf
    assert 'proxy_set_header X-Unifi-Broker-Operator     "";' in nginx_conf
    assert "location / {\n            return 404;\n        }" in nginx_conf

    caddy_conf = (EXAMPLES_DIR / "Caddyfile-unifi-broker").read_text(
        encoding="utf-8"
    )
    assert "mode require_and_verify" in caddy_conf
    assert "header_up -*" in caddy_conf
    assert "header_up Component-Version {header.Component-Version}" in caddy_conf
    assert (
        "header_up X-UniFi-Executor-Capabilities "
        "{header.X-UniFi-Executor-Capabilities}"
    ) in caddy_conf
    assert "import /etc/caddy/broker/unifi-operator-header.caddy" in caddy_conf
    assert "handle {\n\t\trespond 404\n\t}" in caddy_conf


def test_example_nftables_rule_scopes_drop_to_mcp_port_only() -> None:
    nft_rules = (EXAMPLES_DIR / "unifi-firewall-mcp.nft").read_text(encoding="utf-8")
    assert "policy accept;" in nft_rules
    assert "ip saddr @admitted_clients_v4 tcp dport 8958 accept" in nft_rules
    assert "tcp dport 8958 drop" in nft_rules
    assert "tcp dport != 8958" not in nft_rules
    assert "\n        drop\n" not in nft_rules


def test_example_readonly_service_comments_match_current_tool_counts() -> None:
    readonly_unit = (EXAMPLES_DIR / "unifi-readonly-mcp.service").read_text(
        encoding="utf-8"
    )
    assert "11 diagnostic tools" in readonly_unit
    assert "18 with optional Gateway OS SSH" in readonly_unit
    assert "9 diagnostic tools" not in readonly_unit
    assert "planned for v1.2.0+" not in readonly_unit


def test_example_readonly_container_templates_stay_least_privilege() -> None:
    compose_text = (EXAMPLES_DIR / "docker-compose.readonly.yml").read_text(
        encoding="utf-8"
    )
    quadlet_text = (EXAMPLES_DIR / "unifi-readonly-mcp.container").read_text(
        encoding="utf-8"
    )

    for text in (compose_text, quadlet_text):
        assert "@sha256:" in text
        _assert_synthetic_hosts(text)
        active = "\n".join(_active_lines(text))
        assert "0.0.0.0" not in active
        assert "UNIFI_MCP_ALLOW_UNAUTHENTICATED" not in active
        assert "UNIFI_NETWORK_WRITE_KEY" not in active
        assert "UNIFI_MCP_READ_TOKEN" not in active
        assert "UNIFI_MCP_REQUEST_TOKEN" not in active
        assert "UNIFI_MCP_ISOLATED_APPROVAL" not in active
        assert "UNIFI_FIREWALL_SCOPE_FILE" not in active
        assert "UNIFI_BROKER_" not in active
        assert "UNIFI_GATEWAY_SSH_" not in active
        assert "/run/secrets/unifi_viewer_key" in active
        assert "UNIFI_NETWORK_PINNED_CERT_FILE" in active
        assert ":ro" in active
        for var in (
            "UNIFI_GATEWAY_SSH_HOST",
            "UNIFI_GATEWAY_SSH_USER",
            "UNIFI_GATEWAY_SSH_KEY_FILE",
            "UNIFI_GATEWAY_SSH_KNOWN_HOSTS_FILE",
        ):
            assert var in text

    compose = _parse_compose_top_level(compose_text)
    assert list(compose["services"]) == ["unifi-readonly-mcp"]
    svc_lines = compose["services"]["unifi-readonly-mcp"]
    _assert_compose_service_hardening(svc_lines)
    assert "network_mode: host" in svc_lines
    assert not any(line.startswith("ports:") for line in svc_lines)
    svc_env = _parse_compose_env(svc_lines)
    assert svc_env["UNIFI_MCP_HOST"] == "127.0.0.1"
    assert (
        svc_env["UNIFI_NETWORK_URL"]
        == "https://controller.example.test/proxy/network/integration"
    )
    assert "file: ./secrets/viewer.key" in "\n".join(
        compose["secrets"]["unifi_viewer_key"]
    )

    sections = _parse_quadlet_sections(quadlet_text)
    _assert_quadlet_hardening(sections)
    container = sections["Container"]
    assert "Network=host" in container
    assert not any(line.startswith("PublishPort=") for line in container)
    q_env = _parse_quadlet_env(container)
    assert q_env["UNIFI_MCP_HOST"] == "127.0.0.1"
    assert (
        q_env["UNIFI_NETWORK_URL"]
        == "https://controller.example.test/proxy/network/integration"
    )
    assert "Secret=unifi_viewer_key," in "\n".join(container)
    assert "systemctl --user daemon-reload" in quadlet_text
    assert "systemctl --user start unifi-readonly-mcp" in quadlet_text


def test_example_mode2_container_templates_separate_privileges() -> None:
    compose_text = (EXAMPLES_DIR / "docker-compose.mode2.yml").read_text(
        encoding="utf-8"
    )
    mcp_quadlet_text = (EXAMPLES_DIR / "unifi-firewall-mcp.container").read_text(
        encoding="utf-8"
    )
    exec_quadlet_text = (
        EXAMPLES_DIR / "unifi-firewall-executor.container"
    ).read_text(encoding="utf-8")

    for text in (compose_text, mcp_quadlet_text, exec_quadlet_text):
        assert "@sha256:" in text
        _assert_synthetic_hosts(text)

    assert "systemctl --user daemon-reload" in mcp_quadlet_text
    assert "systemctl --user start unifi-firewall-mcp" in mcp_quadlet_text
    assert "systemctl --user daemon-reload" in exec_quadlet_text
    assert "systemctl --user start unifi-firewall-executor" in exec_quadlet_text
    assert "docker compose run --rm --no-deps" in compose_text

    compose = _parse_compose_top_level(compose_text)
    assert set(compose["services"]) == {
        "unifi-firewall-mcp",
        "unifi-firewall-executor",
    }
    assert "file: ./secrets/viewer.key" in "\n".join(
        compose["secrets"]["unifi_viewer_key"]
    )
    assert "file: ./secrets/mcp-client.key" in "\n".join(
        compose["secrets"]["mcp_client_key"]
    )
    assert "file: ./secrets/mcp-read.token" in "\n".join(
        compose["secrets"]["mcp_read_token"]
    )
    assert "file: ./secrets/mcp-request.token" in "\n".join(
        compose["secrets"]["mcp_request_token"]
    )
    assert "file: ./secrets/write.key" in "\n".join(
        compose["secrets"]["unifi_write_key"]
    )
    assert "file: ./secrets/executor-client.key" in "\n".join(
        compose["secrets"]["executor_client_key"]
    )

    mcp_compose = compose["services"]["unifi-firewall-mcp"]
    exec_compose = compose["services"]["unifi-firewall-executor"]
    _assert_compose_service_hardening(mcp_compose)
    _assert_compose_service_hardening(exec_compose)

    mcp_quadlet = _parse_quadlet_sections(mcp_quadlet_text)
    exec_quadlet = _parse_quadlet_sections(exec_quadlet_text)
    _assert_quadlet_hardening(mcp_quadlet)
    _assert_quadlet_hardening(exec_quadlet)

    mcp_compose_text = "\n".join(mcp_compose)
    exec_compose_text = "\n".join(exec_compose)
    mcp_q_text = "\n".join(mcp_quadlet["Container"])
    exec_q_text = "\n".join(exec_quadlet["Container"])

    assert "network_mode: host" in mcp_compose
    assert not any(line.startswith("ports:") for line in mcp_compose)
    assert "Network=host" in mcp_quadlet["Container"]
    assert not any(
        line.startswith("PublishPort=") for line in mcp_quadlet["Container"]
    )

    mcp_envs = (
        _parse_compose_env(mcp_compose),
        _parse_quadlet_env(mcp_quadlet["Container"]),
    )
    exec_envs = (
        _parse_compose_env(exec_compose),
        _parse_quadlet_env(exec_quadlet["Container"]),
    )
    for env in mcp_envs:
        assert env["UNIFI_MCP_HOST"] == "127.0.0.1"
        assert env["UNIFI_BROKER_URL"] == "https://broker.example.test"
        assert (
            env["UNIFI_NETWORK_URL"]
            == "https://controller.example.test/proxy/network/integration"
        )
        assert env["UNIFI_MCP_READ_TOKEN_FILE"] == "/run/secrets/mcp_read_token"
        assert env["UNIFI_MCP_REQUEST_TOKEN_FILE"] == "/run/secrets/mcp_request_token"
        assert "UNIFI_MCP_ALLOW_UNAUTHENTICATED" not in env
        assert "UNIFI_MCP_ISOLATED_APPROVAL" not in env

    for text in (mcp_compose_text, mcp_q_text):
        assert "0.0.0.0" not in text
        assert "/run/secrets/unifi_viewer_key" in text
        assert "mcp-client.crt" in text
        assert "/run/secrets/mcp_client_key" in text
        assert "UNIFI_FIREWALL_SCOPE_FILE" in text
        assert "UNIFI_BROKER_CA_FILE" in text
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
            assert forbidden not in text, f"unexpected {forbidden} in firewall-mcp"

    assert "mcp-client.key" in mcp_quadlet_text
    assert "viewer.key" in mcp_quadlet_text
    assert "mcp-read.token" in mcp_quadlet_text
    assert "mcp-request.token" in mcp_quadlet_text

    for env in exec_envs:
        assert env["UNIFI_BROKER_URL"] == "https://broker.example.test"
        assert (
            env["UNIFI_NETWORK_URL"]
            == "https://controller.example.test/proxy/network/integration"
        )
        assert env["UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS"] == "5"
        assert env["UNIFI_BROKER_EXECUTOR_IDENTITY"] == "unifi-firewall-executor"

    for text in (exec_compose_text, exec_q_text):
        assert "/run/secrets/unifi_write_key" in text
        assert "executor-client.crt" in text
        assert "/run/secrets/executor_client_key" in text
        assert "UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE" in text
        assert "broker-signing.pub" in text
        assert "UNIFI_FIREWALL_SCOPE_FILE" in text
        assert "UNIFI_BROKER_CA_FILE" in text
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
            assert forbidden not in text, f"unexpected {forbidden} in executor"

    assert "executor-client.key" in exec_quadlet_text
    assert "write.key" in exec_quadlet_text

    assert 'entrypoint: ["/usr/local/bin/unifi-firewall-executor"]' in exec_compose
    assert not any(line.startswith("ports:") for line in exec_compose)
    assert "Entrypoint=/usr/local/bin/unifi-firewall-executor" in exec_quadlet[
        "Container"
    ]
    assert not any(
        line.startswith("PublishPort=") for line in exec_quadlet["Container"]
    )

