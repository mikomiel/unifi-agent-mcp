"""Validate standardized deployment templates under docs/examples/."""

from __future__ import annotations

import json
from pathlib import Path

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "docs" / "examples"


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

