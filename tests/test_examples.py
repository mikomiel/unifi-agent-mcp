"""Validate standardized deployment templates under docs/examples/."""

from __future__ import annotations

import json
from pathlib import Path

from unifi_agent_mcp.firewall import PolicyScope

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "docs" / "examples"


def test_example_scope_and_broker_policy_align() -> None:
    scope_raw = (EXAMPLES_DIR / "scope.json").read_text(encoding="utf-8")
    scope = PolicyScope.model_validate_json(scope_raw)
    assert scope.targets
    assert scope.protected_policy_ids
    assert scope.allow_reorder is True
    assert scope.traffic_list_sites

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

    scope_data = json.loads(scope_raw)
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
    mcp_unit = (EXAMPLES_DIR / "unifi-firewall-mcp.service").read_text(
        encoding="utf-8"
    )
    executor_unit = (EXAMPLES_DIR / "unifi-firewall-executor.service").read_text(
        encoding="utf-8"
    )
    assert "Type=exec\n" in mcp_unit
    assert "Type=notify\n" not in mcp_unit
    assert "UNIFI_MCP_ISOLATED_APPROVAL=1\n" in mcp_unit

    assert "Type=notify\n" in executor_unit
    assert "WatchdogSec=" in executor_unit
    assert "UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS=" in executor_unit


def test_example_nftables_rule_scopes_drop_to_mcp_port_only() -> None:
    nft_rules = (EXAMPLES_DIR / "unifi-firewall-mcp.nft").read_text(encoding="utf-8")
    assert "policy accept;" in nft_rules
    assert "ip saddr @admitted_clients_v4 tcp dport 8958 accept" in nft_rules
    assert "tcp dport 8958 drop" in nft_rules
    assert "tcp dport != 8958" not in nft_rules
    assert "\n        drop\n" not in nft_rules

