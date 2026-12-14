from __future__ import annotations

import asyncio
import json
from uuid import UUID

import pytest
from fastmcp import Client, FastMCP

from unifi_agent_mcp.firewall import FirewallController, PolicyScope, RuleTarget
from unifi_agent_mcp.network_api import UniFiApiError, UniFiNetworkApi, api_config
from unifi_agent_mcp.server import (
    _ConfiguredTokens,
    create_server,
    main,
    register_firewall_tools,
)


def test_default_mcp_lists_the_four_inspection_tools() -> None:
    server = create_server(
        UniFiNetworkApi(
            api_config("https://controller.example.test/integration", "example-key")
        )
    )

    async def list_names() -> set[str]:
        async with Client(server) as client:
            return {tool.name for tool in await client.list_tools()}

    assert asyncio.run(list_names()) == {
        "unifi_config_map",
        "unifi_active_clients",
        "unifi_firewall_policies",
        "unifi_trace_endpoint",
    }


@pytest.mark.parametrize(
    "url",
    (
        "http://controller.example.test/integration",
        "https://user:pass@controller.example.test/integration",
        "https://controller.example.test/integration?site=example",
        "https://controller.example.test:bad/integration",
    ),
)
def test_startup_rejects_invalid_origins(url, monkeypatch, capsys) -> None:
    monkeypatch.setenv("UNIFI_NETWORK_URL", url)
    monkeypatch.setenv("UNIFI_NETWORK_API_KEY", "example-credential")
    monkeypatch.delenv("UNIFI_NETWORK_PINNED_CERT_FILE", raising=False)
    assert main() == 2
    message = capsys.readouterr().err
    assert "UNIFI_API_NOT_CONFIGURED" in message
    assert "example-credential" not in message
    assert "user:pass" not in message


def test_configured_empty_pin_refuses_startup(tmp_path, monkeypatch, capsys) -> None:
    certificate = tmp_path / "empty.pem"
    certificate.write_text("\n")
    monkeypatch.setenv(
        "UNIFI_NETWORK_URL", "https://controller.example.test/integration"
    )
    monkeypatch.setenv("UNIFI_NETWORK_API_KEY", "example-key")
    monkeypatch.setenv("UNIFI_NETWORK_PINNED_CERT_FILE", str(certificate))
    assert main() == 2
    assert "UNIFI_TLS_FAILED" in capsys.readouterr().err


def test_controller_timeout_is_bounded() -> None:
    url = "https://controller.example.test/integration"
    assert api_config(url, "example-key", timeout_seconds="7").timeout_seconds == 7
    for value in ("0", "61", "invalid"):
        with pytest.raises(UniFiApiError, match="1 to 60 seconds"):
            api_config(url, "example-key", timeout_seconds=value)


INSPECTION_TOOLS = {
    "unifi_config_map",
    "unifi_active_clients",
    "unifi_firewall_policies",
    "unifi_trace_endpoint",
}
APPROVAL_TOOLS = {
    "unifi_firewall_create_request",
    "unifi_firewall_update_request",
    "unifi_firewall_delete_request",
    "unifi_firewall_reorder_request",
    "unifi_traffic_list_create_request",
    "unifi_traffic_list_update_request",
    "unifi_traffic_list_delete_request",
    "unifi_firewall_request_status",
}
SITE = UUID("a1000000-0000-4000-8000-000000000001")
SOURCE = UUID("a1000000-0000-4000-8000-000000000002")
DESTINATION = UUID("a1000000-0000-4000-8000-000000000003")
REQUEST = UUID("a1000000-0000-4000-8000-000000000006")


class SyntheticBroker:
    def submit(self, proposal):
        raise AssertionError("unexpected submit")

    def status(self, request_id):
        return {"request_id": str(request_id), "status": "pending"}


def approval_setup():
    api = UniFiNetworkApi(
        api_config("https://controller.example.test/integration", "example-key")
    )
    scope = PolicyScope(
        targets=[
            RuleTarget(site_id=SITE, source_zone=SOURCE, destination_zone=DESTINATION)
        ]
    )
    return api, (FirewallController(api, scope), SyntheticBroker())


async def list_names(server: FastMCP) -> set[str]:
    async with Client(server) as client:
        return {tool.name for tool in await client.list_tools()}


def test_isolated_approval_endpoint_lists_the_approval_tools_without_auth() -> None:
    api, approval = approval_setup()
    server = create_server(api, approval=approval, isolated_approval=True)
    assert server.auth is None
    assert asyncio.run(list_names(server)) == INSPECTION_TOOLS | APPROVAL_TOOLS


def test_isolated_approval_endpoint_serves_a_request_without_a_token() -> None:
    api, approval = approval_setup()
    server = create_server(api, approval=approval, isolated_approval=True)

    async def read_status():
        async with Client(server) as client:
            return await client.call_tool(
                "unifi_firewall_request_status", {"request_id": str(REQUEST)}
            )

    assert asyncio.run(read_status()).data == {
        "request_id": str(REQUEST),
        "status": "pending",
    }


def test_approval_tools_require_an_auth_provider_unless_isolated() -> None:
    _, approval = approval_setup()
    server = FastMCP("unifi-agent-mcp")
    with pytest.raises(ValueError, match="authenticated MCP"):
        register_firewall_tools(server, *approval)
    assert asyncio.run(list_names(server)) == set()


def test_isolated_approval_endpoint_refuses_an_auth_provider() -> None:
    api, approval = approval_setup()
    tokens = _ConfiguredTokens("a" * 32, "b" * 32)
    with pytest.raises(ValueError, match="must not share an MCP auth provider"):
        create_server(api, auth=tokens, approval=approval, isolated_approval=True)
    with pytest.raises(ValueError, match="must not share an MCP auth provider"):
        register_firewall_tools(
            FastMCP("unifi-agent-mcp", auth=tokens), *approval, isolated_endpoint=True
        )


def test_isolated_approval_requires_the_approval_configuration() -> None:
    api, _ = approval_setup()
    with pytest.raises(ValueError, match="requires approval"):
        create_server(api, isolated_approval=True)


def test_standalone_approval_mode_still_requires_both_tokens(
    tmp_path, monkeypatch, capsys
) -> None:
    scope = tmp_path / "scope.json"
    scope.write_text(
        json.dumps(
            {
                "targets": [
                    {
                        "site_id": str(SITE),
                        "source_zone": str(SOURCE),
                        "destination_zone": str(DESTINATION),
                    }
                ]
            }
        )
    )
    monkeypatch.setenv(
        "UNIFI_NETWORK_URL", "https://controller.example.test/integration"
    )
    monkeypatch.setenv("UNIFI_NETWORK_API_KEY", "example-key")
    monkeypatch.delenv("UNIFI_NETWORK_PINNED_CERT_FILE", raising=False)
    monkeypatch.setenv("UNIFI_FIREWALL_SCOPE_FILE", str(scope))
    monkeypatch.delenv("UNIFI_MCP_READ_TOKEN", raising=False)
    monkeypatch.delenv("UNIFI_MCP_REQUEST_TOKEN", raising=False)
    assert main() == 2
    assert "invalid approval configuration" in capsys.readouterr().err
