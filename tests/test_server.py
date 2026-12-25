from __future__ import annotations

import asyncio
import json
from contextlib import contextmanager
from importlib.metadata import version
from uuid import UUID

import httpx2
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


def test_the_server_reports_the_package_version() -> None:
    api, _ = approval_setup()

    async def server_info():
        async with Client(create_server(api)) as client:
            return client.server_info

    info = asyncio.run(server_info())
    assert (info.name, info.version) == ("unifi-agent-mcp", version("unifi-agent-mcp"))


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
    for value in ("0", "61", "invalid", True, False):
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


def _base_cli_env(tmp_path, monkeypatch, *, with_scope: bool = True):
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
    key_file = tmp_path / "api.key"
    key_file.write_text("synthetic-api-key-value\n")
    monkeypatch.setenv(
        "UNIFI_NETWORK_URL", "https://controller.example.test/integration"
    )
    monkeypatch.delenv("UNIFI_NETWORK_API_KEY", raising=False)
    monkeypatch.setenv("UNIFI_NETWORK_API_KEY_FILE", str(key_file))
    monkeypatch.delenv("UNIFI_NETWORK_PINNED_CERT_FILE", raising=False)
    for var in (
        "UNIFI_FIREWALL_SCOPE_FILE",
        "UNIFI_MCP_ISOLATED_APPROVAL",
        "UNIFI_MCP_ALLOW_UNAUTHENTICATED",
        "UNIFI_MCP_TRANSPORT",
        "UNIFI_MCP_HOST",
        "UNIFI_MCP_PORT",
        "UNIFI_MCP_READ_TOKEN",
        "UNIFI_MCP_READ_TOKEN_FILE",
        "UNIFI_MCP_REQUEST_TOKEN",
        "UNIFI_MCP_REQUEST_TOKEN_FILE",
    ):
        monkeypatch.delenv(var, raising=False)
    if with_scope:
        monkeypatch.setenv("UNIFI_FIREWALL_SCOPE_FILE", str(scope))
    return scope, key_file


def test_file_backed_api_key_rejects_missing_empty_and_duplicate(
    tmp_path, monkeypatch, capsys
) -> None:
    _, key_file = _base_cli_env(tmp_path, monkeypatch, with_scope=False)
    run_calls: list[dict] = []
    monkeypatch.setattr(FastMCP, "run", lambda self, **kwargs: run_calls.append(kwargs))

    assert main() == 0
    assert run_calls == [{}]

    # Both env and *_FILE set
    monkeypatch.setenv("UNIFI_NETWORK_API_KEY", "synthetic-secret-sentinel")
    assert main() == 2
    err = capsys.readouterr().err
    assert "invalid approval configuration" in err
    assert "synthetic-secret-sentinel" not in err

    # Empty *_FILE
    monkeypatch.delenv("UNIFI_NETWORK_API_KEY")
    key_file.write_text("   \n")
    assert main() == 2
    assert "invalid approval configuration" in capsys.readouterr().err

    # Missing *_FILE
    key_file.unlink()
    assert main() == 2
    assert "configured file is unreadable" in capsys.readouterr().err


def test_isolated_approval_cli_guards(tmp_path, monkeypatch, capsys) -> None:
    _base_cli_env(tmp_path, monkeypatch, with_scope=True)
    monkeypatch.setenv("UNIFI_MCP_ISOLATED_APPROVAL", "1")
    monkeypatch.setattr(
        "unifi_agent_mcp.server.BrokerClient.from_env",
        lambda: SyntheticBroker(),
    )

    # Refuses missing scope
    monkeypatch.delenv("UNIFI_FIREWALL_SCOPE_FILE")
    assert main() == 2
    assert "invalid approval configuration" in capsys.readouterr().err

    # Restore scope; refuses bearer token env or *_FILE
    _base_cli_env(tmp_path, monkeypatch, with_scope=True)
    monkeypatch.setenv("UNIFI_MCP_ISOLATED_APPROVAL", "1")
    monkeypatch.setenv("UNIFI_MCP_READ_TOKEN", "synthetic-secret-" + "x" * 24)
    assert main() == 2
    err = capsys.readouterr().err
    assert "invalid approval configuration" in err
    assert "synthetic-secret-" not in err

    monkeypatch.delenv("UNIFI_MCP_READ_TOKEN")
    tok_file = tmp_path / "req.tok"
    tok_file.write_text("synthetic-request-" + "y" * 24)
    monkeypatch.setenv("UNIFI_MCP_REQUEST_TOKEN_FILE", str(tok_file))
    assert main() == 2
    assert "invalid approval configuration" in capsys.readouterr().err
    monkeypatch.delenv("UNIFI_MCP_REQUEST_TOKEN_FILE")

    # Refuses non-loopback without explicit unauthenticated opt-in
    monkeypatch.setenv("UNIFI_MCP_HOST", "0.0.0.0")
    assert main() == 2
    assert "invalid approval configuration" in capsys.readouterr().err

    # Refuses invalid transport, ports, and boolean typo
    monkeypatch.setenv("UNIFI_MCP_ALLOW_UNAUTHENTICATED", "1")
    monkeypatch.setenv("UNIFI_MCP_TRANSPORT", "http2")
    assert main() == 2
    assert "invalid approval configuration" in capsys.readouterr().err

    monkeypatch.setenv("UNIFI_MCP_TRANSPORT", "streamable-http")
    for bad_port in ("abc", "0", "70000", "1_000"):
        monkeypatch.setenv("UNIFI_MCP_PORT", bad_port)
        assert main() == 2
        assert "invalid approval configuration" in capsys.readouterr().err

    monkeypatch.setenv("UNIFI_MCP_PORT", "8958")
    monkeypatch.setenv("UNIFI_MCP_ALLOW_UNAUTHENTICATED", "ture")
    assert main() == 2
    assert "invalid approval configuration" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("transport", "host", "allow_unauth", "expected"),
    [
        (
            "streamable-http",
            "0.0.0.0",
            True,
            {
                "transport": "streamable-http",
                "host": "0.0.0.0",
                "port": 8958,
                "stateless_http": True,
            },
        ),
        (
            "sse",
            "127.0.0.1",
            False,
            {"transport": "sse", "host": "127.0.0.1", "port": 8958},
        ),
        ("stdio", "127.0.0.1", False, {}),
    ],
)
def test_isolated_approval_cli_transports(
    tmp_path, monkeypatch, transport, host, allow_unauth, expected
) -> None:
    _base_cli_env(tmp_path, monkeypatch, with_scope=True)
    monkeypatch.setenv("UNIFI_MCP_ISOLATED_APPROVAL", "1")
    monkeypatch.setenv("UNIFI_MCP_TRANSPORT", transport)
    monkeypatch.setenv("UNIFI_MCP_HOST", host)
    monkeypatch.setenv("UNIFI_MCP_PORT", "8958")
    if allow_unauth:
        monkeypatch.setenv("UNIFI_MCP_ALLOW_UNAUTHENTICATED", "1")
    monkeypatch.setattr(
        "unifi_agent_mcp.server.BrokerClient.from_env",
        lambda: SyntheticBroker(),
    )
    captured: list[tuple[FastMCP, dict]] = []

    def fake_run(self, **kwargs):
        captured.append((self, kwargs))

    monkeypatch.setattr(FastMCP, "run", fake_run)
    assert main() == 0
    assert len(captured) == 1
    srv, run_kwargs = captured[0]
    assert srv.auth is None
    assert run_kwargs == expected
    if transport == "sse":
        assert "stateless_http" not in run_kwargs
    assert asyncio.run(list_names(srv)) == INSPECTION_TOOLS | APPROVAL_TOOLS


def test_authenticated_approval_and_readonly_http_guards(
    tmp_path, monkeypatch, capsys
) -> None:
    _base_cli_env(tmp_path, monkeypatch, with_scope=True)
    read_file = tmp_path / "read.tok"
    req_file = tmp_path / "req.tok"
    read_file.write_text("r" * 32 + "\n")
    req_file.write_text("q" * 32 + "\n")
    monkeypatch.setenv("UNIFI_MCP_READ_TOKEN_FILE", str(read_file))
    monkeypatch.setenv("UNIFI_MCP_REQUEST_TOKEN_FILE", str(req_file))
    monkeypatch.setattr(
        "unifi_agent_mcp.server.BrokerClient.from_env",
        lambda: SyntheticBroker(),
    )

    # Authenticated approval mode refuses stdio and non-loopback
    monkeypatch.setenv("UNIFI_MCP_TRANSPORT", "stdio")
    assert main() == 2
    assert "invalid approval configuration" in capsys.readouterr().err

    monkeypatch.setenv("UNIFI_MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("UNIFI_MCP_HOST", "0.0.0.0")
    assert main() == 2
    assert "invalid approval configuration" in capsys.readouterr().err

    # Authenticated approval succeeds on loopback with *_FILE tokens
    monkeypatch.setenv("UNIFI_MCP_HOST", "127.0.0.1")
    monkeypatch.setenv("UNIFI_MCP_PORT", "8088")
    captured: list[tuple[FastMCP, dict]] = []
    monkeypatch.setattr(FastMCP, "run", lambda self, **kw: captured.append((self, kw)))
    assert main() == 0
    assert captured[0][0].auth is not None
    assert captured[0][1] == {
        "transport": "streamable-http",
        "host": "127.0.0.1",
        "port": 8088,
        "stateless_http": True,
    }

    # Read-only HTTP mode refuses non-loopback without opt-in, succeeds on loopback
    _base_cli_env(tmp_path, monkeypatch, with_scope=False)
    monkeypatch.setenv("UNIFI_MCP_TRANSPORT", "sse")
    monkeypatch.setenv("UNIFI_MCP_HOST", "0.0.0.0")
    assert main() == 2
    assert "invalid approval configuration" in capsys.readouterr().err

    captured.clear()
    monkeypatch.setenv("UNIFI_MCP_HOST", "127.0.0.1")
    monkeypatch.setenv("UNIFI_MCP_PORT", "8947")
    assert main() == 0
    assert captured[0][1] == {"transport": "sse", "host": "127.0.0.1", "port": 8947}


@pytest.mark.parametrize(
    "var",
    [
        "UNIFI_MCP_READ_TOKEN",
        "UNIFI_MCP_READ_TOKEN_FILE",
        "UNIFI_MCP_REQUEST_TOKEN",
        "UNIFI_MCP_REQUEST_TOKEN_FILE",
    ],
)
@pytest.mark.parametrize("transport", ["stdio", "streamable-http"])
def test_readonly_mode_refuses_bearer_token_env_vars(
    tmp_path, monkeypatch, capsys, var, transport
) -> None:
    _base_cli_env(tmp_path, monkeypatch, with_scope=False)
    monkeypatch.setenv("UNIFI_MCP_TRANSPORT", transport)
    if var.endswith("_FILE"):
        tok_file = tmp_path / "unused.tok"
        tok_file.write_text("synthetic-secret-" + "z" * 24)
        monkeypatch.setenv(var, str(tok_file))
    else:
        monkeypatch.setenv(var, "synthetic-secret-" + "z" * 24)
    assert main() == 2
    err = capsys.readouterr().err
    assert "invalid approval configuration" in err
    assert "synthetic-secret-" not in err


@pytest.mark.parametrize("with_auth", [False, True])
def test_health_route_responds_without_authentication(with_auth: bool) -> None:
    api_client = UniFiNetworkApi(
        api_config("https://controller.example.test/integration", "example-key")
    )
    if with_auth:
        scope = PolicyScope(
            targets=[RuleTarget(site_id=SITE, source_zone=SOURCE, destination_zone=DESTINATION)]
        )
        server = create_server(
            api_client,
            auth=_ConfiguredTokens("a" * 32, "b" * 32),
            approval=(FirewallController(api_client, scope), SyntheticBroker()),  # type: ignore[arg-type]
        )
    else:
        server = create_server(api_client)
    app = server.http_app(path="/mcp", stateless_http=True)

    async def probe() -> tuple[httpx2.Response, httpx2.Response]:
        async with (
            app.router.lifespan_context(app),
            httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=app),
                base_url="http://mcp.example.test",
            ) as client,
        ):
            get_res = await client.get("/health")
            post_res = await client.post("/health")
            return get_res, post_res

    get_res, post_res = asyncio.run(probe())
    assert get_res.status_code == 200
    assert get_res.json() == {"status": "ok", "service": "unifi-agent-mcp"}
    assert post_res.status_code == 405


def test_http_transports_wrap_uvicorn_sd_notify_while_stdio_does_not(
    tmp_path, monkeypatch
) -> None:
    events: list[str] = []

    @contextmanager
    def fake_sd_notify():
        events.append("enter")
        try:
            yield
        finally:
            events.append("exit")

    monkeypatch.setattr("unifi_agent_mcp.server.uvicorn_sd_notify", fake_sd_notify)
    monkeypatch.setattr(FastMCP, "run", lambda self, **kw: events.append(f"run:{kw.get('transport', 'stdio')}"))

    _base_cli_env(tmp_path, monkeypatch, with_scope=False)
    monkeypatch.setenv("UNIFI_MCP_TRANSPORT", "stdio")
    assert main() == 0
    assert events == ["run:stdio"]

    events.clear()
    monkeypatch.setenv("UNIFI_MCP_TRANSPORT", "streamable-http")
    assert main() == 0
    assert events == ["enter", "run:streamable-http", "exit"]

    events.clear()
    monkeypatch.setenv("UNIFI_MCP_TRANSPORT", "sse")
    assert main() == 0
    assert events == ["enter", "run:sse", "exit"]

