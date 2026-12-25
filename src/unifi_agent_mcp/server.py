"""The portable UniFi Network MCP entry point."""

from __future__ import annotations

import functools
import hashlib
import hmac
import os
import sys
from collections.abc import Callable
from importlib.metadata import version
from pathlib import Path
from typing import Any, Literal, cast
from uuid import UUID

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AccessToken, AuthProvider, TokenVerifier, require_scopes
from starlette.requests import Request
from starlette.responses import JSONResponse

from ._runtime import (
    parse_arguments,
    parse_bool_env,
    parse_int_env,
    read_secret_env,
    uvicorn_sd_notify,
)
from .broker import BrokerClient
from .firewall import (
    CreateRule,
    EditRule,
    FirewallController,
    PolicyScope,
    Proposal,
    Reason,
    RuleOrder,
)
from .network_api import (
    REQUEST_TIMEOUT_SECONDS,
    UniFiApiError,
    UniFiNetworkApi,
    api_config,
    build_active_clients,
    build_config_map,
    build_endpoint_trace,
    build_firewall_policies,
)
from .traffic_lists import TrafficListBody


def register_inspection_tools(mcp: FastMCP, api: UniFiNetworkApi) -> None:
    """Add the portable inspection tools to a server."""

    def inspect_controller(
        build: Callable[..., dict[str, Any]], *args: Any
    ) -> dict[str, Any]:
        try:
            return build(api, *args)
        except UniFiApiError as error:
            raise ToolError(str(error)) from None

    @mcp.tool
    def unifi_config_map() -> dict[str, Any]:
        """Map UniFi sites, networks, zones, devices, uplinks, and port state."""
        return inspect_controller(build_config_map)

    @mcp.tool
    def unifi_active_clients(
        query: str | None = None,
        network_id: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        """List active clients with attachment and network information."""
        return inspect_controller(
            build_active_clients, query, network_id, offset, limit
        )

    @mcp.tool
    def unifi_firewall_policies(
        enabled: bool | None = None,
        source_zone_id: str | None = None,
        destination_zone_id: str | None = None,
    ) -> dict[str, Any]:
        """List firewall policies, zones, ordering, and resolved selectors."""
        return inspect_controller(
            build_firewall_policies, enabled, source_zone_id, destination_zone_id
        )

    @mcp.tool
    def unifi_trace_endpoint(identifier: str) -> dict[str, Any]:
        """Trace active endpoints across devices, networks, and firewall policies."""
        return inspect_controller(build_endpoint_trace, identifier)


_FIREWALL_SCOPE = "unifi:firewall-request"


class _ConfiguredTokens(TokenVerifier):
    def __init__(self, read_token: str, request_token: str) -> None:
        super().__init__()
        if min(len(read_token), len(request_token)) < 32 or read_token == request_token:
            raise ValueError(
                "independent inspection and request credentials are required"
            )
        self._tokens = (
            (hashlib.sha256(read_token.encode()).digest(), "inspection", []),
            (
                hashlib.sha256(request_token.encode()).digest(),
                "approval-requester",
                [_FIREWALL_SCOPE],
            ),
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        digest = hashlib.sha256(token.encode()).digest()
        result = None
        for expected, client, scopes in self._tokens:
            if hmac.compare_digest(expected, digest):
                result = AccessToken(token=token, client_id=client, scopes=scopes)
        return result


def register_firewall_tools(
    mcp: FastMCP,
    controller: FirewallController,
    broker: BrokerClient,
    *,
    isolated_endpoint: bool = False,
) -> None:
    """Add the approval tools to a server.

    By default the server needs an MCP auth provider and each tool requires the
    firewall request scope. With `isolated_endpoint`, the tools go on a server
    that has no auth provider and carry no scope check: the deployer's
    transport or network admission must restrict that endpoint to approved
    requesters. An auth provider on the same server is refused, because it
    would let inspection-only tokens reach the unscoped tools.
    """
    if isolated_endpoint:
        if mcp.auth is not None:
            raise ValueError(
                "an isolated approval endpoint must not share an MCP auth provider"
            )
        tool = mcp.tool
    else:
        if mcp.auth is None:
            raise ValueError("firewall requests require an authenticated MCP")
        tool = functools.partial(mcp.tool, auth=require_scopes(_FIREWALL_SCOPE))

    def broker_call(
        operation: Callable[..., dict[str, Any]], *args: Any
    ) -> dict[str, Any]:
        try:
            return operation(*args)
        except UniFiApiError as error:
            raise ToolError(str(error)) from None
        except ValueError:
            raise ToolError(
                "UNIFI_RULE_UNSUPPORTED: the policy or request is outside the supported rule profile"
            ) from None

    def submit_preview(preview: Callable[..., Proposal], *args: Any) -> dict[str, Any]:
        return broker.submit(preview(*args))

    @tool
    def unifi_firewall_create_request(
        site_id: UUID, rule: CreateRule, reason: Reason
    ) -> dict[str, Any]:
        """Ask the operator to approve creation of a disabled firewall rule."""
        return broker_call(
            submit_preview, controller.create_preview, site_id, rule, reason
        )

    @tool
    def unifi_firewall_update_request(
        site_id: UUID, policy_id: UUID, edit: EditRule, reason: Reason
    ) -> dict[str, Any]:
        """Ask for approval to edit an admitted user-defined firewall rule."""
        return broker_call(
            submit_preview, controller.change_preview, site_id, policy_id, reason, edit
        )

    @tool
    def unifi_firewall_delete_request(
        site_id: UUID, policy_id: UUID, reason: Reason
    ) -> dict[str, Any]:
        """Ask for approval to remove an admitted user-defined firewall rule."""
        return broker_call(
            submit_preview, controller.change_preview, site_id, policy_id, reason, None
        )

    @tool
    def unifi_firewall_reorder_request(
        site_id: UUID,
        source_zone: UUID,
        destination_zone: UUID,
        order: RuleOrder,
        reason: Reason,
    ) -> dict[str, Any]:
        """Ask for approval to set the order of the user-defined rules of a zone pair.

        `order` lists every current user-defined policy of the zone pair in its
        new position, before and after the system-defined policies.
        """
        return broker_call(
            submit_preview,
            controller.reorder_preview,
            site_id,
            source_zone,
            destination_zone,
            order,
            reason,
        )

    @tool
    def unifi_traffic_list_create_request(
        site_id: UUID, traffic_list: TrafficListBody, reason: Reason
    ) -> dict[str, Any]:
        """Ask for approval to create a traffic matching list."""
        return broker_call(
            submit_preview,
            controller.list_create_preview,
            site_id,
            traffic_list,
            reason,
        )

    @tool
    def unifi_traffic_list_update_request(
        site_id: UUID, list_id: UUID, traffic_list: TrafficListBody, reason: Reason
    ) -> dict[str, Any]:
        """Ask for approval to replace the name and items of a traffic matching list.

        The request is refused when a policy outside the approved scope uses the list.
        """
        return broker_call(
            submit_preview,
            controller.list_update_preview,
            site_id,
            list_id,
            traffic_list,
            reason,
        )

    @tool
    def unifi_traffic_list_delete_request(
        site_id: UUID, list_id: UUID, reason: Reason
    ) -> dict[str, Any]:
        """Ask for approval to delete a traffic matching list that no policy uses."""
        return broker_call(
            submit_preview, controller.list_delete_preview, site_id, list_id, reason
        )

    @tool
    def unifi_firewall_request_status(request_id: UUID) -> dict[str, Any]:
        """Read the broker approval and verified execution outcome."""
        return broker_call(broker.status, request_id)


def create_server(
    api: UniFiNetworkApi,
    *,
    auth: AuthProvider | None = None,
    approval: tuple[FirewallController, BrokerClient] | None = None,
    isolated_approval: bool = False,
) -> FastMCP:
    """Build the read-only-by-default MCP.

    `isolated_approval` registers the approval tools without an auth provider,
    for a dedicated endpoint whose transport or network admission already
    restricts it to approved requesters. It requires `approval` and no `auth`.
    """
    if isolated_approval and approval is None:
        raise ValueError("an isolated approval endpoint requires approval")
    mcp = FastMCP(
        "unifi-agent-mcp",
        version=version("unifi-agent-mcp"),
        auth=auth,
        instructions="Inspect UniFi Network and, when configured, request approval for firewall policy, policy ordering, and traffic matching list changes.",
    )

    @mcp.custom_route("/health", methods=["GET"])
    async def _health(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "unifi-agent-mcp"})

    register_inspection_tools(mcp, api)
    if approval is not None:
        register_firewall_tools(mcp, *approval, isolated_endpoint=isolated_approval)
    return mcp


_TRANSPORTS = ("stdio", "http", "sse", "streamable-http")
_HTTP_TRANSPORTS = ("http", "sse", "streamable-http")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_BEARER_TOKEN_ENV_VARS = (
    "UNIFI_MCP_READ_TOKEN",
    "UNIFI_MCP_READ_TOKEN_FILE",
    "UNIFI_MCP_REQUEST_TOKEN",
    "UNIFI_MCP_REQUEST_TOKEN_FILE",
)


def _resolve_runtime(scope_path: str) -> tuple[bool, str, str, int]:
    isolated = parse_bool_env("UNIFI_MCP_ISOLATED_APPROVAL", default=False)
    allow_unauth = parse_bool_env("UNIFI_MCP_ALLOW_UNAUTHENTICATED", default=False)
    host = os.environ.get("UNIFI_MCP_HOST", "").strip() or "127.0.0.1"
    port = parse_int_env("UNIFI_MCP_PORT", default=8080, minimum=1, maximum=65535)
    assert port is not None

    if not scope_path:
        if isolated:
            raise ValueError("isolated approval requires UNIFI_FIREWALL_SCOPE_FILE")
        if any(os.environ.get(name, "").strip() for name in _BEARER_TOKEN_ENV_VARS):
            raise ValueError("read-only mode does not accept MCP bearer tokens")
        transport = os.environ.get("UNIFI_MCP_TRANSPORT", "stdio").strip() or "stdio"
        if transport not in _TRANSPORTS:
            raise ValueError("invalid transport")
        if transport != "stdio" and host not in _LOOPBACK_HOSTS and not allow_unauth:
            raise ValueError("non-loopback bind requires explicit unauthenticated opt-in")
        return False, transport, host, port

    if isolated:
        if any(os.environ.get(name, "").strip() for name in _BEARER_TOKEN_ENV_VARS):
            raise ValueError("isolated approval must not configure MCP bearer tokens")
        transport = (
            os.environ.get("UNIFI_MCP_TRANSPORT", "streamable-http").strip()
            or "streamable-http"
        )
        if transport not in _TRANSPORTS:
            raise ValueError("invalid transport")
        if host not in _LOOPBACK_HOSTS and transport != "stdio" and not allow_unauth:
            raise ValueError(
                "non-loopback isolated endpoint requires explicit unauthenticated opt-in"
            )
        return True, transport, host, port

    transport = (
        os.environ.get("UNIFI_MCP_TRANSPORT", "streamable-http").strip()
        or "streamable-http"
    )
    if transport not in _HTTP_TRANSPORTS:
        raise ValueError("authenticated approval mode requires an HTTP transport")
    if host not in _LOOPBACK_HOSTS:
        raise ValueError("bearer-token mode must bind loopback behind a TLS frontend")
    return False, transport, host, port


def main() -> int:
    """Serve inspection or approval mode over stdio or HTTP."""
    parse_arguments(
        "unifi-agent-mcp", "MCP server for UniFi Network inspection and firewall requests."
    )
    try:
        scope_path = os.environ.get("UNIFI_FIREWALL_SCOPE_FILE", "").strip()
        isolated, transport, host, port = _resolve_runtime(scope_path)
        certificate_path = os.environ.get("UNIFI_NETWORK_PINNED_CERT_FILE", "")
        certificate = (
            Path(certificate_path).read_text(encoding="utf-8")
            if certificate_path
            else ""
        )
        if certificate_path and not certificate.strip():
            raise UniFiApiError(
                "UNIFI_TLS_FAILED", "controller certificate file is empty"
            )
        config = api_config(
            os.environ.get("UNIFI_NETWORK_URL", ""),
            read_secret_env("UNIFI_NETWORK_API_KEY"),
            certificate,
            timeout_seconds=os.environ.get(
                "UNIFI_NETWORK_TIMEOUT_SECONDS", str(REQUEST_TIMEOUT_SECONDS)
            ),
        )
        api = UniFiNetworkApi(config)
        if scope_path:
            scope = PolicyScope.model_validate_json(Path(scope_path).read_bytes())
            auth = (
                None
                if isolated
                else _ConfiguredTokens(
                    read_secret_env("UNIFI_MCP_READ_TOKEN"),
                    read_secret_env("UNIFI_MCP_REQUEST_TOKEN"),
                )
            )
            controller = FirewallController(api, scope)
            broker = BrokerClient.from_env()
            mcp = create_server(
                api,
                auth=auth,
                approval=(controller, broker),
                isolated_approval=isolated,
            )
        else:
            mcp = create_server(api)
    except (OSError, UnicodeError):
        print(
            "UNIFI_MCP_CONFIG: configured file is unreadable",
            file=sys.stderr,
        )
        return 2
    except UniFiApiError as error:
        print(error, file=sys.stderr)
        return 2
    except ValueError:
        print("UNIFI_MCP_CONFIG: invalid approval configuration", file=sys.stderr)
        return 2
    if transport == "stdio":
        mcp.run()
    else:
        with uvicorn_sd_notify():
            if transport == "sse":
                mcp.run(transport="sse", host=host, port=port)
            else:
                mcp.run(
                    transport=cast(Literal["http", "streamable-http"], transport),
                    host=host,
                    port=port,
                    stateless_http=True,
                )
    return 0
