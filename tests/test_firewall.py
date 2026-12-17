from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import http.client
import ipaddress
import json
import time
from uuid import UUID

import httpx2
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError
from pydantic import ValidationError

from unifi_agent_mcp.broker import BrokerClient
from unifi_agent_mcp.executor import execute, reconcile, verify_claim
from unifi_agent_mcp.firewall import (
    CreateRule,
    EditRule,
    FirewallController,
    PolicyProposal,
    PolicyScope,
    RuleTarget,
)
from unifi_agent_mcp.network_api import UniFiApiError, UniFiNetworkApi, api_config
from unifi_agent_mcp.policy_schema import canonical as canonical_body
from unifi_agent_mcp.server import _ConfiguredTokens, create_server

SITE = UUID("a1000000-0000-4000-8000-000000000001")
SOURCE = UUID("a1000000-0000-4000-8000-000000000002")
DESTINATION = UUID("a1000000-0000-4000-8000-000000000003")
POLICY = UUID("a1000000-0000-4000-8000-000000000004")
OTHER = UUID("a1000000-0000-4000-8000-000000000005")
REQUEST = UUID("a1000000-0000-4000-8000-000000000006")
ADDRESS_LIST = UUID("a1000000-0000-4000-8000-000000000007")
PORT_LIST = UUID("a1000000-0000-4000-8000-000000000008")
NETWORK_A = UUID("a1000000-0000-4000-8000-000000000009")
NETWORK_B = UUID("a1000000-0000-4000-8000-00000000000a")
VPN_SERVER_A = UUID("a1000000-0000-4000-8000-00000000000b")
VPN_SERVER_B = UUID("a1000000-0000-4000-8000-00000000000c")


class FakeController:
    def __init__(self):
        self.policy = None
        self.calls = []
        self.extra_ordered = []
        self.drop_response = False
        self.lists = {}
        self.list_reads = []
        self.list_failure = None
        self.rewrite = None

    def get(self, path, query=None):
        if path.endswith("/ordering"):
            assert query["sourceFirewallZoneId"] == str(SOURCE)
            assert query["destinationFirewallZoneId"] == str(DESTINATION)
            rules = [str(POLICY)] if self.policy else []
            return {
                "orderedFirewallPolicyIds": {
                    "beforeSystemDefined": [],
                    "afterSystemDefined": rules + self.extra_ordered,
                }
            }
        if "/traffic-matching-lists/" in path:
            self.list_reads.append(path)
            if self.list_failure is not None:
                raise self.list_failure
            found = self.lists.get(path.rsplit("/", 1)[1])
            if found is None:
                raise UniFiApiError("UNIFI_API_UNSUPPORTED", "list is absent")
            return found.copy()
        if self.policy is None:
            raise UniFiApiError("UNIFI_API_UNSUPPORTED", "rule is absent")
        return self.policy.copy()

    def _request(self, method, path, *, body):
        self.calls.append((method, path, body))
        if method == "DELETE":
            self.policy = None
        else:
            self.policy = {
                **body,
                "id": str(POLICY),
                "index": 10000,
                "metadata": {"origin": "USER_DEFINED"},
            }
            if self.rewrite is not None:
                self.policy = self.rewrite(copy.deepcopy(self.policy))
        if self.drop_response:
            raise UniFiApiError("UNIFI_UPSTREAM_UNAVAILABLE", "response lost")
        return self.policy or {}


def fixture():
    api = FakeController()
    scope = PolicyScope(
        targets=[
            RuleTarget(site_id=SITE, source_zone=SOURCE, destination_zone=DESTINATION)
        ]
    )
    return FirewallController(api, scope), api


def new_rule(**fields):
    return CreateRule(
        **{
            "name": "Example rule",
            "action": {"type": "ALLOW", "allowReturnTraffic": True},
            "source": {"zoneId": SOURCE},
            "destination": {"zoneId": DESTINATION},
            "ipProtocolScope": {"ipVersion": "IPV4"},
            "loggingEnabled": False,
        }
        | fields
    )


def approved(controller, change):
    return execute(controller, change, int(time.time()) + 90)


def test_create_edit_delete_use_the_expected_methods_and_readback():
    controller, api = fixture()
    create = controller.create_preview(SITE, new_rule(), "Create a rule")
    assert create.after["enabled"] is False
    assert api.calls == []
    assert approved(controller, create)["state"] == "succeeded"
    api.policy["ipsecFilter"] = "MATCH_ENCRYPTED"
    update = controller.change_preview(
        SITE, POLICY, "Edit a rule", EditRule(name="Edited example")
    )
    assert update.after["ipsecFilter"] == "MATCH_ENCRYPTED"
    assert approved(controller, update)["state"] == "succeeded"
    delete = controller.change_preview(SITE, POLICY, "Delete the rule", None)
    assert approved(controller, delete)["state"] == "succeeded"
    assert [request[0] for request in api.calls] == ["POST", "PUT", "DELETE"]
    assert api.calls[0][1] == f"/v1/sites/{SITE}/firewall/policies"
    assert [call[1] for call in api.calls[1:]] == [
        f"/v1/sites/{SITE}/firewall/policies/{POLICY}"
    ] * 2


def test_refuses_stale_order_unknown_fields_and_protected_targets():
    controller, api = fixture()
    create = controller.create_preview(SITE, new_rule(), "A test change")
    api.extra_ordered.append(str(OTHER))
    assert approved(controller, create)["code"] == "UNIFI_POLICY_CHANGED"
    assert api.calls == []
    api.extra_ordered.clear()
    assert approved(controller, create)["state"] == "succeeded"
    api.policy["newControllerField"] = "preserve"
    with pytest.raises(UniFiApiError, match="UNIFI_RULE_UNSUPPORTED"):
        controller.change_preview(
            SITE, POLICY, "Edit unsupported rule", EditRule(enabled=True)
        )
    api.policy["metadata"]["origin"] = "SYSTEM_DEFINED"
    with pytest.raises(UniFiApiError, match="UNIFI_TARGET_REFUSED"):
        controller.change_preview(SITE, POLICY, "Try a protected rule", None)
    assert len(api.calls) == 1


def test_fresh_read_detects_stale_rule_before_a_write():
    controller, api = fixture()
    assert (
        approved(controller, controller.create_preview(SITE, new_rule(), "Create"))[
            "state"
        ]
        == "succeeded"
    )
    update = controller.change_preview(SITE, POLICY, "Edit", EditRule(enabled=True))
    api.policy["name"] = "Concurrent UI edit"
    assert approved(controller, update)["code"] == "UNIFI_POLICY_CHANGED"
    assert len(api.calls) == 1


def test_lost_response_uses_read_back_once():
    controller, api = fixture()
    assert (
        approved(controller, controller.create_preview(SITE, new_rule(), "Create"))[
            "state"
        ]
        == "succeeded"
    )
    update = controller.change_preview(SITE, POLICY, "Edit", EditRule(enabled=True))
    api.drop_response = True
    assert approved(controller, update)["state"] == "succeeded"
    assert len(api.calls) == 2
    assert (
        approved(controller, controller.change_preview(SITE, POLICY, "Delete", None))[
            "state"
        ]
        == "succeeded"
    )
    assert len(api.calls) == 3


def test_approval_binds_executor_request_id_and_proposal(monkeypatch):
    controller, _ = fixture()
    proposal = controller.create_preview(SITE, new_rule(), "Prepare").model_dump(
        mode="json"
    )
    private_key = Ed25519PrivateKey.generate()
    now = int(time.time())
    grant = {
        "schema": "unifi-firewall-approval.v1",
        "executor": "synthetic-executor",
        "request_id": str(REQUEST),
        "issued_at": now,
        "expires_at": now + 30,
        "proposal_digest": hashlib.sha256(canonical(proposal)).hexdigest(),
    }
    signature = (
        base64.urlsafe_b64encode(private_key.sign(canonical(grant)))
        .rstrip(b"=")
        .decode()
    )
    response = {"grant": grant, "signature": signature, "proposal": proposal}
    key = private_key.public_key()
    assert (
        verify_claim(response, REQUEST, "synthetic-executor", key)[0].operation
        == "create"
    )
    with pytest.raises(UniFiApiError, match="UNIFI_GRANT_REFUSED"):
        verify_claim(response, OTHER, "synthetic-executor", key)
    with pytest.raises(UniFiApiError, match="UNIFI_GRANT_REFUSED"):
        verify_claim(response, REQUEST, "another-executor", key)
    with monkeypatch.context() as expired:
        expired.setattr("unifi_agent_mcp.executor.time.time", lambda: now + 30)
        with pytest.raises(UniFiApiError, match="UNIFI_GRANT_REFUSED"):
            verify_claim(response, REQUEST, "synthetic-executor", key)
    proposal["reason"] = "Altered after approval"
    with pytest.raises(UniFiApiError, match="UNIFI_GRANT_REFUSED"):
        verify_claim(response, REQUEST, "synthetic-executor", key)


def canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=True, separators=(",", ":"), sort_keys=True
    ).encode()


def test_only_the_privileged_token_has_the_request_scope():
    verifier = _ConfiguredTokens("a" * 32, "b" * 32)
    assert asyncio.run(verifier.verify_token("a" * 32)).scopes == []
    assert asyncio.run(verifier.verify_token("b" * 32)).scopes == [
        "unifi:firewall-request"
    ]
    assert asyncio.run(verifier.verify_token("c" * 32)) is None
    with pytest.raises(ValueError, match="independent"):
        _ConfiguredTokens("a" * 32, "a" * 32)


def test_firewall_tools_require_an_auth_provider():
    api = UniFiNetworkApi(
        api_config("https://controller.example.test/integration", "example-token")
    )
    controller, _ = fixture()
    with pytest.raises(ValueError, match="authenticated MCP"):
        create_server(api, approval=(controller, None))


def test_interrupted_claim_reconciliation_never_calls_a_write():
    controller, api = fixture()
    assert (
        approved(controller, controller.create_preview(SITE, new_rule(), "Create"))[
            "state"
        ]
        == "succeeded"
    )
    edit = controller.change_preview(SITE, POLICY, "Rename", EditRule(name="After"))
    assert reconcile(controller, edit)["state"] == "uncertain"
    api.policy["name"] = "After"
    assert reconcile(controller, edit)["state"] == "succeeded"
    api.policy["ipsecFilter"] = "MATCH_ENCRYPTED"
    assert reconcile(controller, edit)["state"] == "uncertain"
    assert len(api.calls) == 1


@pytest.mark.parametrize("failure", [ConnectionRefusedError, TimeoutError])
def test_broker_outages_refuse_requests_without_a_controller_write(failure):
    class OfflineBroker:
        def open(self, request, *, timeout):
            assert request.method == "POST"
            assert timeout == 10
            raise failure("synthetic broker offline")

    controller, api = fixture()
    broker = BrokerClient("https://broker.example.test", OfflineBroker())
    preview = controller.create_preview(SITE, new_rule(), "Prepare")
    with pytest.raises(UniFiApiError, match="UNIFI_BROKER_UNAVAILABLE"):
        broker.submit(preview)
    assert api.calls == []


@pytest.mark.parametrize(
    "failure",
    [
        http.client.RemoteDisconnected(),
        ConnectionResetError(),
        http.client.IncompleteRead(b"{}"),
    ],
)
def test_applied_edit_is_read_back_after_a_transport_failure(failure, monkeypatch):
    controller, api = fixture()
    create = controller.create_preview(SITE, new_rule(), "Create")
    assert approved(controller, create)["state"] == "succeeded"
    edit = controller.change_preview(SITE, POLICY, "Edit", EditRule(enabled=True))
    apply_change = api._request

    class LostResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def read(self, bound):
            raise failure

    class ApplyThenDisconnect:
        def open(self, request, *, timeout):
            assert request.method == "PUT"
            apply_change(
                request.method,
                request.selector,
                body=json.loads(request.data),
            )
            return LostResponse()

    transport = UniFiNetworkApi(
        api_config("https://controller.example.test/integration", "synthetic-key"),
        opener=ApplyThenDisconnect(),
    )
    monkeypatch.setattr(api, "_request", transport._request)
    assert approved(controller, edit)["state"] == "succeeded"
    assert [request[0] for request in api.calls] == ["POST", "PUT"]


def test_authenticated_inspection_cannot_discover_or_submit_firewall_requests():
    controller, api = fixture()
    proposals = []

    class SyntheticBroker:
        def submit(self, proposal):
            proposals.append(proposal)
            return {"status": "pending"}

        def status(self, request_id):
            raise AssertionError("unexpected status call")

    read_token, request_token = "a" * 32, "b" * 32
    mcp = create_server(
        api,
        auth=_ConfiguredTokens(read_token, request_token),
        approval=(controller, SyntheticBroker()),
    )
    app = mcp.http_app(path="/mcp", stateless_http=True)

    def local_transport(**kwargs):
        return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), **kwargs)

    def client(token):
        return Client(
            StreamableHttpTransport(
                "http://mcp.example.test/mcp",
                headers={"Authorization": f"Bearer {token}"},
                httpx_client_factory=local_transport,
            )
        )

    tool_name = "unifi_firewall_create_request"
    parameters = {
        "site_id": str(SITE),
        "rule": new_rule().model_dump(mode="json"),
        "reason": "Test scoped credentials",
    }

    async def verify_scope():
        async with app.router.lifespan_context(app):
            async with client(read_token) as reader:
                assert len(await reader.list_tools()) == 4
                with pytest.raises(ToolError):
                    await reader.call_tool(tool_name, parameters)
                assert proposals == []
            async with client(request_token) as requester:
                assert tool_name in {tool.name for tool in await requester.list_tools()}
                await requester.call_tool(tool_name, parameters)

    asyncio.run(verify_scope())
    assert len(proposals) == 1
    assert api.calls == []


# --- Full policy selectors --------------------------------------------------

POLICIES = f"/v1/sites/{SITE}/firewall/policies"
UNORDERED_KEYS = {
    "items",
    "connectionStateFilter",
    "networkIds",
    "macAddresses",
    "vpnServerIds",
    "repeatOnDays",
}


def traffic_list(list_id, list_type):
    return {
        "id": str(list_id),
        "name": "Synthetic list",
        "type": list_type,
        "items": [],
    }


def list_path(list_id):
    return f"/v1/sites/{SITE}/traffic-matching-lists/{list_id}"


def referencing(kind, list_id, *, opposite=False):
    """A traffic selector that names a traffic matching list."""
    if kind == "port":
        return {
            "type": "PORT",
            "portFilter": {
                "type": "TRAFFIC_MATCHING_LIST",
                "matchOpposite": opposite,
                "trafficMatchingListId": str(list_id),
            },
        }
    return {
        "type": "IP_ADDRESS",
        "ipAddressFilter": {
            "type": "TRAFFIC_MATCHING_LIST",
            "matchOpposite": opposite,
            "trafficMatchingListId": str(list_id),
        },
    }


def on_destination(traffic_filter):
    return {"zoneId": str(DESTINATION), "trafficFilter": traffic_filter}


def on_source(traffic_filter):
    return {"zoneId": str(SOURCE), "trafficFilter": traffic_filter}


def address_items(*items):
    return {
        "type": "IP_ADDRESS",
        "ipAddressFilter": {
            "type": "IP_ADDRESSES",
            "matchOpposite": False,
            "items": list(items),
        },
    }


def port_items(*items):
    return {
        "type": "PORT",
        "portFilter": {"type": "PORTS", "matchOpposite": False, "items": list(items)},
    }


ADDRESS = {"type": "IP_ADDRESS", "value": "192.0.2.10"}
SUBNET = {"type": "SUBNET", "value": "198.51.100.0/24"}
RANGE = {"type": "IP_ADDRESS_RANGE", "start": "203.0.113.10", "stop": "203.0.113.20"}
HTTPS = {"type": "PORT_NUMBER", "value": 443}
HIGH_PORTS = {"type": "PORT_NUMBER_RANGE", "start": 8000, "stop": 8080}
NETWORKS = {
    "type": "NETWORK",
    "networkFilter": {
        "networkIds": [str(NETWORK_A), str(NETWORK_B)],
        "matchOpposite": True,
    },
}
VPN_SERVERS = {
    "type": "VPN_SERVER",
    "vpnServerFilter": {
        "vpnServerIds": [str(VPN_SERVER_A), str(VPN_SERVER_B)],
        "matchOpposite": False,
    },
}
MAC_ADDRESSES = {
    "type": "MAC_ADDRESS",
    "macAddressFilter": {"macAddresses": ["00:00:5e:00:53:01", "00:00:5e:00:53:0a"]},
}
DOMAIN = {"type": "DOMAIN", "domainFilter": {"type": "DOMAINS", "domains": ["a.test"]}}
EVERY_DAY = {
    "mode": "EVERY_DAY",
    "timeFilter": {"startTime": "22:00", "stopTime": "06:00"},
}
PROTOCOL_47 = {"type": "PROTOCOL_NUMBER", "protocolNumber": 47, "matchOpposite": False}

# Each selector family a rule may use, as the fields of a create request.
FAMILIES = {
    "ip addresses, subnets and ranges": {
        "source": on_source(address_items(ADDRESS, SUBNET, RANGE)),
    },
    "an address list and a port list": {
        "destination": on_destination(
            referencing("ip", ADDRESS_LIST)
            | {
                "portFilter": referencing("port", PORT_LIST, opposite=True)[
                    "portFilter"
                ]
            }
        ),
    },
    "networks with ports": {
        "source": on_source(
            NETWORKS | {"portFilter": port_items(HTTPS, HIGH_PORTS)["portFilter"]}
        ),
    },
    "mac addresses": {"source": on_source(MAC_ADDRESSES)},
    "ports": {"destination": on_destination(port_items(HTTPS, HIGH_PORTS))},
    "vpn servers": {"destination": on_destination(VPN_SERVERS)},
    "ipv6 addresses with a named protocol": {
        "ipProtocolScope": {
            "ipVersion": "IPV6",
            "protocolFilter": {
                "type": "NAMED_PROTOCOL",
                "protocol": {"name": "ICMPV6"},
                "matchOpposite": False,
            },
        },
        "source": on_source(
            address_items(
                {"type": "IP_ADDRESS", "value": "2001:db8::1"},
                {"type": "SUBNET", "value": "2001:db8:1::/48"},
                {
                    "type": "IP_ADDRESS_RANGE",
                    "start": "2001:db8::10",
                    "stop": "2001:db8::20",
                },
            )
        ),
    },
    "both ip families with the tcp and udp preset": {
        "ipProtocolScope": {
            "ipVersion": "IPV4_AND_IPV6",
            "protocolFilter": {"type": "PRESET", "preset": {"name": "TCP_UDP"}},
        },
        "destination": on_destination(
            address_items(ADDRESS, {"type": "IP_ADDRESS", "value": "2001:db8::1"})
        ),
    },
    "a rejecting rule on a custom schedule": {
        "action": {"type": "REJECT"},
        "schedule": {
            "mode": "CUSTOM",
            "repeatOnDays": ["SATURDAY", "SUNDAY"],
            "startDate": "2030-01-01",
            "stopDate": "2030-12-31",
            "timeFilter": {"startTime": "08:00", "stopTime": "17:00"},
        },
    },
    "a protocol number": {
        "ipProtocolScope": {"ipVersion": "IPV4", "protocolFilter": PROTOCOL_47},
    },
    "every optional field": {
        "description": "Synthetic description",
        "reportFlowEnabled": True,
        "connectionStateFilter": ["NEW", "RELATED"],
        "ipsecFilter": "MATCH_ENCRYPTED",
        "schedule": EVERY_DAY,
    },
}

# A rule that sets many fields, so an edit can replace or clear each of them.
FULL = {
    "name": "Full rule",
    "description": "Synthetic description",
    "loggingEnabled": True,
    "reportFlowEnabled": True,
    "action": {"type": "ALLOW", "allowReturnTraffic": False},
    "ipProtocolScope": {
        "ipVersion": "IPV4",
        "protocolFilter": {"type": "PRESET", "preset": {"name": "TCP_UDP"}},
    },
    "connectionStateFilter": ["NEW", "ESTABLISHED"],
    "ipsecFilter": "MATCH_NOT_ENCRYPTED",
    "schedule": {
        "mode": "EVERY_WEEK",
        "repeatOnDays": ["MONDAY", "TUESDAY"],
        "timeFilter": {"startTime": "08:00", "stopTime": "17:00"},
    },
    "source": on_source(address_items(ADDRESS, SUBNET)),
    "destination": on_destination(port_items(HTTPS, HIGH_PORTS)),
}


def existing_rule(controller, **fields):
    """Create FULL (or a variant of it) and return the body the controller stored."""
    create = controller.create_preview(SITE, new_rule(**(FULL | fields)), "Create")
    assert approved(controller, create)["state"] == "succeeded"
    return create.after


def delivered(proposal):
    """The proposal as the executor receives it: through the broker's JSON."""
    return PolicyProposal.model_validate_json(proposal.model_dump_json())


def stored_body(api):
    return {
        key: value
        for key, value in api.policy.items()
        if key not in {"id", "index", "metadata"}
    }


@pytest.mark.parametrize("fields", list(FAMILIES.values()), ids=list(FAMILIES))
def test_create_round_trips_each_selector_family(fields):
    controller, api = fixture()
    api.lists = {
        str(ADDRESS_LIST): traffic_list(ADDRESS_LIST, "IPV4_ADDRESSES"),
        str(PORT_LIST): traffic_list(PORT_LIST, "PORTS"),
    }
    rule = new_rule(**fields)
    create = controller.create_preview(SITE, rule, "Create")
    assert create.after["enabled"] is False
    assert canonical_body(create.after) == create.after
    assert (
        CreateRule.model_validate(rule.model_dump(mode="json")).body() == create.after
    )
    assert api.calls == []
    assert approved(controller, delivered(create))["state"] == "succeeded"
    assert api.calls == [("POST", POLICIES, create.after)]


def test_the_broker_wire_format_keeps_its_fields():
    controller, _ = fixture()
    proposal = controller.create_preview(SITE, new_rule(), "Create")
    assert set(proposal.model_dump(mode="json")) == {
        "operation",
        "target",
        "policy_id",
        "before",
        "after",
        "order",
        "reason",
    }
    assert set(proposal.target.model_dump(mode="json")) == {
        "site_id",
        "source_zone",
        "destination_zone",
    }


def test_a_created_rule_is_always_disabled():
    controller, _ = fixture()
    for enabled in (True, False):
        with pytest.raises(ValidationError, match="enabled"):
            new_rule(enabled=enabled)
    rule = new_rule()
    assert rule.body()["enabled"] is False
    assert controller.create_preview(SITE, rule, "Create").after["enabled"] is False


@pytest.mark.parametrize(
    "zones",
    [(OTHER, DESTINATION), (SOURCE, OTHER), (DESTINATION, SOURCE)],
    ids=["source", "destination", "reversed"],
)
def test_create_outside_the_configured_zone_pairs_is_refused(zones):
    controller, api = fixture()
    rule = new_rule(source={"zoneId": zones[0]}, destination={"zoneId": zones[1]})
    with pytest.raises(UniFiApiError, match="UNIFI_TARGET_REFUSED"):
        controller.create_preview(SITE, rule, "Create")
    with pytest.raises(UniFiApiError, match="UNIFI_TARGET_REFUSED"):
        controller.create_preview(OTHER, new_rule(), "Create")
    assert api.calls == []


def sets(**fields):
    return fields, fields, ()


def clears(*names):
    return {"clear": list(names)}, {}, names


# Each edit, the top-level keys it replaces in the stored body, and those it drops.
EDITS = {
    "set the name": sets(name="Renamed"),
    "set the description": sets(description="Other"),
    "enable the rule": sets(enabled=True),
    "turn logging off": sets(loggingEnabled=False),
    "turn flow reports off": sets(reportFlowEnabled=False),
    "set the action": sets(action={"type": "REJECT"}),
    "set the protocol scope": sets(
        ipProtocolScope={"ipVersion": "IPV4", "protocolFilter": PROTOCOL_47}
    ),
    "set the connection states": sets(connectionStateFilter=["INVALID"]),
    "set the ipsec filter": sets(ipsecFilter="MATCH_ENCRYPTED"),
    "set the schedule": sets(schedule=EVERY_DAY),
    "set the source filter": (
        {"sourceTrafficFilter": NETWORKS},
        {"source": {"zoneId": str(SOURCE), "trafficFilter": NETWORKS}},
        (),
    ),
    "set the destination filter": (
        {"destinationTrafficFilter": VPN_SERVERS},
        {"destination": {"zoneId": str(DESTINATION), "trafficFilter": VPN_SERVERS}},
        (),
    ),
    "clear the description": clears("description"),
    "clear the connection states": clears("connectionStateFilter"),
    "clear the ipsec filter": clears("ipsecFilter"),
    "clear the schedule": clears("schedule"),
    "clear the flow reports": clears("reportFlowEnabled"),
    "clear the source filter": (
        {"clear": ["sourceTrafficFilter"]},
        {"source": {"zoneId": str(SOURCE)}},
        (),
    ),
    "clear the destination filter": (
        {"clear": ["destinationTrafficFilter"]},
        {"destination": {"zoneId": str(DESTINATION)}},
        (),
    ),
    "several changes at once": (
        {
            "action": {"type": "BLOCK"},
            "destinationTrafficFilter": VPN_SERVERS,
            "clear": ["schedule", "sourceTrafficFilter"],
        },
        {
            "action": {"type": "BLOCK"},
            "destination": {"zoneId": str(DESTINATION), "trafficFilter": VPN_SERVERS},
            "source": {"zoneId": str(SOURCE)},
        },
        ("schedule",),
    ),
}


@pytest.mark.parametrize(
    ("edit", "replaced", "removed"), list(EDITS.values()), ids=list(EDITS)
)
def test_update_replaces_and_clears_fields(edit, replaced, removed):
    controller, api = fixture()
    stored = existing_rule(controller)
    expected = {
        key: value for key, value in (stored | replaced).items() if key not in removed
    }
    update = controller.change_preview(SITE, POLICY, "Edit", EditRule(**edit))
    assert update.after == expected
    assert update.before["id"] == str(POLICY)
    assert update.before["metadata"] == {"origin": "USER_DEFINED"}
    assert approved(controller, delivered(update))["state"] == "succeeded"
    assert api.calls[-1] == ("PUT", f"{POLICIES}/{POLICY}", expected)
    assert not set(removed) & set(api.calls[-1][2])


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        ({}, "at least one field"),
        ({"clear": []}, "at least one field"),
        ({"description": "x", "clear": ["description"]}, "both replaced and cleared"),
        ({"sourceTrafficFilter": NETWORKS, "clear": ["sourceTrafficFilter"]}, "both"),
        ({"clear": ["schedule", "schedule"]}, "more than once"),
        ({"clear": ["name"]}, "Input should be"),
        ({"clear": ["enabled"]}, "Input should be"),
        ({"clear": ["action"]}, "Input should be"),
        ({"clear": ["source"]}, "Input should be"),
        ({"zone": str(OTHER)}, "Extra inputs"),
        ({"source": {"zoneId": str(OTHER)}}, "Extra inputs"),
        ({"destination": {"zoneId": str(OTHER)}}, "Extra inputs"),
        ({"enabled": "true"}, "valid boolean"),
        ({"name": "   "}, "at least 1"),
        (
            {
                "ipProtocolScope": {
                    "ipVersion": "IPV4",
                    "protocolFilter": {
                        "type": "NAMED_PROTOCOL",
                        "protocol": {"name": "ICMPV6"},
                        "matchOpposite": False,
                    },
                }
            },
            "not allowed for IPV4",
        ),
        ({"sourceTrafficFilter": DOMAIN}, "DOMAIN"),
        ({"destinationTrafficFilter": MAC_ADDRESSES}, "MAC_ADDRESS"),
        ({"schedule": {"mode": "EVERY_DAY"}}, "timeFilter"),
    ],
)
def test_an_edit_must_be_one_closed_change(edit, message):
    with pytest.raises(ValidationError, match=message):
        EditRule(**edit)


@pytest.mark.parametrize(
    "edit",
    [
        {"enabled": False},
        {"loggingEnabled": False},
        {"reportFlowEnabled": False},
        {"description": ""},
        {"clear": ["description"]},
    ],
)
def test_an_edit_with_a_falsy_value_is_still_a_change(edit):
    assert EditRule(**edit)


MASKED = {"type": "SUBNET", "value": "192.0.2.0/255.255.255.0"}
NO_CHANGE = {
    "the same name": ({}, {"name": "Full rule"}),
    "the same flag": ({}, {"enabled": False}),
    "the same action": (
        {},
        {"action": {"type": "ALLOW", "allowReturnTraffic": False}},
    ),
    "the same states in another order": (
        {},
        {"connectionStateFilter": ["ESTABLISHED", "NEW"]},
    ),
    "the same days in another order": (
        {},
        {
            "schedule": {
                "mode": "EVERY_WEEK",
                "repeatOnDays": ["TUESDAY", "MONDAY"],
                "timeFilter": {"startTime": "08:00", "stopTime": "17:00"},
            }
        },
    ),
    "a subnet written as a netmask": (
        {
            "source": on_source(
                address_items({"type": "SUBNET", "value": "192.0.2.0/24"})
            )
        },
        {"sourceTrafficFilter": address_items(MASKED)},
    ),
    "an ipv6 address written in full": (
        {
            "ipProtocolScope": {"ipVersion": "IPV6"},
            "source": on_source(
                address_items({"type": "IP_ADDRESS", "value": "2001:db8::1"})
            ),
        },
        {
            "sourceTrafficFilter": address_items(
                {"type": "IP_ADDRESS", "value": "2001:0DB8:0:0:0:0:0:1"}
            )
        },
    ),
    "clearing a field that is absent": (
        {"schedule": None},
        {"clear": ["schedule"]},
    ),
}


@pytest.mark.parametrize(
    ("existing", "edit"), list(NO_CHANGE.values()), ids=list(NO_CHANGE)
)
def test_an_edit_that_changes_nothing_is_refused(existing, edit):
    controller, api = fixture()
    existing_rule(controller, **existing)
    with pytest.raises(
        UniFiApiError, match="UNIFI_INPUT_INVALID: the edit does not change the rule"
    ):
        controller.change_preview(SITE, POLICY, "Edit", EditRule(**edit))
    assert len(api.calls) == 1


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        (
            {"ipProtocolScope": {"ipVersion": "IPV6"}},
            "address '192.0.2.10' does not fit IPV6",
        ),
        (
            {
                "destinationTrafficFilter": address_items(
                    {"type": "IP_ADDRESS", "value": "2001:db8::1"}
                )
            },
            "address '2001:db8::1' does not fit IPV4",
        ),
        (
            {
                "sourceTrafficFilter": address_items(
                    {
                        "type": "IP_ADDRESS_RANGE",
                        "start": "2001:db8::1",
                        "stop": "2001:db8::2",
                    }
                )
            },
            "address '2001:db8::1' does not fit IPV4",
        ),
    ],
)
def test_an_edit_that_leaves_an_invalid_rule_is_refused(edit, message):
    controller, api = fixture()
    existing_rule(controller)
    with pytest.raises(UniFiApiError) as refused:
        controller.change_preview(SITE, POLICY, "Edit", EditRule(**edit))
    assert str(refused.value) == (
        f"UNIFI_INPUT_INVALID: the edited rule is invalid: {message}"
    )
    assert len(api.calls) == 1


OUT_OF_PROFILE = {
    "a domain destination": {"destination": on_destination(DOMAIN)},
    "an icmp type filter": {
        "ipProtocolScope": {
            "ipVersion": "IPV4",
            "protocolFilter": {
                "type": "NAMED_PROTOCOL",
                "protocol": {"name": "ICMP", "typenameFilter": "ECHO_REQUEST"},
                "matchOpposite": False,
            },
        }
    },
    "a mac filter on an address selector": {
        "source": on_source(
            address_items(ADDRESS) | {"macAddressFilter": "00:00:5e:00:53:01"}
        )
    },
    "an unknown schedule mode": {"schedule": {"mode": "ALWAYS"}},
    "an unknown action": {"action": {"type": "DROP"}},
    "an oversized selector": {
        "source": on_source(
            {
                "type": "NETWORK",
                "networkFilter": {
                    "networkIds": [str(UUID(int=number)) for number in range(1, 202)],
                    "matchOpposite": False,
                },
            }
        )
    },
}


@pytest.mark.parametrize(
    "construct", list(OUT_OF_PROFILE.values()), ids=list(OUT_OF_PROFILE)
)
def test_an_edit_is_refused_when_the_current_rule_is_outside_the_profile(construct):
    controller, api = fixture()
    existing_rule(controller)
    api.policy.update(construct)
    with pytest.raises(UniFiApiError, match="UNIFI_RULE_UNSUPPORTED"):
        controller.change_preview(SITE, POLICY, "Edit", EditRule(name="Renamed"))
    assert len(api.calls) == 1
    # A removal needs no replacement body, so it stays possible.
    delete = controller.change_preview(SITE, POLICY, "Delete", None)
    assert approved(controller, delete)["state"] == "succeeded"
    assert api.policy is None


def test_an_edit_cannot_repair_a_rule_outside_the_profile():
    controller, api = fixture()
    existing_rule(controller)
    api.policy["destination"] = on_destination(DOMAIN)
    with pytest.raises(UniFiApiError, match="UNIFI_RULE_UNSUPPORTED"):
        controller.change_preview(
            SITE, POLICY, "Edit", EditRule(clear=["destinationTrafficFilter"])
        )
    assert len(api.calls) == 1


LIST_FIT = [
    ("IPV4", "port", "PORTS", True),
    ("IPV4", "port", "IPV4_ADDRESSES", False),
    ("IPV4", "port", "IPV6_ADDRESSES", False),
    ("IPV6", "port", "PORTS", True),
    ("IPV6", "port", "IPV6_ADDRESSES", False),
    ("IPV4_AND_IPV6", "port", "PORTS", True),
    ("IPV4_AND_IPV6", "port", "IPV4_ADDRESSES", False),
    ("IPV4", "ip", "IPV4_ADDRESSES", True),
    ("IPV4", "ip", "IPV6_ADDRESSES", False),
    ("IPV4", "ip", "PORTS", False),
    ("IPV6", "ip", "IPV6_ADDRESSES", True),
    ("IPV6", "ip", "IPV4_ADDRESSES", False),
    ("IPV6", "ip", "PORTS", False),
    ("IPV4_AND_IPV6", "ip", "IPV4_ADDRESSES", True),
    ("IPV4_AND_IPV6", "ip", "IPV6_ADDRESSES", True),
    ("IPV4_AND_IPV6", "ip", "PORTS", False),
]


@pytest.mark.parametrize(("version", "kind", "list_type", "fits"), LIST_FIT)
def test_a_referenced_list_must_fit_its_selector_and_the_ip_version(
    version, kind, list_type, fits
):
    controller, api = fixture()
    api.lists = {str(ADDRESS_LIST): traffic_list(ADDRESS_LIST, list_type)}
    selector = referencing(kind, ADDRESS_LIST)
    scope = {"ipVersion": version}
    create = controller.create_preview
    setup = create(SITE, new_rule(ipProtocolScope=scope), "Create")
    assert approved(controller, setup)["state"] == "succeeded"
    previews = [
        lambda: create(
            SITE,
            new_rule(ipProtocolScope=scope, destination=on_destination(selector)),
            "Create",
        ),
        lambda: controller.change_preview(
            SITE, POLICY, "Edit", EditRule(destinationTrafficFilter=selector)
        ),
    ]
    for preview in previews:
        api.list_reads.clear()
        if fits:
            assert preview().after is not None
        else:
            with pytest.raises(
                UniFiApiError, match="UNIFI_INPUT_INVALID.*does not fit"
            ):
                preview()
        assert api.list_reads == [list_path(ADDRESS_LIST)]


def test_both_lists_of_one_selector_are_checked():
    controller, api = fixture()
    api.lists = {
        str(ADDRESS_LIST): traffic_list(ADDRESS_LIST, "IPV4_ADDRESSES"),
        str(PORT_LIST): traffic_list(PORT_LIST, "IPV4_ADDRESSES"),
    }
    selector = referencing("ip", ADDRESS_LIST) | {
        "portFilter": referencing("port", PORT_LIST)["portFilter"]
    }
    with pytest.raises(UniFiApiError, match="UNIFI_INPUT_INVALID.*port selector"):
        controller.create_preview(
            SITE, new_rule(destination=on_destination(selector)), "Create"
        )
    assert api.list_reads == [list_path(ADDRESS_LIST), list_path(PORT_LIST)]


def test_a_missing_list_is_an_invalid_input():
    controller, _ = fixture()
    selector = referencing("port", PORT_LIST)
    with pytest.raises(UniFiApiError, match="UNIFI_INPUT_INVALID.*does not exist"):
        controller.create_preview(
            SITE, new_rule(destination=on_destination(selector)), "Create"
        )
    setup = controller.create_preview(SITE, new_rule(), "Create")
    assert approved(controller, setup)["state"] == "succeeded"
    with pytest.raises(UniFiApiError, match="UNIFI_INPUT_INVALID.*does not exist"):
        controller.change_preview(
            SITE, POLICY, "Edit", EditRule(destinationTrafficFilter=selector)
        )


def test_a_failed_list_lookup_keeps_its_own_error():
    controller, api = fixture()
    api.list_failure = UniFiApiError("UNIFI_UPSTREAM_UNAVAILABLE", "synthetic outage")
    with pytest.raises(UniFiApiError, match="UNIFI_UPSTREAM_UNAVAILABLE"):
        controller.create_preview(
            SITE,
            new_rule(destination=on_destination(referencing("port", PORT_LIST))),
            "Create",
        )
    assert api.calls == []


def test_a_rule_without_list_references_never_reads_a_list():
    controller, api = fixture()
    existing_rule(controller)
    controller.change_preview(SITE, POLICY, "Edit", EditRule(name="Renamed"))
    assert api.list_reads == []


LIST_DRIFT = {
    "retyped": (
        lambda api: api.lists.update(
            {str(PORT_LIST): traffic_list(PORT_LIST, "IPV4_ADDRESSES")}
        ),
        "UNIFI_INPUT_INVALID",
    ),
    "deleted": (lambda api: api.lists.clear(), "UNIFI_INPUT_INVALID"),
    "unreadable": (
        lambda api: setattr(
            api, "list_failure", UniFiApiError("UNIFI_UPSTREAM_UNAVAILABLE", "outage")
        ),
        "UNIFI_UPSTREAM_UNAVAILABLE",
    ),
}


@pytest.mark.parametrize(
    ("drift", "code"), list(LIST_DRIFT.values()), ids=list(LIST_DRIFT)
)
def test_a_list_that_changed_after_approval_refuses_a_create(drift, code):
    controller, api = fixture()
    api.lists = {str(PORT_LIST): traffic_list(PORT_LIST, "PORTS")}
    create = controller.create_preview(
        SITE,
        new_rule(destination=on_destination(referencing("port", PORT_LIST))),
        "Create",
    )
    drift(api)
    assert approved(controller, delivered(create)) == {
        "state": "refused",
        "code": code,
        "observed_policy_id": None,
    }
    assert api.calls == []


@pytest.mark.parametrize(
    ("drift", "code"), list(LIST_DRIFT.values()), ids=list(LIST_DRIFT)
)
def test_a_list_that_changed_after_approval_refuses_an_update(drift, code):
    controller, api = fixture()
    api.lists = {str(PORT_LIST): traffic_list(PORT_LIST, "PORTS")}
    existing_rule(controller)
    update = controller.change_preview(
        SITE,
        POLICY,
        "Edit",
        EditRule(destinationTrafficFilter=referencing("port", PORT_LIST)),
    )
    drift(api)
    assert approved(controller, delivered(update)) == {
        "state": "refused",
        "code": code,
        "observed_policy_id": None,
    }
    assert [call[0] for call in api.calls] == ["POST"]


def altered(proposal, **fields):
    return proposal.model_copy(update={"after": {**proposal.after, **fields}})


def without_field(proposal, name):
    return proposal.model_copy(
        update={
            "after": {
                key: value for key, value in proposal.after.items() if key != name
            }
        }
    )


CREATE_FORGERIES = {
    "with a policy id": (
        lambda proposal: proposal.model_copy(update={"policy_id": POLICY}),
        "UNIFI_TARGET_REFUSED: invalid create proposal",
    ),
    "with a before body": (
        lambda proposal: proposal.model_copy(update={"before": proposal.after}),
        "UNIFI_TARGET_REFUSED: invalid create proposal",
    ),
    "without a body": (
        lambda proposal: proposal.model_copy(update={"after": None}),
        "UNIFI_TARGET_REFUSED: .*no replacement body",
    ),
    "enabled": (
        lambda proposal: altered(proposal, enabled=True),
        "UNIFI_TARGET_REFUSED: .*start disabled",
    ),
    "with an upper-case zone": (
        lambda proposal: altered(proposal, source={"zoneId": str(SOURCE).upper()}),
        "UNIFI_TARGET_REFUSED: .*not canonical",
    ),
    "with a padded name": (
        lambda proposal: altered(proposal, name="  Padded  "),
        "UNIFI_TARGET_REFUSED: .*not canonical",
    ),
    "in another zone pair": (
        lambda proposal: altered(proposal, source={"zoneId": str(OTHER)}),
        "UNIFI_TARGET_REFUSED: .*leaves its zone pair",
    ),
    "with an unknown field": (
        lambda proposal: altered(proposal, newControllerField="x"),
        "UNIFI_RULE_UNSUPPORTED",
    ),
    "without a required field": (
        lambda proposal: without_field(proposal, "loggingEnabled"),
        "UNIFI_RULE_UNSUPPORTED",
    ),
    "with an unsupported selector": (
        lambda proposal: altered(
            proposal,
            destination={
                "zoneId": str(DESTINATION),
                "trafficFilter": DOMAIN,
            },
        ),
        "UNIFI_RULE_UNSUPPORTED",
    ),
}


@pytest.mark.parametrize(
    ("forge", "message"), list(CREATE_FORGERIES.values()), ids=list(CREATE_FORGERIES)
)
def test_recheck_refuses_a_forged_create(forge, message):
    controller, api = fixture()
    forged = forge(controller.create_preview(SITE, new_rule(), "Create"))
    with pytest.raises(UniFiApiError, match=message):
        controller.recheck(forged)
    assert approved(controller, forged)["state"] == "refused"
    assert api.calls == []


UPDATE_FORGERIES = {
    "without a body": (
        lambda proposal: proposal.model_copy(update={"after": None}),
        "UNIFI_TARGET_REFUSED: .*no replacement body",
    ),
    "that restates the current rule": (
        lambda proposal: proposal.model_copy(
            update={
                "after": {
                    key: value
                    for key, value in proposal.before.items()
                    if key not in {"id", "index", "metadata"}
                }
            }
        ),
        "UNIFI_TARGET_REFUSED: .*does not change",
    ),
    "with an unknown field": (
        lambda proposal: altered(proposal, newControllerField="x"),
        "UNIFI_RULE_UNSUPPORTED",
    ),
    "with an upper-case zone": (
        lambda proposal: altered(proposal, source={"zoneId": str(SOURCE).upper()}),
        "UNIFI_TARGET_REFUSED: .*not canonical",
    ),
    "in another zone pair": (
        lambda proposal: altered(proposal, destination={"zoneId": str(OTHER)}),
        "UNIFI_TARGET_REFUSED: .*leaves its zone pair",
    ),
    "without a current rule": (
        lambda proposal: proposal.model_copy(update={"before": None}),
        "UNIFI_TARGET_REFUSED: a current rule is required",
    ),
    "without a policy id": (
        lambda proposal: proposal.model_copy(update={"policy_id": None}),
        "UNIFI_TARGET_REFUSED: a current rule is required",
    ),
}


@pytest.mark.parametrize(
    ("forge", "message"), list(UPDATE_FORGERIES.values()), ids=list(UPDATE_FORGERIES)
)
def test_recheck_refuses_a_forged_update(forge, message):
    controller, api = fixture()
    existing_rule(controller, ipProtocolScope={"ipVersion": "IPV4"})
    forged = forge(
        controller.change_preview(SITE, POLICY, "Edit", EditRule(name="Renamed"))
    )
    with pytest.raises(UniFiApiError, match=message):
        controller.recheck(forged)
    assert approved(controller, forged)["state"] == "refused"
    assert [call[0] for call in api.calls] == ["POST"]


def test_recheck_refuses_a_delete_that_carries_a_body():
    controller, api = fixture()
    stored = existing_rule(controller)
    forged = controller.change_preview(SITE, POLICY, "Delete", None).model_copy(
        update={"after": stored}
    )
    with pytest.raises(UniFiApiError, match="UNIFI_TARGET_REFUSED: delete must"):
        controller.recheck(forged)
    assert approved(controller, forged)["state"] == "refused"
    assert [call[0] for call in api.calls] == ["POST"]


def test_recheck_refuses_an_update_of_a_rule_outside_the_profile():
    controller, api = fixture()
    stored = existing_rule(controller)
    api.policy["destination"] = on_destination(DOMAIN)
    target = RuleTarget(site_id=SITE, source_zone=SOURCE, destination_zone=DESTINATION)
    forged = PolicyProposal(
        operation="update",
        target=target,
        policy_id=POLICY,
        before=api.policy.copy(),
        after=stored | {"name": "Renamed"},
        order=controller.order(target),
        reason="Forged",
    )
    assert approved(controller, forged) == {
        "state": "refused",
        "code": "UNIFI_RULE_UNSUPPORTED",
        "observed_policy_id": None,
    }
    assert [call[0] for call in api.calls] == ["POST"]


def reshuffled(value, key=None):
    """A rule as a controller may return it: lists reordered, spellings changed."""
    if isinstance(value, dict):
        rewritten = {name: reshuffled(member, name) for name, member in value.items()}
        kind = value.get("type")
        for name in ("value", "start", "stop"):
            if kind in {"IP_ADDRESS", "SUBNET", "IP_ADDRESS_RANGE"} and name in value:
                respell = (
                    ipaddress.ip_network if kind == "SUBNET" else ipaddress.ip_address
                )
                rewritten[name] = respell(value[name]).exploded.upper()
        return rewritten
    if isinstance(value, list):
        members = [reshuffled(member, key) for member in value]
        return members[::-1] if key in UNORDERED_KEYS else members
    if key == "macAddresses" and isinstance(value, str):
        return value.upper()
    return value


READ_BACK_RULES = {
    "mac addresses, addresses, ports, states and weekdays": {
        "source": on_source(MAC_ADDRESSES),
        "destination": on_destination(
            address_items(ADDRESS, SUBNET)
            | {"portFilter": port_items(HTTPS, HIGH_PORTS)["portFilter"]}
        ),
        "connectionStateFilter": ["NEW", "RELATED"],
        "schedule": {"mode": "EVERY_WEEK", "repeatOnDays": ["MONDAY", "FRIDAY"]},
    },
    "networks and vpn servers": {
        "source": on_source(NETWORKS),
        "destination": on_destination(VPN_SERVERS),
    },
    "ipv6 addresses written in full": {
        "ipProtocolScope": {"ipVersion": "IPV6"},
        "source": on_source(
            address_items(
                {"type": "IP_ADDRESS", "value": "2001:db8::1"},
                {"type": "SUBNET", "value": "2001:db8:1::/48"},
                {
                    "type": "IP_ADDRESS_RANGE",
                    "start": "2001:db8::10",
                    "stop": "2001:db8::20",
                },
            )
        ),
    },
}


@pytest.mark.parametrize(
    "fields", list(READ_BACK_RULES.values()), ids=list(READ_BACK_RULES)
)
def test_read_back_accepts_what_a_controller_may_normalize(fields):
    controller, api = fixture()
    api.rewrite = reshuffled
    create = controller.create_preview(SITE, new_rule(**fields), "Create")
    assert approved(controller, create)["state"] == "succeeded"
    assert stored_body(api) != create.after
    update = controller.change_preview(SITE, POLICY, "Edit", EditRule(name="Renamed"))
    assert approved(controller, update)["state"] == "succeeded"
    assert stored_body(api)["name"] == "Renamed"
    assert stored_body(api) != update.after


def altered_by(mutate):
    def rewrite(stored):
        mutate(stored)
        return stored

    return rewrite


DIFFERENCES = {
    "another name": lambda rule: rule.update(name="Other"),
    "another action": lambda rule: rule.update(action={"type": "BLOCK"}),
    "a dropped approved field": lambda rule: rule.pop("description"),
    "a flipped flag": lambda rule: rule.update(loggingEnabled=False),
    "one port fewer": lambda rule: rule["destination"]["trafficFilter"]["portFilter"][
        "items"
    ].pop(),
    "one port more": lambda rule: rule["destination"]["trafficFilter"]["portFilter"][
        "items"
    ].append({"type": "PORT_NUMBER", "value": 22}),
    "another address": lambda rule: rule["source"]["trafficFilter"]["ipAddressFilter"][
        "items"
    ][0].update(value="192.0.2.11"),
    "a flipped match": lambda rule: rule["destination"]["trafficFilter"][
        "portFilter"
    ].update(matchOpposite=True),
    "another weekday": lambda rule: rule["schedule"].update(
        repeatOnDays=["MONDAY", "SUNDAY"]
    ),
    "another connection state": lambda rule: rule.update(
        connectionStateFilter=["NEW", "INVALID"]
    ),
}


@pytest.mark.parametrize("mutate", list(DIFFERENCES.values()), ids=list(DIFFERENCES))
def test_read_back_fails_on_a_real_difference(mutate):
    controller, api = fixture()
    api.rewrite = altered_by(mutate)
    create = controller.create_preview(SITE, new_rule(**FULL), "Create")
    assert approved(controller, create) == {
        "state": "uncertain",
        "code": "UNIFI_READBACK_UNVERIFIED",
        "observed_policy_id": str(POLICY),
    }
    assert [call[0] for call in api.calls] == ["POST"]


UNVERIFIED = {
    "state": "uncertain",
    "code": "UNIFI_READBACK_UNVERIFIED",
    "observed_policy_id": str(POLICY),
}
OPTIONAL_FIELDS = (
    "description",
    "reportFlowEnabled",
    "connectionStateFilter",
    "ipsecFilter",
    "schedule",
)
WRITES = {"create": ["POST"], "update": ["POST", "PUT"]}


def adding(**fields):
    """A controller that stores the rule it was sent and adds `fields` to it."""
    return altered_by(lambda rule: rule.update(copy.deepcopy(fields)))


def pending_change(operation):
    """A create, or a rename of an existing bare rule, that is not yet applied."""
    controller, api = fixture()
    create = controller.create_preview(SITE, new_rule(), "Create")
    if operation == "create":
        return controller, api, create
    assert approved(controller, create)["state"] == "succeeded"
    rename = controller.change_preview(SITE, POLICY, "Rename", EditRule(name="Renamed"))
    return controller, api, rename


# What a controller may report for fields the approved body leaves out.
UNSET = {
    "nothing": {},
    "nulls": dict.fromkeys(OPTIONAL_FIELDS),
    "a description at its default": {"description": ""},
    "flow reports at their default": {"reportFlowEnabled": True},
}


@pytest.mark.parametrize("operation", list(WRITES))
@pytest.mark.parametrize("reported", list(UNSET.values()), ids=list(UNSET))
def test_read_back_accepts_an_omitted_field_that_is_unset_or_at_its_default(
    operation, reported
):
    controller, api, change = pending_change(operation)
    api.rewrite = adding(**reported)
    assert reported.keys().isdisjoint(change.after)
    assert approved(controller, change)["state"] == "succeeded"
    assert [call[0] for call in api.calls] == WRITES[operation]


# Values the approval never named: on an omitted field, or on a side it left bare.
UNAPPROVED = {
    "a description": {"description": "Unapproved"},
    "flow reports turned off": {"reportFlowEnabled": False},
    "flow reports as a number": {"reportFlowEnabled": 1},
    "connection states": {"connectionStateFilter": ["NEW"]},
    "an ipsec filter": {"ipsecFilter": "MATCH_ENCRYPTED"},
    "a schedule": {"schedule": EVERY_DAY},
    "a source filter": {"source": on_source(address_items(ADDRESS))},
    "a destination filter": {"destination": on_destination(port_items(HTTPS))},
}


@pytest.mark.parametrize("operation", list(WRITES))
@pytest.mark.parametrize("reported", list(UNAPPROVED.values()), ids=list(UNAPPROVED))
def test_read_back_fails_on_a_value_the_approval_never_named(operation, reported):
    controller, api, change = pending_change(operation)
    api.rewrite = adding(**reported)
    assert approved(controller, change) == UNVERIFIED
    assert [call[0] for call in api.calls] == WRITES[operation]


@pytest.mark.parametrize("name", OPTIONAL_FIELDS)
def test_read_back_fails_on_a_cleared_field_the_controller_kept(name):
    controller, api = fixture()
    kept = False if name == "reportFlowEnabled" else FULL[name]
    existing_rule(controller, **{name: kept})
    update = controller.change_preview(SITE, POLICY, "Clear", EditRule(clear=[name]))
    assert name not in update.after
    api.rewrite = adding(**{name: kept})
    assert approved(controller, update) == UNVERIFIED
    assert [call[0] for call in api.calls] == WRITES["update"]


@pytest.mark.parametrize(
    ("name", "default"), [("description", ""), ("reportFlowEnabled", True)]
)
def test_read_back_accepts_a_cleared_field_the_controller_resets_to_its_default(
    name, default
):
    controller, api = fixture()
    initial = False if name == "reportFlowEnabled" else FULL[name]
    existing_rule(controller, **{name: initial})
    update = controller.change_preview(SITE, POLICY, "Clear", EditRule(clear=[name]))
    assert name not in update.after
    api.rewrite = adding(**{name: default})
    assert approved(controller, update)["state"] == "succeeded"
    assert api.policy[name] == default


@pytest.mark.parametrize("operation", list(WRITES))
def test_read_back_rejects_default_true_when_flow_reports_were_disabled(operation):
    controller, api = fixture()
    if operation == "create":
        change = controller.create_preview(
            SITE, new_rule(reportFlowEnabled=False), "Create"
        )
    else:
        existing_rule(controller, reportFlowEnabled=True)
        change = controller.change_preview(
            SITE, POLICY, "Disable flow reports", EditRule(reportFlowEnabled=False)
        )
    assert change.after["reportFlowEnabled"] is False
    api.rewrite = adding(reportFlowEnabled=True)
    assert approved(controller, change) == UNVERIFIED
    assert [call[0] for call in api.calls] == WRITES[operation]


@pytest.mark.parametrize("side", ["source", "destination"])
def test_read_back_fails_on_a_cleared_traffic_filter_the_controller_kept(side):
    controller, api = fixture()
    stored = existing_rule(controller)
    update = controller.change_preview(
        SITE, POLICY, "Clear", EditRule(clear=[f"{side}TrafficFilter"])
    )
    assert "trafficFilter" in stored[side]
    assert "trafficFilter" not in update.after[side]
    api.rewrite = adding(**{side: stored[side]})
    assert approved(controller, update) == UNVERIFIED
    assert [call[0] for call in api.calls] == WRITES["update"]


def test_the_request_tools_validate_a_rule_before_anything_reaches_the_broker():
    controller, api = fixture()
    proposals = []

    class SyntheticBroker:
        def submit(self, proposal):
            proposals.append(proposal)
            return {"status": "pending"}

        def status(self, request_id):
            raise AssertionError("unexpected status call")

    token = "b" * 32
    mcp = create_server(
        api,
        auth=_ConfiguredTokens("a" * 32, token),
        approval=(controller, SyntheticBroker()),
    )
    app = mcp.http_app(path="/mcp", stateless_http=True)

    def local_transport(**kwargs):
        return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), **kwargs)

    rule = new_rule(**FULL)
    wire = json.loads(rule.model_dump_json(exclude_none=True))
    host_bits = address_items({"type": "SUBNET", "value": "192.0.2.5/24"})
    refused = [
        (wire | {"enabled": True}, "rule.enabled"),
        (wire | {"source": on_source(DOMAIN)}, "Input tag 'DOMAIN'"),
        (wire | {"source": on_source(host_bits)}, "has host bits set"),
    ]

    async def verify():
        async with (
            app.router.lifespan_context(app),
            Client(
                StreamableHttpTransport(
                    "http://mcp.example.test/mcp",
                    headers={"Authorization": f"Bearer {token}"},
                    httpx_client_factory=local_transport,
                )
            ) as requester,
        ):
            for body, reason in refused:
                with pytest.raises(ToolError, match=reason):
                    await requester.call_tool(
                        "unifi_firewall_create_request",
                        {"site_id": str(SITE), "rule": body, "reason": "Refused"},
                    )
            assert proposals == []
            await requester.call_tool(
                "unifi_firewall_create_request",
                {"site_id": str(SITE), "rule": wire, "reason": "Accepted"},
            )

    asyncio.run(verify())
    assert [proposal.after for proposal in proposals] == [rule.body()]
    assert api.calls == []
