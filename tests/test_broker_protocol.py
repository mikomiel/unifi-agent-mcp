"""The executor protocol with the broker: capability header, size limit, wire contract.

The `Contract*` models below restate what the broker accepts for each operation.
They are written for these tests and import nothing from the broker. Every
proposal and result in the tests comes from the production code, and the
contract has to accept it.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import io
import ipaddress
import json
import time
import urllib.error
from collections.abc import Callable
from typing import Annotated, Any, Literal, Self
from uuid import UUID

import httpx2
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    model_validator,
)
from synthetic_controller import (
    ADDRESSES,
    DESTINATION,
    FIRST,
    LIST,
    NEW_LIST,
    NEW_POLICY,
    OTHER_LIST,
    OTHER_SITE,
    OTHER_ZONE,
    SECOND,
    SITE,
    SOURCE,
    V6_ADDRESSES,
    CapturingBroker,
    SyntheticController,
    approved,
    fixture,
    policy,
    stored_list,
)

from unifi_agent_mcp.broker import (
    EXECUTOR_CAPABILITIES,
    MAX_PROPOSAL_BYTES,
    BrokerClient,
    canonical_json,
)
from unifi_agent_mcp.executor import reconcile, run_ready, verify_claim
from unifi_agent_mcp.firewall import (
    PROPOSAL_ADAPTER,
    CreateRule,
    EditRule,
    FirewallController,
    PolicyProposal,
    PolicyScope,
    ReorderProposal,
    RuleOrder,
    RuleTarget,
    TrafficListProposal,
)
from unifi_agent_mcp.network_api import UniFiApiError
from unifi_agent_mcp.server import _ConfiguredTokens, create_server
from unifi_agent_mcp.traffic_lists import MAX_LIST_ITEMS, TrafficListBody

REQUEST = UUID("a5000000-0000-4000-8000-000000000001")
IDENTITY = "synthetic-executor"
BROKER_URL = "https://broker.example.test"
HEADER = "x-unifi-executor-capabilities"
WIDER = ADDRESSES | {
    "items": ADDRESSES["items"] + [{"type": "IP_ADDRESS", "value": "192.0.2.11"}]
}


# --- What the broker accepts ------------------------------------------------

Reason = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)
]
Rule = dict[str, JsonValue]
DEFAULT_INDEX = 2_147_483_647
LIST_TYPES = ("PORTS", "IPV4_ADDRESSES", "IPV6_ADDRESSES")
# The executor families that one operation needs.
FAMILY = {
    "create": "policy",
    "update": "policy",
    "delete": "policy",
    "reorder": "reorder",
    "traffic_list_create": "traffic_list",
    "traffic_list_update": "traffic_list",
    "traffic_list_delete": "traffic_list",
}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ContractTarget(Strict):
    site_id: UUID
    source_zone: UUID
    destination_zone: UUID


class ContractOrder(Strict):
    beforeSystemDefined: list[UUID] = Field(max_length=2000)
    afterSystemDefined: list[UUID] = Field(max_length=2000)

    def ids(self) -> list[UUID]:
        return self.beforeSystemDefined + self.afterSystemDefined

    @model_validator(mode="after")
    def _lists_each_policy_once(self) -> ContractOrder:
        if len(self.ids()) != len(set(self.ids())):
            raise ValueError("a policy is listed twice")
        return self


class ContractPolicy(Strict):
    operation: Literal["create", "update", "delete"]
    target: ContractTarget
    policy_id: UUID | None
    before: Rule | None
    after: Rule | None
    order: ContractOrder
    reason: Reason

    @model_validator(mode="after")
    def _fits_its_operation(self) -> ContractPolicy:
        if self.operation == "create":
            if self.policy_id or self.before is not None or self.after is None:
                raise ValueError("a create has an after state only")
            if self.after.get("enabled") is not False:
                raise ValueError("a created rule starts disabled")
        else:
            before = self.before
            if self.policy_id is None or before is None:
                raise ValueError("a change needs the current rule")
            metadata = before.get("metadata")
            if (
                before.get("id") != str(self.policy_id)
                or not isinstance(metadata, dict)
                or metadata.get("origin") != "USER_DEFINED"
                or before.get("index") == DEFAULT_INDEX
            ):
                raise ValueError("only a user-defined policy may change")
            if (self.after is None) != (self.operation == "delete"):
                raise ValueError("only a delete has no after state")
        for state in (self.before, self.after):
            if state is None:
                continue
            for side, zone in (
                ("source", self.target.source_zone),
                ("destination", self.target.destination_zone),
            ):
                selector = state.get(side)
                if not isinstance(selector, dict) or selector.get("zoneId") != str(
                    zone
                ):
                    raise ValueError("the rule leaves its zone pair")
        return self


class ContractReorder(Strict):
    operation: Literal["reorder"]
    target: ContractTarget
    order: ContractOrder
    after_order: ContractOrder
    reason: Reason

    @model_validator(mode="after")
    def _changes_the_order_of_the_same_policies(self) -> ContractReorder:
        current, proposed = self.order.ids(), self.after_order.ids()
        if not current:
            raise ValueError("there is nothing to reorder")
        if len(current) != len(proposed) or set(current) != set(proposed):
            raise ValueError("the new order is not a permutation")
        if self.after_order == self.order:
            raise ValueError("the order does not change")
        return self


def is_port(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value < 65536


def address(text: object, ipv6: bool) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(text, str) or (ipv6 and "%" in text):
        raise ValueError("an address needs plain text")
    return ipaddress.IPv6Address(text) if ipv6 else ipaddress.IPv4Address(text)


def network(text: object, ipv6: bool) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    if not isinstance(text, str) or "/" not in text:
        raise ValueError("a subnet needs a prefix")
    address(text.split("/", 1)[0], ipv6)
    cls = ipaddress.IPv6Network if ipv6 else ipaddress.IPv4Network
    return cls(text, strict=False)


def spelled(item: dict[str, Any], ipv6: bool) -> tuple[Any, ...]:
    """A list member in one spelling, so that two spellings compare equal."""
    if item["type"] == "IP_ADDRESS":
        return ("IP_ADDRESS", str(address(item["value"], ipv6)))
    if item["type"] == "SUBNET":
        return ("SUBNET", str(network(item["value"], ipv6)))
    if item["type"] == "IP_ADDRESS_RANGE":
        return (
            "IP_ADDRESS_RANGE",
            str(address(item["start"], ipv6)),
            str(address(item["stop"], ipv6)),
        )
    return tuple(sorted(item.items()))


def check_member(member: object, list_type: str) -> None:
    # A member that is not an object has no type, so it falls to the refusal.
    item = member if isinstance(member, dict) else {}
    kind, keys = item.get("type"), set(item)
    if list_type == "PORTS":
        if kind == "PORT_NUMBER" and keys == {"type", "value"}:
            ok = is_port(item["value"])
        elif kind == "PORT_NUMBER_RANGE" and keys == {"type", "start", "stop"}:
            ok = is_port(item["start"]) and is_port(item["stop"])
            ok = ok and item["start"] <= item["stop"]
        else:
            ok = False
        if not ok:
            raise ValueError("a port member is invalid")
        return
    ipv6 = list_type == "IPV6_ADDRESSES"
    if kind == "IP_ADDRESS" and keys == {"type", "value"}:
        address(item["value"], ipv6)
    elif kind == "SUBNET" and keys == {"type", "value"}:
        network(item["value"], ipv6)
    elif kind == "IP_ADDRESS_RANGE" and keys == {"type", "start", "stop"}:
        if address(item["start"], ipv6) > address(item["stop"], ipv6):
            raise ValueError("a range stops before it starts")
    else:
        raise ValueError("an address member is invalid")


def check_list_body(body: Rule, list_id: UUID | None) -> str:
    """Check a list state and return its type. A current state carries its ID."""
    keys = {"name", "type", "items"} | ({"id"} if list_id else set())
    if set(body) != keys or (list_id and body["id"] != str(list_id)):
        raise ValueError("the list has the wrong fields")
    name, list_type, items = body["name"], body["type"], body["items"]
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 128:
        raise ValueError("the name has the wrong length")
    if list_type not in LIST_TYPES:
        raise ValueError("the list type is unknown")
    if not isinstance(items, list) or not 1 <= len(items) <= 2000:
        raise ValueError("the list has the wrong number of members")
    for item in items:
        check_member(item, str(list_type))
    return str(list_type)


def list_state(body: Rule, ipv6: bool) -> tuple[Any, list[tuple[Any, ...]]]:
    """The name and the members in one spelling and in their order."""
    items: Any = body["items"]
    return body["name"], [spelled(item, ipv6) for item in items]


class ContractList(Strict):
    operation: Literal[
        "traffic_list_create", "traffic_list_update", "traffic_list_delete"
    ]
    site_id: UUID
    list_id: UUID | None
    before: Rule | None
    after: Rule | None
    reason: Reason

    @model_validator(mode="after")
    def _fits_its_operation(self) -> ContractList:
        if self.operation == "traffic_list_create":
            if self.list_id or self.before is not None or self.after is None:
                raise ValueError("a create has an after state only")
            check_list_body(self.after, None)
            return self
        if self.list_id is None or self.before is None:
            raise ValueError("a change needs the current list")
        list_type = check_list_body(self.before, self.list_id)
        if self.operation == "traffic_list_delete":
            if self.after is not None:
                raise ValueError("a delete has no after state")
            return self
        if self.after is None or check_list_body(self.after, None) != list_type:
            raise ValueError("an update keeps the type")
        ipv6 = list_type == "IPV6_ADDRESSES"
        if list_state(self.before, ipv6) == list_state(self.after, ipv6):
            raise ValueError("an update changes the list")
        return self


CONTRACT: TypeAdapter[Any] = TypeAdapter(
    Annotated[
        ContractPolicy | ContractReorder | ContractList,
        Field(discriminator="operation"),
    ]
)


class ContractResult(Strict):
    state: Literal["succeeded", "refused", "failed", "uncertain"]
    code: Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")]
    observed_policy_id: UUID | None = None
    observed_list_id: UUID | None = None

    @model_validator(mode="after")
    def _names_one_kind_of_object(self) -> ContractResult:
        if self.observed_policy_id and self.observed_list_id:
            raise ValueError("a result names a policy or a list, not both")
        return self


def check_result(operation: str, result: dict[str, Any]) -> ContractResult:
    """Parse a result and apply the per-operation limits on its observed ID."""
    parsed = ContractResult.model_validate(result)
    family = FAMILY[operation]
    if family == "policy" and parsed.observed_list_id:
        raise ValueError("a policy operation reports no list")
    if family == "traffic_list" and parsed.observed_policy_id:
        raise ValueError("a list operation reports no policy")
    if family == "reorder" and (parsed.observed_policy_id or parsed.observed_list_id):
        raise ValueError("a reorder reports no object")
    return parsed


# --- The seven operations ---------------------------------------------------


def full_policy(policy_id: UUID) -> dict[str, Any]:
    return policy(policy_id) | {
        "action": {"type": "ALLOW", "allowReturnTraffic": True},
        "ipProtocolScope": {"ipVersion": "IPV4"},
        "loggingEnabled": False,
    }


def world() -> tuple[FirewallController, SyntheticController]:
    """A controller with two user policies in the zone pair and one traffic list."""
    controller, api = fixture()
    api.policies = [full_policy(FIRST), full_policy(SECOND)]
    api.order = {
        "beforeSystemDefined": [],
        "afterSystemDefined": [str(FIRST), str(SECOND)],
    }
    api.lists[str(LIST)] = stored_list(LIST, ADDRESSES)
    return controller, api


NEW_RULE = CreateRule.model_validate(
    {
        "name": "Example rule",
        "action": {"type": "ALLOW", "allowReturnTraffic": True},
        "source": {"zoneId": SOURCE},
        "destination": {"zoneId": DESTINATION},
        "ipProtocolScope": {"ipVersion": "IPV4"},
        "loggingEnabled": False,
    }
)
SWAPPED = RuleOrder(beforeSystemDefined=[], afterSystemDefined=[SECOND, FIRST])
PREVIEWS: dict[str, Callable[[FirewallController], Any]] = {
    "create": lambda c: c.create_preview(SITE, NEW_RULE, "Create a rule"),
    "update": lambda c: c.change_preview(
        SITE, FIRST, "Enable a rule", EditRule(enabled=True)
    ),
    "delete": lambda c: c.change_preview(SITE, SECOND, "Remove a rule", None),
    "reorder": lambda c: c.reorder_preview(
        SITE, SOURCE, DESTINATION, SWAPPED, "Swap two rules"
    ),
    "traffic_list_create": lambda c: c.list_create_preview(
        SITE, TrafficListBody.model_validate(V6_ADDRESSES), "Create a list"
    ),
    "traffic_list_update": lambda c: c.list_update_preview(
        SITE, LIST, TrafficListBody.model_validate(WIDER), "Widen a list"
    ),
    "traffic_list_delete": lambda c: c.list_delete_preview(SITE, LIST, "Remove a list"),
}
KINDS = list(PREVIEWS)
CLASS_OF = {
    "create": PolicyProposal,
    "update": PolicyProposal,
    "delete": PolicyProposal,
    "reorder": ReorderProposal,
    "traffic_list_create": TrafficListProposal,
    "traffic_list_update": TrafficListProposal,
    "traffic_list_delete": TrafficListProposal,
}
WRITE_METHOD = {
    "create": "POST",
    "update": "PUT",
    "delete": "DELETE",
    "reorder": "PUT",
    "traffic_list_create": "POST",
    "traffic_list_update": "PUT",
    "traffic_list_delete": "DELETE",
}
# The object that a result names after the operation applied.
APPLIED_OBJECT = {
    "create": ("observed_policy_id", NEW_POLICY),
    "update": ("observed_policy_id", FIRST),
    "delete": ("observed_policy_id", SECOND),
    "reorder": None,
    "traffic_list_create": ("observed_list_id", NEW_LIST),
    "traffic_list_update": ("observed_list_id", LIST),
    "traffic_list_delete": ("observed_list_id", LIST),
}


def wire_of(kind: str) -> dict[str, Any]:
    controller, _ = world()
    return PROPOSAL_ADAPTER.dump_python(PREVIEWS[kind](controller), mode="json")


@pytest.mark.parametrize("kind", KINDS)
def test_every_proposal_validates_under_the_broker_contract_and_round_trips(kind):
    controller, _ = world()
    proposal = PREVIEWS[kind](controller)
    wire = PROPOSAL_ADAPTER.dump_python(proposal, mode="json")
    assert wire["operation"] == kind
    assert isinstance(proposal, CLASS_OF[kind])
    contract = CONTRACT.validate_python(wire)
    assert contract.model_dump(mode="json") == wire
    assert (
        PROPOSAL_ADAPTER.validate_python(contract.model_dump(mode="json")) == proposal
    )


def tampered(kind: str, change: Callable[[dict[str, Any]], object]) -> dict[str, Any]:
    wire = copy.deepcopy(wire_of(kind))
    change(wire)
    return wire


def set_key(key: str, value: object) -> Callable[[dict[str, Any]], object]:
    return lambda wire: wire.update({key: value})


def set_in(key: str, field: str, value: object) -> Callable[[dict[str, Any]], object]:
    return lambda wire: wire[key].update({field: value})


def drop_in(key: str, field: str) -> Callable[[dict[str, Any]], object]:
    return lambda wire: wire[key].pop(field)


def one_item(item: dict[str, Any]) -> Callable[[dict[str, Any]], object]:
    return set_in("after", "items", [item])


BROKER_REFUSES = {
    "an unknown field": ("create", set_key("note", "x")),
    "a blank reason": ("create", set_key("reason", "   ")),
    "a created rule that is enabled": ("create", set_in("after", "enabled", True)),
    "a created rule that leaves its zone pair": (
        "create",
        lambda wire: wire["after"]["source"].update(zoneId=str(OTHER_ZONE)),
    ),
    "a changed policy that is not user-defined": (
        "update",
        lambda wire: wire["before"]["metadata"].update(origin="SYSTEM_DEFINED"),
    ),
    "a changed policy at the default index": (
        "update",
        set_in("before", "index", DEFAULT_INDEX),
    ),
    "a changed policy with another ID": (
        "update",
        set_key("policy_id", str(SECOND)),
    ),
    "an update without an after state": ("update", set_key("after", None)),
    "a delete with an after state": ("delete", set_key("after", {"name": "x"})),
    "a reorder to the current order": (
        "reorder",
        lambda wire: wire.update(after_order=copy.deepcopy(wire["order"])),
    ),
    "a reorder that drops a policy": (
        "reorder",
        lambda wire: wire["after_order"].update(afterSystemDefined=[str(SECOND)]),
    ),
    "a reorder of nothing": (
        "reorder",
        lambda wire: wire.update(
            order={"beforeSystemDefined": [], "afterSystemDefined": []},
            after_order={"beforeSystemDefined": [], "afterSystemDefined": []},
        ),
    ),
    "a reorder that lists a policy twice": (
        "reorder",
        set_in("after_order", "afterSystemDefined", [str(FIRST), str(FIRST)]),
    ),
    "a list create with a list ID": (
        "traffic_list_create",
        set_key("list_id", str(LIST)),
    ),
    "a list create with a current state": (
        "traffic_list_create",
        set_key("before", stored_list(LIST, V6_ADDRESSES)),
    ),
    "a list with an extra field": (
        "traffic_list_create",
        set_in("after", "id", str(LIST)),
    ),
    "a list without a name": ("traffic_list_create", set_in("after", "name", " ")),
    "a list with a long name": (
        "traffic_list_create",
        set_in("after", "name", "n" * 129),
    ),
    "a list without members": ("traffic_list_create", set_in("after", "items", [])),
    "a list with too many members": (
        "traffic_list_create",
        set_in(
            "after",
            "items",
            [{"type": "IP_ADDRESS", "value": f"2001:db8::{n:x}"} for n in range(2001)],
        ),
    ),
    "a list of an unknown type": (
        "traffic_list_create",
        set_in("after", "type", "MACS"),
    ),
    "an IPv4 address in an IPv6 list": (
        "traffic_list_create",
        one_item({"type": "IP_ADDRESS", "value": "192.0.2.10"}),
    ),
    "a scoped IPv6 address": (
        "traffic_list_create",
        one_item({"type": "IP_ADDRESS", "value": "fe80::1%eth0"}),
    ),
    "an address range that stops before it starts": (
        "traffic_list_create",
        one_item(
            {"type": "IP_ADDRESS_RANGE", "start": "2001:db8::9", "stop": "2001:db8::1"}
        ),
    ),
    "a subnet without a prefix": (
        "traffic_list_create",
        one_item({"type": "SUBNET", "value": "2001:db8::"}),
    ),
    "a member with an extra field": (
        "traffic_list_create",
        one_item({"type": "IP_ADDRESS", "value": "2001:db8::1", "note": "x"}),
    ),
    "a list update that changes the type": (
        "traffic_list_update",
        set_key(
            "after",
            {
                "name": "Ports",
                "type": "PORTS",
                "items": [{"type": "PORT_NUMBER", "value": 1}],
            },
        ),
    ),
    "a list update that changes nothing": (
        "traffic_list_update",
        lambda wire: wire.update(
            after={key: wire["before"][key] for key in ("name", "type", "items")}
        ),
    ),
    "a list update that names another list": (
        "traffic_list_update",
        set_key("list_id", str(OTHER_LIST)),
    ),
    "a list update whose current state has no ID": (
        "traffic_list_update",
        drop_in("before", "id"),
    ),
    "a list delete with an after state": (
        "traffic_list_delete",
        set_key("after", V6_ADDRESSES),
    ),
}


@pytest.mark.parametrize(
    ("kind", "change"), list(BROKER_REFUSES.values()), ids=list(BROKER_REFUSES)
)
def test_the_broker_contract_is_strict_enough_to_catch_a_wrong_proposal(kind, change):
    with pytest.raises(ValidationError):
        CONTRACT.validate_python(tampered(kind, change))


@pytest.mark.parametrize(
    "before",
    [
        stored_list(
            LIST,
            ADDRESSES | {"items": [{"type": "SUBNET", "value": "192.0.2.5/24"}]},
        ),
        stored_list(
            LIST,
            V6_ADDRESSES
            | {
                "items": [
                    {
                        "type": "IP_ADDRESS_RANGE",
                        "start": "2001:db8::1",
                        "stop": "2001:db8::9",
                    }
                ]
            },
        ),
    ],
    ids=["host bits in a subnet", "an IPv6 range"],
)
def test_the_executor_parses_a_delete_the_broker_accepts_for_any_valid_list(before):
    wire = tampered("traffic_list_delete", lambda wire: wire.update(before=before))
    CONTRACT.validate_python(wire)
    assert PROPOSAL_ADAPTER.validate_python(wire).before == before


# --- The capability header --------------------------------------------------


class Reply:
    def __init__(self, payload: Any) -> None:
        self.payload = json.dumps(payload).encode()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self, bound: int) -> bytes:
        return self.payload[:bound]


class Opener:
    """Answers each broker call with the next reply and records the request."""

    def __init__(self, *replies: Any) -> None:
        self.replies = list(replies)
        self.requests: list[Any] = []

    def open(self, request: Any, *, timeout: int) -> Reply:
        assert timeout == 10
        self.requests.append(request)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return Reply(reply)


def broker_with(*replies: Any) -> tuple[BrokerClient, Opener]:
    opener = Opener(*replies)
    return BrokerClient(BROKER_URL, opener), opener


def capability_headers(request: Any) -> list[str]:
    return [value for name, value in request.header_items() if name.lower() == HEADER]


APPROVAL_PATH = f"/v1/unifi/requests/{REQUEST}"
SUBMITTED = {
    "request_id": str(REQUEST),
    "status": "pending",
    "approval_url": f"{BROKER_URL}{APPROVAL_PATH}/approval",
}
PENDING = {
    "request_id": str(REQUEST),
    "status": "pending",
    "execution_state": None,
    "result": None,
}
EXECUTOR_CALLS = {
    "work": (
        lambda client: client.work(),
        {"request_ids": [], "recover_ids": []},
        "GET",
        "/v1/unifi/work",
    ),
    "claim": (
        lambda client: client.claim(REQUEST),
        {},
        "POST",
        APPROVAL_PATH + "/claim",
    ),
    "recovery": (
        lambda client: client.recovery(REQUEST),
        {"proposal": wire_of("reorder")},
        "GET",
        APPROVAL_PATH + "/recovery",
    ),
}
REQUESTER_CALLS = {
    "submit": (
        lambda client: client.submit(PREVIEWS["reorder"](world()[0])),
        SUBMITTED,
        "POST",
        "/v1/unifi/requests",
    ),
    "status": (lambda client: client.status(REQUEST), PENDING, "GET", APPROVAL_PATH),
    "report": (
        lambda client: client.report(
            REQUEST, {"state": "succeeded", "code": "UNIFI_VERIFIED"}
        ),
        {},
        "POST",
        APPROVAL_PATH + "/result",
    ),
}


@pytest.mark.parametrize(
    ("call", "reply", "method", "path"),
    list(EXECUTOR_CALLS.values()),
    ids=list(EXECUTOR_CALLS),
)
def test_an_executor_call_advertises_every_operation_family_in_one_header(
    call, reply, method, path
):
    client, opener = broker_with(reply)
    call(client)
    (request,) = opener.requests
    assert (request.get_method(), request.selector) == (method, path)
    assert capability_headers(request) == ["policy,reorder,traffic_list"]


@pytest.mark.parametrize(
    ("call", "reply", "method", "path"),
    list(REQUESTER_CALLS.values()),
    ids=list(REQUESTER_CALLS),
)
def test_a_requester_call_advertises_no_capability(call, reply, method, path):
    client, opener = broker_with(reply)
    call(client)
    (request,) = opener.requests
    assert (request.get_method(), request.selector) == (method, path)
    assert capability_headers(request) == []


def test_the_advertised_families_are_exactly_the_families_of_the_operations():
    tokens = EXECUTOR_CAPABILITIES.split(",")
    assert len(tokens) == len(set(tokens))
    assert EXECUTOR_CAPABILITIES == ",".join(tokens)
    assert set(tokens) == set(FAMILY.values())
    # Every operation of the proposal union is one of the operations above.
    wires = {wire_of(kind)["operation"] for kind in KINDS}
    assert wires == set(FAMILY)


# --- The 32 KiB proposal limit ----------------------------------------------


def listed_ports(count: int, reason: str) -> TrafficListProposal:
    items = [{"type": "PORT_NUMBER", "value": port} for port in range(1, count + 1)]
    return TrafficListProposal(
        operation="traffic_list_create",
        site_id=SITE,
        list_id=None,
        before=None,
        after={"name": "Synthetic ports", "type": "PORTS", "items": items},
        reason=reason,
    )


def canonical_size(proposal: TrafficListProposal) -> int:
    """The broker's measure: its canonical JSON of the proposal, in bytes."""
    wire = proposal.model_dump(mode="json")
    return len(
        json.dumps(
            wire, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    )


def proposal_of_size(total: int) -> TrafficListProposal:
    """A list create proposal whose canonical form is exactly `total` bytes."""
    low, high = 1, MAX_LIST_ITEMS
    while low < high:
        middle = (low + high + 1) // 2
        if canonical_size(listed_ports(middle, "r")) <= total:
            low = middle
        else:
            high = middle - 1
    padding = 1 + total - canonical_size(listed_ports(low, "r"))
    proposal = listed_ports(low, "r" * padding)
    assert canonical_size(proposal) == total
    return proposal


def test_the_limit_is_32_kib_of_canonical_json():
    assert MAX_PROPOSAL_BYTES == 32 * 1024


def test_a_proposal_of_exactly_the_limit_is_sent_and_one_byte_more_is_not():
    at_limit = proposal_of_size(MAX_PROPOSAL_BYTES)
    wire = at_limit.model_dump(mode="json")
    assert len(canonical_json(wire)) == MAX_PROPOSAL_BYTES
    CONTRACT.validate_python(wire)
    client, opener = broker_with(SUBMITTED)
    assert client.submit(at_limit)["status"] == "pending"
    (request,) = opener.requests
    assert json.loads(request.data) == wire

    client, opener = broker_with(SUBMITTED)
    with pytest.raises(UniFiApiError) as error:
        client.submit(proposal_of_size(MAX_PROPOSAL_BYTES + 1))
    assert error.value.code == "UNIFI_INPUT_INVALID"
    assert "32 KiB" in str(error.value)
    assert opener.requests == []


@pytest.mark.parametrize(
    ("status", "code"),
    [(413, "UNIFI_BROKER_REFUSED"), (502, "UNIFI_BROKER_UNAVAILABLE")],
)
def test_a_broker_refusal_of_a_large_request_is_reported_as_a_refusal(status, code):
    failure = urllib.error.HTTPError(
        BROKER_URL, status, "synthetic", {}, io.BytesIO(b"{}")
    )
    client, _ = broker_with(failure)
    with pytest.raises(UniFiApiError, match=code):
        client.submit(PREVIEWS["reorder"](world()[0]))


# --- Status and recovery ----------------------------------------------------

STATUS_RESULTS = {
    "a policy": ("observed_policy_id", FIRST),
    "a list": ("observed_list_id", LIST),
    "a reorder": None,
}


@pytest.mark.parametrize(
    "named", list(STATUS_RESULTS.values()), ids=list(STATUS_RESULTS)
)
def test_the_status_reports_the_object_that_a_result_names(named):
    result = {"state": "succeeded", "code": "UNIFI_VERIFIED"}
    if named:
        result[named[0]] = str(named[1])
    client, _ = broker_with(
        PENDING
        | {"status": "approved", "execution_state": "executed", "result": result}
    )
    expected = {"observed_policy_id": None, "observed_list_id": None}
    if named:
        expected[named[0]] = str(named[1])
    assert (
        client.status(REQUEST)["result"]
        == {
            "state": "succeeded",
            "code": "UNIFI_VERIFIED",
        }
        | expected
    )


@pytest.mark.parametrize("kind", KINDS)
def test_a_recovery_proposal_comes_back_as_the_class_of_its_operation(kind):
    controller, _ = world()
    proposal = PREVIEWS[kind](controller)
    client, _ = broker_with(
        {"proposal": PROPOSAL_ADAPTER.dump_python(proposal, mode="json")}
    )
    recovered = client.recovery(REQUEST)
    assert type(recovered) is CLASS_OF[kind]
    assert recovered == proposal


@pytest.mark.parametrize(
    "reply",
    [
        {},
        {"proposal": None},
        {"proposal": wire_of("reorder") | {"operation": "traffic_list_replace"}},
        {"proposal": wire_of("traffic_list_update") | {"note": "x"}},
        {"proposal": wire_of("traffic_list_create") | {"before": V6_ADDRESSES}},
    ],
    ids=["none", "null", "unknown operation", "extra field", "create with before"],
)
def test_a_recovery_proposal_outside_the_contract_is_refused(reply):
    client, _ = broker_with(reply)
    with pytest.raises(UniFiApiError, match="UNIFI_BROKER_INVALID"):
        client.recovery(REQUEST)


# --- Results ---------------------------------------------------------------

NARROW = PolicyScope(
    targets=[
        RuleTarget(site_id=SITE, source_zone=OTHER_ZONE, destination_zone=DESTINATION)
    ],
    traffic_list_sites=[OTHER_SITE],
)


@pytest.mark.parametrize("kind", KINDS)
def test_an_applied_operation_reports_a_result_the_broker_accepts(kind):
    controller, _ = world()
    outcome = approved(controller, PREVIEWS[kind](controller))
    expected: dict[str, Any] = {"state": "succeeded", "code": "UNIFI_VERIFIED"}
    if APPLIED_OBJECT[kind]:
        key, value = APPLIED_OBJECT[kind]
        expected[key] = str(value)
    assert outcome == expected
    check_result(kind, outcome)


@pytest.mark.parametrize("kind", KINDS)
def test_a_refused_operation_reports_a_result_the_broker_accepts(kind):
    controller, api = world()
    proposal = PREVIEWS[kind](controller)
    outcome = approved(FirewallController(api, NARROW), proposal)
    assert outcome["state"] == "refused"
    assert outcome["code"] == "UNIFI_TARGET_REFUSED"
    check_result(kind, outcome)
    assert not {"observed_policy_id", "observed_list_id"} & {
        key for key, value in outcome.items() if value
    }
    assert api.calls == []


@pytest.mark.parametrize("kind", KINDS)
def test_an_uncertain_operation_reports_a_result_the_broker_accepts(kind):
    controller, api = world()
    proposal = PREVIEWS[kind](controller)
    api.write_error = UniFiApiError("UNIFI_UPSTREAM_UNAVAILABLE", "synthetic outage")
    outcome = approved(controller, proposal)
    assert outcome["state"] == "uncertain"
    assert outcome["code"] == "UNIFI_READBACK_UNVERIFIED"
    check_result(kind, outcome)
    assert api.writes() == [WRITE_METHOD[kind]]


def test_the_result_contract_refuses_a_wrong_observed_object():
    for operation, result in (
        ("create", {"observed_list_id": str(LIST)}),
        ("reorder", {"observed_policy_id": str(FIRST)}),
        ("reorder", {"observed_list_id": str(LIST)}),
        ("traffic_list_update", {"observed_policy_id": str(FIRST)}),
        ("create", {"observed_policy_id": str(FIRST), "observed_list_id": str(LIST)}),
        ("create", {"observed_policy_id": "text"}),
        ("create", {"note": "x"}),
    ):
        with pytest.raises(ValueError):
            check_result(operation, {"state": "succeeded", "code": "X_Y"} | result)
    with pytest.raises(ValueError):
        check_result("create", {"state": "done", "code": "UNIFI_VERIFIED"})
    with pytest.raises(ValueError):
        check_result("create", {"state": "refused", "code": "lower_case"})


# --- Claims and the work queue ---------------------------------------------


def canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=True, separators=(",", ":"), sort_keys=True
    ).encode()


def claim_of(
    wire: dict[str, Any],
    key: Ed25519PrivateKey,
    *,
    request_id: UUID = REQUEST,
    shown: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The broker's claim response: a signed grant over the proposal digest."""
    now = int(time.time())
    grant = {
        "schema": "unifi-firewall-approval.v1",
        "executor": IDENTITY,
        "request_id": str(request_id),
        "issued_at": now,
        "expires_at": now + 30,
        "proposal_digest": hashlib.sha256(canonical(wire)).hexdigest(),
    }
    signature = (
        base64.urlsafe_b64encode(key.sign(canonical(grant))).rstrip(b"=").decode()
    )
    return {
        "grant": grant,
        "signature": signature,
        "proposal": wire if shown is None else shown,
    }


@pytest.mark.parametrize("kind", KINDS)
def test_a_signed_claim_of_each_operation_verifies_as_its_proposal(kind):
    controller, _ = world()
    proposal = PREVIEWS[kind](controller)
    key = Ed25519PrivateKey.generate()
    claim = claim_of(PROPOSAL_ADAPTER.dump_python(proposal, mode="json"), key)
    verified, expires_at = verify_claim(claim, REQUEST, IDENTITY, key.public_key())
    assert verified == proposal
    assert expires_at == claim["grant"]["expires_at"]


def test_a_claim_of_an_unknown_operation_is_refused_even_when_signed():
    key = Ed25519PrivateKey.generate()
    wire = wire_of("traffic_list_delete") | {"operation": "traffic_list_replace"}
    with pytest.raises(UniFiApiError, match="UNIFI_GRANT_REFUSED"):
        verify_claim(claim_of(wire, key), REQUEST, IDENTITY, key.public_key())


@pytest.mark.parametrize("kind", ["reorder", "traffic_list_update"])
def test_a_proposal_changed_after_signing_is_refused(kind):
    key = Ed25519PrivateKey.generate()
    wire = wire_of(kind)
    changed = wire | {"reason": "Another reason"}
    with pytest.raises(UniFiApiError, match="UNIFI_GRANT_REFUSED"):
        verify_claim(
            claim_of(wire, key, shown=changed), REQUEST, IDENTITY, key.public_key()
        )


class QueueBroker:
    """The broker's executor routes, with a queue held in memory."""

    def __init__(
        self,
        claims: dict[UUID, dict[str, Any]] | None = None,
        recoveries: dict[UUID, Any] | None = None,
    ) -> None:
        self.claims = claims or {}
        self.recoveries = recoveries or {}
        self.reported: dict[UUID, dict[str, Any]] = {}

    def work(self) -> tuple[list[UUID], list[UUID]]:
        return list(self.claims), list(self.recoveries)

    def claim(self, request_id: UUID) -> dict[str, Any]:
        return self.claims[request_id]

    def recovery(self, request_id: UUID) -> Any:
        return self.recoveries[request_id]

    def report(self, request_id: UUID, result: dict[str, Any]) -> None:
        self.reported[request_id] = result


@pytest.mark.parametrize("kind", KINDS)
def test_the_executor_applies_a_claim_and_reports_what_the_broker_accepts(kind):
    controller, api = world()
    key = Ed25519PrivateKey.generate()
    proposal = PREVIEWS[kind](controller)
    queue = QueueBroker(
        {REQUEST: claim_of(PROPOSAL_ADAPTER.dump_python(proposal, mode="json"), key)}
    )
    assert run_ready(queue, controller, IDENTITY, key.public_key()) == 0
    reported = queue.reported[REQUEST]
    assert reported["state"] == "succeeded"
    check_result(kind, reported)
    assert len(api.calls) == 1


@pytest.mark.parametrize("kind", KINDS)
def test_the_executor_reconciles_a_consumed_claim_by_reads_only(kind):
    controller, api = world()
    proposal = PREVIEWS[kind](controller)
    queue = QueueBroker(recoveries={REQUEST: proposal})
    key = Ed25519PrivateKey.generate().public_key()
    assert run_ready(queue, controller, IDENTITY, key) == 0
    unapplied = queue.reported[REQUEST]
    assert unapplied["state"] == "uncertain"
    check_result(kind, unapplied)
    assert api.calls == []
    # Once the controller holds the approved state, a claim that is not a create
    # reads back as verified. A create cannot name the object it made.
    approved(controller, proposal)
    writes = len(api.calls)
    outcome = reconcile(controller, proposal)
    check_result(kind, outcome)
    assert outcome["state"] == ("uncertain" if kind.endswith("create") else "succeeded")
    assert len(api.calls) == writes


def test_an_unverifiable_claim_is_counted_and_reports_nothing(capsys):
    key = Ed25519PrivateKey.generate()
    wire = wire_of("traffic_list_delete") | {"operation": "traffic_list_replace"}
    controller, api = world()
    queue = QueueBroker({REQUEST: claim_of(wire, key)})
    assert run_ready(queue, controller, IDENTITY, key.public_key()) == 1
    assert queue.reported == {}
    assert api.calls == []
    assert f"UniFi request {REQUEST}: UNIFI_GRANT_REFUSED" in capsys.readouterr().err


# --- The request scope covers the new tools ---------------------------------

INSPECTION_TOOLS = {
    "unifi_config_map",
    "unifi_active_clients",
    "unifi_firewall_policies",
    "unifi_trace_endpoint",
}
REQUESTS = {
    "unifi_firewall_create_request": {
        "site_id": str(SITE),
        "rule": NEW_RULE.model_dump(mode="json"),
        "reason": "Create a rule",
    },
    "unifi_firewall_update_request": {
        "site_id": str(SITE),
        "policy_id": str(FIRST),
        "edit": {"enabled": True},
        "reason": "Enable a rule",
    },
    "unifi_firewall_delete_request": {
        "site_id": str(SITE),
        "policy_id": str(SECOND),
        "reason": "Remove a rule",
    },
    "unifi_firewall_reorder_request": {
        "site_id": str(SITE),
        "source_zone": str(SOURCE),
        "destination_zone": str(DESTINATION),
        "order": SWAPPED.model_dump(mode="json"),
        "reason": "Swap two rules",
    },
    "unifi_traffic_list_create_request": {
        "site_id": str(SITE),
        "traffic_list": V6_ADDRESSES,
        "reason": "Create a list",
    },
    "unifi_traffic_list_update_request": {
        "site_id": str(SITE),
        "list_id": str(LIST),
        "traffic_list": WIDER,
        "reason": "Widen a list",
    },
    "unifi_traffic_list_delete_request": {
        "site_id": str(SITE),
        "list_id": str(LIST),
        "reason": "Remove a list",
    },
}


def test_only_the_request_token_reaches_the_policy_ordering_and_list_tools():
    controller, api = world()
    broker = CapturingBroker()
    read_token, request_token = "a" * 32, "b" * 32
    server = create_server(
        api,
        auth=_ConfiguredTokens(read_token, request_token),
        approval=(controller, broker),
    )
    app = server.http_app(path="/mcp", stateless_http=True)

    def local_transport(**kwargs: Any) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), **kwargs)

    def client(token: str) -> Client:
        return Client(
            StreamableHttpTransport(
                "http://mcp.example.test/mcp",
                headers={"Authorization": f"Bearer {token}"},
                httpx_client_factory=local_transport,
            )
        )

    async def verify() -> None:
        async with app.router.lifespan_context(app):
            async with client(read_token) as reader:
                assert {tool.name for tool in await reader.list_tools()} == (
                    INSPECTION_TOOLS
                )
                for name, arguments in REQUESTS.items():
                    with pytest.raises(ToolError):
                        await reader.call_tool(name, arguments)
                assert broker.submitted == []
            async with client(request_token) as requester:
                assert {tool.name for tool in await requester.list_tools()} == (
                    INSPECTION_TOOLS | set(REQUESTS) | {"unifi_firewall_request_status"}
                )
                for name, arguments in REQUESTS.items():
                    await requester.call_tool(name, arguments)

    asyncio.run(verify())
    assert [proposal.operation for proposal in broker.submitted] == KINDS
    assert api.calls == []
