from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from uuid import UUID

import pytest
from fastmcp.exceptions import ToolError
from pydantic import ValidationError
from synthetic_controller import (
    ADDRESSES,
    DESTINATION,
    FIRST,
    LIST,
    LISTS,
    NEW_LIST,
    OTHER_LIST,
    OTHER_SITE,
    OTHER_ZONE,
    PORTS,
    SECOND,
    SENTINEL_INDEX,
    SITE,
    SOURCE,
    TARGET,
    THIRD,
    V6_ADDRESSES,
    SyntheticController,
    approval_server,
    approved,
    call_tool,
    fixture,
    policy,
    run,
    stored_list,
    user_policies,
)

from unifi_agent_mcp.executor import reconcile
from unifi_agent_mcp.firewall import (
    PROPOSAL_ADAPTER,
    FirewallController,
    PolicyScope,
    TrafficListProposal,
)
from unifi_agent_mcp.network_api import MAX_ITEMS_PER_FAMILY, UniFiApiError
from unifi_agent_mcp.traffic_lists import (
    TrafficListBody,
    canonical_list,
    list_items_normalized,
    scan_references,
)

LIST_PATH = f"{LISTS}/{LIST}"
REFERENCED = "UNIFI_TRAFFIC_LIST_REFERENCED"
SCAN_INCOMPLETE = "UNIFI_SCAN_INCOMPLETE"
RENAMED = ADDRESSES | {"name": "Renamed hosts"}
WIDER = ADDRESSES | {
    "items": ADDRESSES["items"] + [{"type": "IP_ADDRESS", "value": "192.0.2.11"}]
}
RENAMED_AND_WIDER = WIDER | {"name": "Renamed hosts"}
SUCCEEDED = {
    "state": "succeeded",
    "code": "UNIFI_VERIFIED",
    "observed_list_id": str(LIST),
}
UNVERIFIED = {
    "state": "uncertain",
    "code": "UNIFI_READBACK_UNVERIFIED",
    "observed_list_id": str(LIST),
}


def refused(code: str) -> dict[str, Any]:
    return {"state": "refused", "code": code, "observed_list_id": None}


def body(fields: dict[str, Any]) -> TrafficListBody:
    return TrafficListBody.model_validate(fields)


def numbered(number: int) -> UUID:
    return UUID(f"a4000000-0000-4000-8000-{number:012x}")


def held(
    fields: dict[str, Any] = ADDRESSES, **scope: Any
) -> tuple[FirewallController, SyntheticController]:
    """A controller that holds one list, which no policy references."""
    controller, api = fixture(**scope)
    api.lists[str(LIST)] = stored_list(LIST, fields)
    user_policies(api, FIRST, SECOND)
    return controller, api


def update(controller: FirewallController, fields: dict[str, Any]) -> Any:
    return controller.list_update_preview(SITE, LIST, body(fields), "Change the list")


def delete(controller: FirewallController) -> Any:
    return controller.list_delete_preview(SITE, LIST, "Remove the list")


def create(controller: FirewallController, fields: dict[str, Any]) -> Any:
    return controller.list_create_preview(SITE, body(fields), "Create a list")


def preview_of(controller: FirewallController, operation: str) -> Any:
    return update(controller, WIDER) if operation == "update" else delete(controller)


# --- The list body ----------------------------------------------------------


@pytest.mark.parametrize(
    "fields", [ADDRESSES, PORTS, V6_ADDRESSES], ids=["ipv4", "ports", "ipv6"]
)
def test_a_supported_body_is_its_own_canonical_form(fields):
    assert canonical_list(fields) == fields


def test_a_body_is_validated_into_canonical_text():
    assert canonical_list(
        {
            "name": "  Padded  ",
            "type": "IPV6_ADDRESSES",
            "items": [
                {"type": "IP_ADDRESS", "value": "2001:DB8:0:0:0:0:0:10"},
                {"type": "SUBNET", "value": "2001:DB8:1:0::/48"},
            ],
        }
    ) == {
        "name": "Padded",
        "type": "IPV6_ADDRESSES",
        "items": [
            {"type": "IP_ADDRESS", "value": "2001:db8::10"},
            {"type": "SUBNET", "value": "2001:db8:1::/48"},
        ],
    }


def of_type(list_type: str, *items: dict[str, Any]) -> dict[str, Any]:
    return {"name": "Synthetic list", "type": list_type, "items": list(items)}


HOST = {"type": "IP_ADDRESS", "value": "192.0.2.10"}
HOST_V6 = {"type": "IP_ADDRESS", "value": "2001:db8::10"}
HTTPS = {"type": "PORT_NUMBER", "value": 443}
INVALID_BODIES = {
    "an empty name": (ADDRESSES | {"name": ""}, "at least 1 character"),
    "a blank name": (ADDRESSES | {"name": "   "}, "at least 1 character"),
    "a long name": (ADDRESSES | {"name": "n" * 129}, "at most 128 characters"),
    "an unknown type": (ADDRESSES | {"type": "MACS"}, "'PORTS', 'IPV4_ADDRESSES' or"),
    "no items": (ADDRESSES | {"items": []}, "at least 1 item"),
    "too many items": (
        of_type(
            "PORTS", *({"type": "PORT_NUMBER", "value": n} for n in range(1, 2002))
        ),
        "at most 2000 items",
    ),
    "an unknown item type": (
        of_type("IPV4_ADDRESSES", {"type": "DOMAIN", "value": "a.test"}),
        "Input tag 'DOMAIN'",
    ),
    "an extra item field": (
        of_type("IPV4_ADDRESSES", HOST | {"note": "x"}),
        "Extra inputs are not permitted",
    ),
    "an extra body field": (
        ADDRESSES | {"id": str(LIST)},
        "Extra inputs are not permitted",
    ),
    "a repeated address": (
        of_type(
            "IPV6_ADDRESSES",
            HOST_V6,
            {"type": "IP_ADDRESS", "value": "2001:DB8:0::10"},
        ),
        "must be unique",
    ),
    "a subnet with host bits": (
        of_type("IPV4_ADDRESSES", {"type": "SUBNET", "value": "192.0.2.5/24"}),
        "host bits set",
    ),
    "a scoped IPv6 address": (
        of_type("IPV6_ADDRESSES", {"type": "IP_ADDRESS", "value": "fe80::1%eth0"}),
        "scoped IPv6 address",
    ),
    "a scoped IPv6 subnet": (
        of_type("IPV6_ADDRESSES", {"type": "SUBNET", "value": "fe80::%eth0/64"}),
        "scoped IPv6 network",
    ),
    "a scoped address in a range": (
        of_type(
            "IPV4_ADDRESSES",
            {"type": "IP_ADDRESS_RANGE", "start": "fe80::1%eth0", "stop": "fe80::2"},
        ),
        "scoped IPv6 address",
    ),
    "an IPv6 address in an IPv4 list": (
        of_type("IPV4_ADDRESSES", HOST_V6),
        "does not fit IPV4_ADDRESSES",
    ),
    "an IPv4 address in an IPv6 list": (
        of_type("IPV6_ADDRESSES", HOST),
        "does not fit IPV6_ADDRESSES",
    ),
    "an IPv4 subnet in an IPv6 list": (
        of_type("IPV6_ADDRESSES", {"type": "SUBNET", "value": "198.51.100.0/24"}),
        "does not fit IPV6_ADDRESSES",
    ),
    "an IPv6 range": (
        of_type(
            "IPV6_ADDRESSES",
            {"type": "IP_ADDRESS_RANGE", "start": "2001:db8::1", "stop": "2001:db8::9"},
        ),
        "does not take an address range",
    ),
    "a port in an address list": (
        of_type("IPV4_ADDRESSES", HTTPS),
        "does not take port items",
    ),
    "an address in a ports list": (of_type("PORTS", HOST), "takes port items only"),
    "port zero": (
        of_type("PORTS", {"type": "PORT_NUMBER", "value": 0}),
        "greater than or equal to 1",
    ),
    "port 65536": (
        of_type("PORTS", {"type": "PORT_NUMBER", "value": 65536}),
        "less than or equal to 65535",
    ),
    "a text port": (
        of_type("PORTS", {"type": "PORT_NUMBER", "value": "443"}),
        "valid integer",
    ),
    "a boolean port": (
        of_type("PORTS", {"type": "PORT_NUMBER", "value": True}),
        "valid integer",
    ),
    "a reversed port range": (
        of_type("PORTS", {"type": "PORT_NUMBER_RANGE", "start": 90, "stop": 80}),
        "must not stop below its start",
    ),
    "a reversed address range": (
        of_type(
            "IPV4_ADDRESSES",
            {"type": "IP_ADDRESS_RANGE", "start": "192.0.2.9", "stop": "192.0.2.1"},
        ),
        "must not stop below its start",
    ),
    "a range across families": (
        of_type(
            "IPV4_ADDRESSES",
            {"type": "IP_ADDRESS_RANGE", "start": "192.0.2.1", "stop": "2001:db8::1"},
        ),
        "one address family",
    ),
}


@pytest.mark.parametrize(
    ("fields", "message"), list(INVALID_BODIES.values()), ids=list(INVALID_BODIES)
)
def test_a_body_outside_the_supported_profile_is_refused(fields, message):
    with pytest.raises(ValidationError, match=message):
        canonical_list(fields)


def test_the_largest_supported_list_validates():
    items = [{"type": "PORT_NUMBER", "value": n} for n in range(1, 2001)]
    assert len(canonical_list(of_type("PORTS", *items))["items"]) == 2000


def test_list_members_compare_without_order_or_address_spelling():
    left = [HOST_V6, {"type": "SUBNET", "value": "198.51.100.0/24"}]
    right = [
        {"type": "SUBNET", "value": "198.51.100.0/24"},
        {"type": "IP_ADDRESS", "value": "2001:DB8:0::10"},
    ]
    assert list_items_normalized(left) == list_items_normalized(right)
    assert list_items_normalized(left) != list_items_normalized(left[:1])


# --- The reference scan -----------------------------------------------------


def paged(*policies: dict[str, Any]) -> SyntheticController:
    """A controller that returns two policies per page."""
    api = SyntheticController()
    api.policies = list(policies)
    api.page_cap = 2
    return api


def found(api: SyntheticController) -> list[str]:
    return [item["id"] for item in scan_references(api, SITE, LIST)]


def test_the_scan_reads_every_page_and_returns_the_referencing_policies():
    api = paged(
        policy(numbered(1)),
        policy(numbered(2)),
        policy(numbered(3)),
        policy(numbered(4), uses=LIST),
        policy(numbered(5), uses_on_destination=LIST),
        policy(numbered(6)),
    )
    assert found(api) == [str(numbered(4)), str(numbered(5))]
    assert api.policy_queries == [
        {"offset": 0, "limit": 200},
        {"offset": 2, "limit": 200},
        {"offset": 4, "limit": 200},
    ]


def test_the_scan_of_a_site_without_policies_reads_one_page():
    api = paged()
    assert found(api) == []
    assert api.policy_queries == [{"offset": 0, "limit": 200}]


def test_the_scan_matches_a_reference_at_any_depth_and_in_any_case():
    nested = policy(FIRST) | {
        "futureField": [{"inner": {"trafficMatchingListId": str(LIST).upper()}}]
    }
    assert found(paged(nested)) == [str(FIRST)]


def test_the_scan_ignores_other_lists_and_text_that_only_looks_like_a_reference():
    lookalike = policy(FIRST) | {
        "name": str(LIST),
        "note": {"trafficMatchingListId": 5},
        "other": {"trafficMatchingListId": str(OTHER_LIST)},
        "key": {"id": str(LIST)},
    }
    assert found(paged(lookalike, policy(SECOND, uses=OTHER_LIST))) == []


def test_the_scan_covers_the_largest_supported_site():
    api = SyntheticController()
    last = MAX_ITEMS_PER_FAMILY - 1
    api.policies = [policy(numbered(n)) for n in range(last)]
    api.policies.append(policy(numbered(last), uses=LIST))
    assert found(api) == [str(numbered(last))]
    assert len(api.policy_queries) == 10


def on_page(number: int, change: Callable[[dict[str, Any]], object]) -> Callable:
    """A page shaper that changes one page and returns the others as they are."""

    def shape(page_number: int, page: dict[str, Any]) -> dict[str, Any]:
        if page_number == number:
            change(page)
        return page

    return shape


def lose_the_page(_page: dict[str, Any]) -> None:
    raise UniFiApiError("UNIFI_UPSTREAM_UNAVAILABLE", "controller down")


SCAN_FAILURES = {
    "an API error on the first page": on_page(1, lose_the_page),
    "an API error on a later page": on_page(2, lose_the_page),
    "a missing total": on_page(1, lambda page: page.pop("totalCount")),
    "a missing total on a later page": on_page(2, lambda page: page.pop("totalCount")),
    "a text total": on_page(1, lambda page: page.update(totalCount="6")),
    "a boolean total": on_page(1, lambda page: page.update(totalCount=True)),
    "a negative total": on_page(1, lambda page: page.update(totalCount=-1)),
    "a fractional total": on_page(1, lambda page: page.update(totalCount=6.0)),
    "a total that grows": on_page(2, lambda page: page.update(totalCount=7)),
    "a total that shrinks": on_page(2, lambda page: page.update(totalCount=5)),
    "a total above the supported size": on_page(
        1, lambda page: page.update(totalCount=MAX_ITEMS_PER_FAMILY + 1)
    ),
    "an empty page before the total": on_page(2, lambda page: page.update(data=[])),
    "a page without a policy list": on_page(2, lambda page: page.update(data={})),
    "a page without data": on_page(1, lambda page: page.pop("data")),
    "a member that is not an object": on_page(
        2, lambda page: page["data"].append("text")
    ),
    "a member without an ID": on_page(2, lambda page: page["data"][0].pop("id")),
    "a member with a numeric ID": on_page(2, lambda page: page["data"][0].update(id=7)),
    "a policy that repeats on a later page": on_page(
        2, lambda page: page["data"][0].update(id=str(numbered(1)))
    ),
    "more policies than the total": on_page(1, lambda page: page.update(totalCount=1)),
}


def six_policies() -> SyntheticController:
    return paged(*(policy(numbered(n), uses=LIST) for n in range(1, 7)))


@pytest.mark.parametrize("shape", list(SCAN_FAILURES.values()), ids=list(SCAN_FAILURES))
def test_an_incomplete_scan_fails_instead_of_reporting_no_reference(shape):
    api = six_policies()
    api.shape_page = shape
    with pytest.raises(UniFiApiError, match=SCAN_INCOMPLETE):
        scan_references(api, SITE, LIST)


def test_a_scan_that_hides_the_upstream_error_detail():
    api = six_policies()
    api.shape_page = SCAN_FAILURES["an API error on a later page"]
    with pytest.raises(UniFiApiError) as error:
        scan_references(api, SITE, LIST)
    assert error.value.code == SCAN_INCOMPLETE
    assert "controller down" not in str(error.value)


def test_a_scan_of_the_unmodified_fixture_is_complete():
    assert found(six_policies()) == [str(numbered(n)) for n in range(1, 7)]


# --- Create -----------------------------------------------------------------


def test_a_create_previews_a_canonical_body_and_posts_it_once():
    controller, api = fixture()
    proposal = create(
        controller,
        {
            "name": " Hosts ",
            "type": "IPV6_ADDRESSES",
            "items": [{"type": "IP_ADDRESS", "value": "2001:DB8::10"}],
        },
    )
    expected = {
        "name": "Hosts",
        "type": "IPV6_ADDRESSES",
        "items": [{"type": "IP_ADDRESS", "value": "2001:db8::10"}],
    }
    assert proposal.operation == "traffic_list_create"
    assert (proposal.site_id, proposal.list_id, proposal.before) == (SITE, None, None)
    assert proposal.after == expected
    assert (api.reads, api.calls) == ([], [])
    assert approved(controller, proposal) == {
        "state": "succeeded",
        "code": "UNIFI_VERIFIED",
        "observed_list_id": str(NEW_LIST),
    }
    assert api.calls == [("POST", LISTS, None, expected)]
    assert api.lists[str(NEW_LIST)] == stored_list(NEW_LIST, expected)


def reshaped(stored: dict[str, Any]) -> dict[str, Any]:
    """A list as a controller may store it: members reordered, addresses respelled."""
    items = [dict(item) for item in reversed(stored["items"])]
    for item in items:
        if item["type"] == "IP_ADDRESS":
            item["value"] = item["value"].upper()
    return stored | {"items": items}


def test_a_create_is_read_back_without_depending_on_order_or_spelling():
    controller, api = fixture()
    api.rewrite_list = reshaped
    proposal = create(controller, V6_ADDRESSES)
    assert approved(controller, proposal)["state"] == "succeeded"
    assert api.lists[str(NEW_LIST)]["items"][1] == {
        "type": "IP_ADDRESS",
        "value": "2001:DB8::10",
    }


def test_a_create_that_the_controller_stored_differently_is_uncertain():
    controller, api = fixture()
    api.rewrite_list = lambda stored: stored | {"name": "Another name"}
    outcome = approved(controller, create(controller, ADDRESSES))
    assert outcome == {
        "state": "uncertain",
        "code": "UNIFI_READBACK_UNVERIFIED",
        "observed_list_id": str(NEW_LIST),
    }
    assert api.writes() == ["POST"]


@pytest.mark.parametrize(
    "knob", ["omit_created_id", "null_created_id", "lose_response", "write_error"]
)
def test_a_create_without_a_known_list_ID_is_uncertain_and_never_repeated(knob):
    controller, api = fixture()
    setattr(
        api,
        knob,
        UniFiApiError("UNIFI_UPSTREAM_UNAVAILABLE", "down")
        if knob == "write_error"
        else True,
    )
    assert approved(controller, create(controller, ADDRESSES)) == {
        "state": "uncertain",
        "code": "UNIFI_READBACK_UNVERIFIED",
        "observed_list_id": None,
    }
    assert api.writes() == ["POST"]


def test_a_create_needs_its_site_in_the_list_scope():
    strict, strict_api = fixture(traffic_list_sites=[OTHER_SITE])
    with pytest.raises(UniFiApiError, match="UNIFI_TARGET_REFUSED"):
        create(strict, ADDRESSES)
    requester, _ = fixture()
    assert run(strict, create(requester, ADDRESSES)) == refused("UNIFI_TARGET_REFUSED")
    assert (strict_api.reads, strict_api.calls) == ([], [])


def test_a_scope_without_list_sites_refuses_every_list_operation():
    controller, api = held(traffic_list_sites=[])
    for attempt in (
        lambda: create(controller, ADDRESSES),
        lambda: update(controller, WIDER),
        lambda: delete(controller),
    ):
        with pytest.raises(UniFiApiError, match="UNIFI_TARGET_REFUSED"):
            attempt()
    assert (api.reads, api.calls) == ([], [])


FORGED_CREATES = {
    "a body that is not canonical": (
        lambda proposal: {
            "after": proposal.after
            | {"items": [{"type": "IP_ADDRESS", "value": "2001:DB8::10"}]}
        },
        "UNIFI_TARGET_REFUSED",
    ),
    "a body outside the supported profile": (
        lambda proposal: {
            "after": proposal.after
            | {
                "items": [
                    {
                        "type": "IP_ADDRESS_RANGE",
                        "start": "2001:db8::1",
                        "stop": "2001:db8::9",
                    }
                ]
            }
        },
        "UNIFI_RULE_UNSUPPORTED",
    ),
    "a list ID": (lambda proposal: {"list_id": LIST}, "UNIFI_TARGET_REFUSED"),
    "a current state": (
        lambda proposal: {"before": stored_list(LIST, V6_ADDRESSES)},
        "UNIFI_TARGET_REFUSED",
    ),
    "no body": (lambda proposal: {"after": None}, "UNIFI_TARGET_REFUSED"),
}


@pytest.mark.parametrize(
    ("forge", "code"), list(FORGED_CREATES.values()), ids=list(FORGED_CREATES)
)
def test_the_executor_refuses_a_forged_create(forge, code):
    controller, api = fixture()
    proposal = create(controller, V6_ADDRESSES)
    assert run(controller, proposal.model_copy(update=forge(proposal))) == refused(code)
    assert api.calls == []


# --- Update -----------------------------------------------------------------


def test_an_update_previews_the_current_list_and_puts_the_replacement():
    controller, api = held()
    proposal = update(controller, RENAMED_AND_WIDER)
    assert proposal.operation == "traffic_list_update"
    assert proposal.list_id == LIST
    assert proposal.before == stored_list(LIST, ADDRESSES)
    assert proposal.after == RENAMED_AND_WIDER
    assert api.calls == []
    assert approved(controller, proposal) == SUCCEEDED
    assert api.calls == [("PUT", LIST_PATH, None, RENAMED_AND_WIDER)]
    assert api.lists[str(LIST)] == stored_list(LIST, RENAMED_AND_WIDER)
    # The preview and the executor's re-check each scanned the policies once.
    assert len(api.policy_queries) == 2


@pytest.mark.parametrize(
    "fields", [RENAMED, WIDER, RENAMED_AND_WIDER], ids=["name", "items", "both"]
)
def test_an_update_may_change_the_name_or_the_members(fields):
    controller, api = held()
    assert approved(controller, update(controller, fields)) == SUCCEEDED
    assert api.lists[str(LIST)] == stored_list(LIST, fields)


UPPERCASE_V6 = V6_ADDRESSES | {
    "items": [
        {"type": "IP_ADDRESS", "value": "2001:DB8::10"},
        V6_ADDRESSES["items"][1],
    ]
}
NO_CHANGE = {
    "the same body": (ADDRESSES, ADDRESSES),
    "the same members in another order": (
        ADDRESSES,
        ADDRESSES | {"items": list(reversed(ADDRESSES["items"]))},
    ),
    "the same addresses in another spelling": (UPPERCASE_V6, V6_ADDRESSES),
}


@pytest.mark.parametrize(
    ("stored", "requested"), list(NO_CHANGE.values()), ids=list(NO_CHANGE)
)
def test_an_update_that_changes_nothing_is_refused(stored, requested):
    controller, api = held(stored)
    with pytest.raises(UniFiApiError, match="UNIFI_INPUT_INVALID.*does not change"):
        update(controller, requested)
    assert api.calls == []


def test_an_update_cannot_change_the_list_type():
    controller, api = held()
    with pytest.raises(UniFiApiError, match="UNIFI_INPUT_INVALID.*type"):
        update(controller, PORTS)
    assert api.calls == []


def test_an_update_of_a_missing_list_keeps_the_controller_error():
    controller, _ = held()
    with pytest.raises(UniFiApiError, match="UNIFI_API_UNSUPPORTED"):
        controller.list_update_preview(SITE, OTHER_LIST, body(WIDER), "Change")
    with pytest.raises(UniFiApiError, match="UNIFI_API_UNSUPPORTED"):
        controller.list_delete_preview(SITE, OTHER_LIST, "Remove")


def without(fields: dict[str, Any], key: str) -> dict[str, Any]:
    return {name: value for name, value in fields.items() if name != key}


UNREADABLE_LISTS = {
    "a list without items": without(stored_list(LIST, ADDRESSES), "items"),
    "a list without a name": without(stored_list(LIST, ADDRESSES), "name"),
    "a list with a numeric name": stored_list(LIST, ADDRESSES | {"name": 7}),
    "a list that names another ID": stored_list(OTHER_LIST, ADDRESSES),
    "a list without an ID": without(stored_list(LIST, ADDRESSES), "id"),
}
UNSUPPORTED_LISTS = {
    "a list of an unknown type": ADDRESSES | {"type": "MACS"},
    "an IPv6 list that holds a range": V6_ADDRESSES
    | {
        "items": [
            {"type": "IP_ADDRESS_RANGE", "start": "2001:db8::1", "stop": "2001:db8::9"}
        ]
    },
    "a subnet with host bits": ADDRESSES
    | {"items": [{"type": "SUBNET", "value": "192.0.2.5/24"}]},
    "a list without members": ADDRESSES | {"items": []},
}


@pytest.mark.parametrize(
    "stored", list(UNREADABLE_LISTS.values()), ids=list(UNREADABLE_LISTS)
)
def test_a_list_the_projection_cannot_read_is_unsupported(stored):
    controller, api = held()
    api.lists[str(LIST)] = stored
    with pytest.raises(UniFiApiError, match="UNIFI_RULE_UNSUPPORTED"):
        update(controller, WIDER)
    with pytest.raises(UniFiApiError, match="UNIFI_RULE_UNSUPPORTED"):
        delete(controller)
    assert api.calls == []


@pytest.mark.parametrize(
    "fields", list(UNSUPPORTED_LISTS.values()), ids=list(UNSUPPORTED_LISTS)
)
def test_a_list_outside_the_replacement_profile_cannot_be_updated(fields):
    controller, api = held(fields)
    with pytest.raises(UniFiApiError, match="UNIFI_RULE_UNSUPPORTED"):
        update(controller, WIDER)
    assert api.calls == []


def test_a_list_outside_the_replacement_profile_can_still_be_deleted():
    odd = ADDRESSES | {"items": [{"type": "SUBNET", "value": "192.0.2.5/24"}]}
    controller, api = held(odd)
    proposal = delete(controller)
    assert proposal.before == stored_list(LIST, odd)
    assert approved(controller, proposal) == SUCCEEDED
    assert str(LIST) not in api.lists


# --- Which policies a list change may reach ---------------------------------

IN_SCOPE_USERS = {
    "an enabled policy of a configured zone pair": policy(
        THIRD, enabled=True, uses=LIST
    ),
    "a disabled policy of a configured zone pair": policy(THIRD, uses=LIST),
    "a port selector of a configured zone pair": policy(
        THIRD, uses_on_destination=LIST
    ),
}
UNCOVERED_USERS = {
    "a policy of another source zone": (
        policy(THIRD, source=OTHER_ZONE, uses=LIST),
        {},
    ),
    "a policy of another destination zone": (
        policy(THIRD, destination=OTHER_ZONE, uses=LIST),
        {},
    ),
    "a policy that names no zone pair": (
        policy(THIRD)
        | {"source": "text", "future": {"trafficMatchingListId": str(LIST)}},
        {},
    ),
    "a protected policy of a configured zone pair": (
        policy(THIRD, uses=LIST),
        {"protected_policy_ids": {THIRD}},
    ),
}
SYSTEM_USERS = {
    "a system-defined policy": policy(THIRD, origin="SYSTEM_DEFINED", uses=LIST),
    "a derived policy": policy(THIRD, origin="DERIVED", uses=LIST),
    "a policy at the default index": policy(THIRD, index=SENTINEL_INDEX, uses=LIST),
    "a policy without metadata": without(policy(THIRD, uses=LIST), "metadata"),
}


def with_users(
    api: SyntheticController, *users: dict[str, Any], second_page: bool
) -> None:
    api.policies = [policy(FIRST), *users]
    api.page_cap = 1 if second_page else 200


@pytest.mark.parametrize(
    "second_page", [False, True], ids=["first page", "second page"]
)
@pytest.mark.parametrize(
    "referrer", list(IN_SCOPE_USERS.values()), ids=list(IN_SCOPE_USERS)
)
def test_an_update_may_reach_user_policies_of_the_configured_zone_pairs(
    referrer, second_page
):
    controller, api = held()
    with_users(api, referrer, second_page=second_page)
    assert approved(controller, update(controller, WIDER)) == SUCCEEDED


@pytest.mark.parametrize(
    "second_page", [False, True], ids=["first page", "second page"]
)
@pytest.mark.parametrize(
    ("referrer", "scope"), list(UNCOVERED_USERS.values()), ids=list(UNCOVERED_USERS)
)
def test_an_update_may_not_reach_a_policy_the_scope_does_not_cover(
    referrer, scope, second_page
):
    controller, api = held(**scope)
    with_users(api, referrer, second_page=second_page)
    with pytest.raises(UniFiApiError, match=REFERENCED):
        update(controller, WIDER)
    assert api.calls == []


@pytest.mark.parametrize(
    ("referrer", "scope"),
    list(UNCOVERED_USERS.values())[:2] + [list(UNCOVERED_USERS.values())[3]],
    ids=["another source zone", "another destination zone", "a protected policy"],
)
def test_the_operator_accepts_a_policy_by_naming_it_for_one_list(referrer, scope):
    cases = [
        ({LIST: {THIRD}}, True),
        ({LIST: {THIRD, FIRST}}, True),
        ({LIST: {FIRST}}, False),
        ({OTHER_LIST: {THIRD}}, False),
        ({}, False),
    ]
    for exceptions, accepted in cases:
        controller, api = held(traffic_list_exceptions=exceptions, **scope)
        with_users(api, referrer, second_page=False)
        if accepted:
            assert update(controller, WIDER).operation == "traffic_list_update"
        else:
            with pytest.raises(UniFiApiError, match=REFERENCED):
                update(controller, WIDER)


def test_a_policy_with_an_unreadable_ID_is_never_accepted():
    controller, api = held(traffic_list_exceptions={LIST: {THIRD}})
    with_users(
        api,
        policy(THIRD, source=OTHER_ZONE, uses=LIST) | {"id": "text"},
        second_page=False,
    )
    with pytest.raises(UniFiApiError, match=REFERENCED):
        update(controller, WIDER)


@pytest.mark.parametrize(
    "referrer", list(SYSTEM_USERS.values()), ids=list(SYSTEM_USERS)
)
def test_a_system_policy_is_never_accepted_for_an_update(referrer):
    controller, api = held(traffic_list_exceptions={LIST: {THIRD}})
    with_users(api, referrer, second_page=False)
    with pytest.raises(UniFiApiError, match=REFERENCED):
        update(controller, WIDER)
    assert api.calls == []


def test_one_refused_policy_among_accepted_ones_refuses_the_update():
    controller, api = held()
    with_users(
        api,
        policy(SECOND, uses=LIST),
        policy(THIRD, source=OTHER_ZONE, uses=LIST),
        second_page=False,
    )
    with pytest.raises(UniFiApiError, match=REFERENCED):
        update(controller, WIDER)


EVERY_USER = (
    list(IN_SCOPE_USERS.values())
    + [referrer for referrer, _ in UNCOVERED_USERS.values()]
    + list(SYSTEM_USERS.values())
)


@pytest.mark.parametrize(
    "second_page", [False, True], ids=["first page", "second page"]
)
@pytest.mark.parametrize("referrer", EVERY_USER)
def test_a_list_that_any_policy_references_is_never_deleted(referrer, second_page):
    controller, api = held(traffic_list_exceptions={LIST: {THIRD}})
    with_users(api, referrer, second_page=second_page)
    with pytest.raises(UniFiApiError, match=REFERENCED):
        delete(controller)
    assert api.calls == []


def test_a_disabled_policy_on_the_second_page_blocks_a_delete():
    controller, api = held()
    api.page_cap = 2
    api.policies = [
        policy(FIRST),
        policy(SECOND),
        policy(THIRD, enabled=False, uses=LIST),
    ]
    with pytest.raises(UniFiApiError, match=REFERENCED):
        delete(controller)
    assert api.policy_queries == [
        {"offset": 0, "limit": 200},
        {"offset": 2, "limit": 200},
    ]


def test_an_unreferenced_list_is_deleted_after_a_scan():
    controller, api = held()
    proposal = delete(controller)
    assert proposal.operation == "traffic_list_delete"
    assert proposal.before == stored_list(LIST, ADDRESSES)
    assert proposal.after is None
    assert approved(controller, proposal) == SUCCEEDED
    assert api.calls == [("DELETE", LIST_PATH, None, None)]
    assert str(LIST) not in api.lists
    assert len(api.policy_queries) == 2


@pytest.mark.parametrize("operation", ["update", "delete"])
@pytest.mark.parametrize(
    "failure",
    [
        "an API error on a later page",
        "a missing total",
        "an empty page before the total",
        "a total that grows",
    ],
)
def test_a_list_change_is_refused_when_the_scan_is_incomplete(operation, failure):
    controller, api = held()
    api.policies = [policy(numbered(n)) for n in range(1, 7)]
    api.page_cap = 2
    api.shape_page = SCAN_FAILURES[failure]
    with pytest.raises(UniFiApiError, match=SCAN_INCOMPLETE):
        preview_of(controller, operation)
    assert api.calls == []


# --- Execution --------------------------------------------------------------

CHANGES_AFTER_THE_PREVIEW = {
    "the name": lambda api: api.lists[str(LIST)].update(name="Edited elsewhere"),
    "the members": lambda api: api.lists[str(LIST)]["items"].append(
        {"type": "IP_ADDRESS", "value": "192.0.2.99"}
    ),
    "the member order": lambda api: api.lists[str(LIST)]["items"].reverse(),
    "the type": lambda api: api.lists[str(LIST)].update(type="PORTS"),
}


@pytest.mark.parametrize("operation", ["update", "delete"])
@pytest.mark.parametrize(
    "change",
    list(CHANGES_AFTER_THE_PREVIEW.values()),
    ids=list(CHANGES_AFTER_THE_PREVIEW),
)
def test_a_list_that_changed_since_the_preview_is_refused_before_a_write(
    operation, change
):
    controller, api = held()
    proposal = (
        update(controller, WIDER) if operation == "update" else delete(controller)
    )
    change(api)
    assert approved(controller, proposal) == refused("UNIFI_POLICY_CHANGED")
    assert api.calls == []


@pytest.mark.parametrize("operation", ["update", "delete"])
def test_a_list_that_vanished_since_the_preview_is_refused(operation):
    controller, api = held()
    proposal = (
        update(controller, WIDER) if operation == "update" else delete(controller)
    )
    del api.lists[str(LIST)]
    assert approved(controller, proposal) == refused("UNIFI_API_UNSUPPORTED")
    assert api.calls == []


def test_a_reference_that_appears_after_the_preview_stops_an_update():
    controller, api = held()
    proposal = update(controller, WIDER)
    with_users(api, policy(THIRD, source=OTHER_ZONE, uses=LIST), second_page=True)
    assert approved(controller, proposal) == refused(REFERENCED)
    assert api.calls == []


def test_a_reference_that_appears_after_the_preview_stops_a_delete():
    controller, api = held()
    proposal = delete(controller)
    with_users(api, policy(THIRD, uses=LIST), second_page=True)
    assert approved(controller, proposal) == refused(REFERENCED)
    assert api.calls == []


@pytest.mark.parametrize("operation", ["update", "delete"])
def test_a_scan_that_fails_at_execution_refuses_the_write(operation):
    controller, api = held()
    proposal = (
        update(controller, WIDER) if operation == "update" else delete(controller)
    )
    # Count the pages of the executor's own scan from one.
    api.policy_pages = 0
    api.shape_page = SCAN_FAILURES["a missing total"]
    assert approved(controller, proposal) == refused(SCAN_INCOMPLETE)
    assert api.calls == []


def test_the_executor_scope_decides_which_references_it_accepts():
    requester, api = held(traffic_list_exceptions={LIST: {THIRD}})
    with_users(api, policy(THIRD, source=OTHER_ZONE, uses=LIST), second_page=False)
    proposal = update(requester, WIDER)
    executor = FirewallController(
        api, PolicyScope(targets=[TARGET], traffic_list_sites=[SITE])
    )
    assert approved(executor, proposal) == refused(REFERENCED)
    assert api.calls == []
    assert approved(requester, proposal) == SUCCEEDED


def before_state(proposal: TrafficListProposal) -> dict[str, Any]:
    return {key: proposal.before[key] for key in ("name", "type", "items")}


FORGED_UPDATES = {
    "a replacement that changes nothing": (
        lambda proposal: {"after": before_state(proposal)},
        "UNIFI_TARGET_REFUSED",
    ),
    "a replacement that changes the type": (
        lambda proposal: {"after": PORTS},
        "UNIFI_TARGET_REFUSED",
    ),
    "a replacement that is not canonical": (
        lambda proposal: {"after": proposal.after | {"name": " Padded "}},
        "UNIFI_TARGET_REFUSED",
    ),
    "a replacement outside the supported profile": (
        lambda proposal: {
            "after": proposal.after | {"items": [{"type": "PORT_NUMBER", "value": 1}]}
        },
        "UNIFI_RULE_UNSUPPORTED",
    ),
    "no replacement": (lambda proposal: {"after": None}, "UNIFI_TARGET_REFUSED"),
    "no current state": (lambda proposal: {"before": None}, "UNIFI_TARGET_REFUSED"),
    "a delete that carries a replacement": (
        lambda proposal: {"operation": "traffic_list_delete"},
        "UNIFI_TARGET_REFUSED",
    ),
}


@pytest.mark.parametrize(
    ("forge", "code"), list(FORGED_UPDATES.values()), ids=list(FORGED_UPDATES)
)
def test_the_executor_refuses_a_forged_update(forge, code):
    controller, api = held()
    proposal = update(controller, WIDER)
    assert run(controller, proposal.model_copy(update=forge(proposal))) == refused(code)
    assert api.calls == []


def test_the_executor_refuses_a_delete_without_the_current_state():
    controller, api = held()
    proposal = delete(controller).model_copy(update={"before": None})
    assert run(controller, proposal) == refused("UNIFI_TARGET_REFUSED")
    assert api.calls == []


WRITE_OF = {"update": "PUT", "delete": "DELETE"}


@pytest.mark.parametrize("operation", ["update", "delete"])
def test_a_lost_response_is_verified_by_one_read_back(operation):
    controller, api = held()
    proposal = preview_of(controller, operation)
    api.lose_response = True
    assert approved(controller, proposal) == SUCCEEDED
    assert api.writes() == [WRITE_OF[operation]]


@pytest.mark.parametrize("operation", ["update", "delete"])
def test_a_failed_write_is_read_back_once_and_never_repeated(operation):
    controller, api = held()
    proposal = preview_of(controller, operation)
    api.write_error = UniFiApiError("UNIFI_UPSTREAM_UNAVAILABLE", "controller down")
    assert approved(controller, proposal) == UNVERIFIED
    assert api.writes() == [WRITE_OF[operation]]


@pytest.mark.parametrize("operation", ["update", "delete"])
def test_a_write_the_controller_ignores_is_uncertain(operation):
    controller, api = held()
    proposal = preview_of(controller, operation)
    api.ignore_list_writes = True
    assert approved(controller, proposal) == UNVERIFIED
    assert api.writes() == [WRITE_OF[operation]]


def test_an_update_is_read_back_without_depending_on_order_or_spelling():
    controller, api = held(V6_ADDRESSES)
    api.rewrite_list = reshaped
    proposal = update(controller, V6_ADDRESSES | {"name": "Renamed v6 hosts"})
    assert approved(controller, proposal) == SUCCEEDED
    assert api.lists[str(LIST)]["items"][0] != V6_ADDRESSES["items"][0]


@pytest.mark.parametrize(
    "stored",
    [
        lambda stored: stored | {"name": "Another name"},
        lambda stored: stored | {"items": stored["items"][:-1]},
    ],
    ids=["another name", "fewer members"],
)
def test_an_update_whose_stored_list_differs_is_uncertain(stored):
    controller, api = held()
    api.rewrite_list = stored
    assert approved(controller, update(controller, WIDER)) == UNVERIFIED


def test_a_delete_is_verified_only_by_a_missing_list():
    controller, api = held()
    proposal = delete(controller)
    api.after_write = lambda: setattr(
        api, "list_read_error", UniFiApiError("UNIFI_UPSTREAM_UNAVAILABLE", "down")
    )
    assert approved(controller, proposal) == UNVERIFIED
    assert api.writes() == ["DELETE"]


# --- Recovery ---------------------------------------------------------------


def test_a_consumed_update_claim_is_reconciled_by_reads_alone():
    controller, api = held()
    proposal = update(controller, WIDER)
    assert reconcile(controller, proposal) == UNVERIFIED
    api.lists[str(LIST)] = stored_list(LIST, WIDER)
    assert reconcile(controller, proposal) == SUCCEEDED
    assert api.calls == []


def test_a_consumed_delete_claim_is_reconciled_by_reads_alone():
    controller, api = held()
    proposal = delete(controller)
    assert reconcile(controller, proposal) == UNVERIFIED
    del api.lists[str(LIST)]
    assert reconcile(controller, proposal) == SUCCEEDED
    assert api.calls == []


def test_a_consumed_create_claim_cannot_name_its_list():
    controller, api = fixture()
    proposal = create(controller, ADDRESSES)
    api.lists[str(NEW_LIST)] = stored_list(NEW_LIST, ADDRESSES)
    assert reconcile(controller, proposal) == {
        "state": "uncertain",
        "code": "UNIFI_READBACK_UNVERIFIED",
        "observed_list_id": None,
    }
    assert api.calls == []


def test_reconciling_a_list_claim_outside_the_scope_reads_nothing():
    requester, api = held()
    proposal = update(requester, WIDER)
    api.lists[str(LIST)] = stored_list(LIST, WIDER)
    executor = FirewallController(api, PolicyScope(targets=[TARGET]))
    reads = len(api.reads)
    assert reconcile(executor, proposal) == UNVERIFIED
    assert len(api.reads) == reads


# --- The proposal and the scope file ---------------------------------------


def test_the_wire_format_of_a_list_proposal_keeps_its_fields():
    controller, _ = held()
    for proposal in (
        create(controller, ADDRESSES),
        update(controller, WIDER),
        delete(controller),
    ):
        wire = proposal.model_dump(mode="json")
        assert set(wire) == {
            "operation",
            "site_id",
            "list_id",
            "before",
            "after",
            "reason",
        }
        assert PROPOSAL_ADAPTER.validate_python(wire) == proposal
        assert PROPOSAL_ADAPTER.dump_python(proposal, mode="json") == wire


def test_a_list_proposal_model_describes_only_closed_operations():
    controller, _ = held()
    update_wire = update(controller, WIDER).model_dump(mode="json")
    create_wire = create(controller, ADDRESSES).model_dump(mode="json")
    delete_wire = delete(controller).model_dump(mode="json")
    forged = [
        update_wire | {"list_id": None},
        update_wire | {"before": None},
        update_wire | {"after": None},
        update_wire | {"after": PORTS},
        update_wire | {"after": {"name": "x", "type": "IPV4_ADDRESSES"}},
        update_wire | {"before": without(update_wire["before"], "id")},
        update_wire | {"before": update_wire["before"] | {"id": str(OTHER_LIST)}},
        create_wire | {"list_id": str(LIST)},
        create_wire | {"before": update_wire["before"]},
        create_wire | {"after": None},
        create_wire | {"after": update_wire["before"]},
        delete_wire | {"after": WIDER},
        update_wire | {"target": TARGET.model_dump(mode="json")},
        update_wire | {"operation": "traffic_list_replace"},
    ]
    for wire in forged:
        with pytest.raises(ValidationError):
            PROPOSAL_ADAPTER.validate_python(wire)


TARGET_JSON = TARGET.model_dump(mode="json")


def test_a_scope_file_may_name_only_list_sites():
    scope = PolicyScope.model_validate_json(
        json.dumps({"traffic_list_sites": [str(SITE)]})
    )
    assert scope.targets == []
    assert scope.traffic_list_sites == [SITE]
    assert scope.allow_reorder is False
    assert scope.protected_policy_ids == set()
    assert scope.traffic_list_exceptions == {}


def test_the_first_release_scope_file_still_loads():
    scope = PolicyScope.model_validate_json(
        json.dumps({"targets": [TARGET_JSON], "protected_policy_ids": [str(FIRST)]})
    )
    assert scope.targets == [TARGET]
    assert scope.protected_policy_ids == {FIRST}
    assert (scope.allow_reorder, scope.traffic_list_sites) == (False, [])


def test_list_exceptions_name_a_set_of_policies_per_list():
    scope = PolicyScope.model_validate_json(
        json.dumps(
            {
                "traffic_list_sites": [str(SITE)],
                "traffic_list_exceptions": {str(LIST): [str(THIRD), str(THIRD)]},
            }
        )
    )
    assert scope.traffic_list_exceptions == {LIST: {THIRD}}


INVALID_SCOPES = {
    "nothing": {},
    "empty targets": {"targets": []},
    "empty list sites": {"traffic_list_sites": []},
    "reordering without targets": {
        "allow_reorder": True,
        "traffic_list_sites": [str(SITE)],
    },
    "a text reorder flag": {"targets": [TARGET_JSON], "allow_reorder": "yes"},
    "an unknown field": {"targets": [TARGET_JSON], "allow_reorders": True},
    "an exception for a text list": {
        "targets": [TARGET_JSON],
        "traffic_list_exceptions": {"text": [str(THIRD)]},
    },
    "an exception for a text policy": {
        "targets": [TARGET_JSON],
        "traffic_list_exceptions": {str(LIST): ["text"]},
    },
}


@pytest.mark.parametrize(
    "fields", list(INVALID_SCOPES.values()), ids=list(INVALID_SCOPES)
)
def test_an_invalid_scope_file_is_refused(fields):
    with pytest.raises(ValidationError):
        PolicyScope.model_validate_json(json.dumps(fields))


# --- The request tools ------------------------------------------------------


def test_the_list_tools_submit_the_previewed_proposals():
    controller, api = held()
    server, broker = approval_server(controller)
    pending = {"status": "pending"}
    assert (
        call_tool(
            server,
            "unifi_traffic_list_create_request",
            {"site_id": str(SITE), "traffic_list": V6_ADDRESSES, "reason": "Create"},
        )
        == pending
    )
    assert (
        call_tool(
            server,
            "unifi_traffic_list_update_request",
            {
                "site_id": str(SITE),
                "list_id": str(LIST),
                "traffic_list": WIDER,
                "reason": "Change the list",
            },
        )
        == pending
    )
    assert (
        call_tool(
            server,
            "unifi_traffic_list_delete_request",
            {"site_id": str(SITE), "list_id": str(LIST), "reason": "Remove the list"},
        )
        == pending
    )
    assert broker.submitted == [
        controller.list_create_preview(SITE, body(V6_ADDRESSES), "Create"),
        update(controller, WIDER),
        delete(controller),
    ]
    assert api.calls == []


def create_arguments(fields: dict[str, Any], site: UUID = SITE) -> dict[str, Any]:
    return {"site_id": str(site), "traffic_list": fields, "reason": "Create"}


TOOL_REFUSALS = {
    "an IPv6 range": (
        "unifi_traffic_list_create_request",
        create_arguments(INVALID_BODIES["an IPv6 range"][0]),
        "does not take an address range",
    ),
    "a subnet with host bits": (
        "unifi_traffic_list_create_request",
        create_arguments(INVALID_BODIES["a subnet with host bits"][0]),
        "host bits set",
    ),
    "an unknown field": (
        "unifi_traffic_list_create_request",
        create_arguments(ADDRESSES | {"id": str(LIST)}),
        "Extra inputs are not permitted",
    ),
    "a site outside the list scope": (
        "unifi_traffic_list_create_request",
        create_arguments(ADDRESSES, OTHER_SITE),
        "UNIFI_TARGET_REFUSED",
    ),
    "an update that changes nothing": (
        "unifi_traffic_list_update_request",
        {
            "site_id": str(SITE),
            "list_id": str(LIST),
            "traffic_list": ADDRESSES,
            "reason": "Change",
        },
        "does not change the list",
    ),
    "a list of another site": (
        "unifi_traffic_list_delete_request",
        {"site_id": str(OTHER_SITE), "list_id": str(LIST), "reason": "Remove"},
        "UNIFI_TARGET_REFUSED",
    ),
}


@pytest.mark.parametrize(
    ("tool", "arguments", "message"),
    list(TOOL_REFUSALS.values()),
    ids=list(TOOL_REFUSALS),
)
def test_a_list_tool_refuses_a_request_before_anything_reaches_the_broker(
    tool, arguments, message
):
    controller, api = held()
    server, broker = approval_server(controller)
    with pytest.raises(ToolError, match=message):
        call_tool(server, tool, arguments)
    assert broker.submitted == []
    assert api.calls == []


def test_the_delete_tool_refuses_a_list_that_a_policy_references():
    controller, api = held()
    with_users(api, policy(THIRD, uses=LIST), second_page=False)
    server, broker = approval_server(controller)
    with pytest.raises(ToolError, match=REFERENCED):
        call_tool(
            server,
            "unifi_traffic_list_delete_request",
            {"site_id": str(SITE), "list_id": str(LIST), "reason": "Remove"},
        )
    assert broker.submitted == []
    assert SOURCE != DESTINATION
