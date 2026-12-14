from __future__ import annotations

import copy
from typing import Any
from uuid import UUID

import pytest
from fastmcp.exceptions import ToolError
from pydantic import ValidationError
from synthetic_controller import (
    DESTINATION,
    FIRST,
    FOURTH,
    ORDERING,
    OTHER_SITE,
    OTHER_ZONE,
    SECOND,
    SITE,
    SOURCE,
    TARGET,
    THIRD,
    ZONE_QUERY,
    SyntheticController,
    approval_server,
    approved,
    call_tool,
    fixture,
    run,
    user_policies,
)

from unifi_agent_mcp.executor import reconcile
from unifi_agent_mcp.firewall import (
    PROPOSAL_ADAPTER,
    FirewallController,
    PolicyScope,
    ReorderProposal,
    RuleOrder,
)
from unifi_agent_mcp.network_api import UniFiApiError

SUCCEEDED = {"state": "succeeded", "code": "UNIFI_VERIFIED"}


def arranged(*after: UUID, before: tuple[UUID, ...] = ()) -> RuleOrder:
    return RuleOrder(beforeSystemDefined=list(before), afterSystemDefined=list(after))


def preview(controller: FirewallController, new_order: RuleOrder) -> ReorderProposal:
    return controller.reorder_preview(
        SITE, SOURCE, DESTINATION, new_order, "Put the narrow rule first"
    )


def three() -> tuple[FirewallController, SyntheticController]:
    controller, api = fixture()
    user_policies(api, FIRST, SECOND, THIRD)
    return controller, api


def put_body(*after: UUID, before: tuple[UUID, ...] = ()) -> dict[str, Any]:
    return {
        "orderedFirewallPolicyIds": {
            "beforeSystemDefined": [str(item) for item in before],
            "afterSystemDefined": [str(item) for item in after],
        }
    }


def test_a_reorder_is_previewed_then_applied_with_one_put():
    controller, api = three()
    proposal = preview(controller, arranged(THIRD, FIRST, SECOND))
    assert proposal.operation == "reorder"
    assert proposal.target == TARGET
    assert proposal.order == arranged(FIRST, SECOND, THIRD)
    assert proposal.after_order == arranged(THIRD, FIRST, SECOND)
    assert api.calls == []
    assert approved(controller, proposal) == SUCCEEDED
    assert api.calls == [("PUT", ORDERING, ZONE_QUERY, put_body(THIRD, FIRST, SECOND))]
    assert api.order == put_body(THIRD, FIRST, SECOND)["orderedFirewallPolicyIds"]


def test_a_policy_can_move_across_the_system_defined_policies():
    controller, api = fixture()
    user_policies(api, FIRST, SECOND, THIRD)
    api.order = put_body(SECOND, THIRD, before=(FIRST,))["orderedFirewallPolicyIds"]
    proposal = preview(controller, arranged(THIRD, before=(FIRST, SECOND)))
    assert approved(controller, proposal) == SUCCEEDED
    assert api.calls == [
        ("PUT", ORDERING, ZONE_QUERY, put_body(THIRD, before=(FIRST, SECOND)))
    ]


def test_the_wire_format_of_a_reorder_keeps_its_fields():
    controller, _ = three()
    proposal = preview(controller, arranged(THIRD, FIRST, SECOND))
    wire = proposal.model_dump(mode="json")
    assert set(wire) == {"operation", "target", "order", "after_order", "reason"}
    assert set(wire["order"]) == {"beforeSystemDefined", "afterSystemDefined"}
    assert PROPOSAL_ADAPTER.validate_python(wire) == proposal
    assert PROPOSAL_ADAPTER.dump_python(proposal, mode="json") == wire


def test_a_reorder_needs_the_allow_reorder_flag():
    controller, api = fixture(allow_reorder=False)
    user_policies(api, FIRST, SECOND)
    with pytest.raises(UniFiApiError, match="UNIFI_TARGET_REFUSED"):
        preview(controller, arranged(SECOND, FIRST))
    assert api.reads == []


def test_the_executor_scope_refuses_a_reorder_the_requester_scope_allowed():
    requester, api = three()
    proposal = preview(requester, arranged(THIRD, FIRST, SECOND))
    executor = FirewallController(api, PolicyScope(targets=[TARGET]))
    reads = len(api.reads)
    assert approved(executor, proposal) == {
        "state": "refused",
        "code": "UNIFI_TARGET_REFUSED",
    }
    assert len(api.reads) == reads
    assert api.calls == []


@pytest.mark.parametrize(
    ("site", "source", "destination"),
    [
        (OTHER_SITE, SOURCE, DESTINATION),
        (SITE, OTHER_ZONE, DESTINATION),
        (SITE, SOURCE, OTHER_ZONE),
        (SITE, DESTINATION, SOURCE),
    ],
    ids=["other site", "other source zone", "other destination zone", "swapped zones"],
)
def test_a_reorder_outside_the_configured_zone_pairs_is_refused(
    site, source, destination
):
    controller, api = three()
    with pytest.raises(UniFiApiError, match="UNIFI_TARGET_REFUSED"):
        controller.reorder_preview(
            site, source, destination, arranged(SECOND, FIRST, THIRD), "Reorder"
        )
    assert api.reads == []
    proposal = preview(controller, arranged(SECOND, FIRST, THIRD))
    outside = proposal.model_copy(
        update={
            "target": proposal.target.model_copy(
                update={
                    "site_id": site,
                    "source_zone": source,
                    "destination_zone": destination,
                }
            )
        }
    )
    assert run(controller, outside) == {
        "state": "refused",
        "code": "UNIFI_TARGET_REFUSED",
    }
    assert api.calls == []


def test_a_scope_that_allows_reordering_needs_targets():
    with pytest.raises(ValidationError, match="allow_reorder needs targets"):
        PolicyScope(allow_reorder=True, traffic_list_sites=[SITE])
    assert PolicyScope(traffic_list_sites=[SITE]).allow_reorder is False


REFUSED_ORDERS = {
    "a policy is left out": (lambda: arranged(FIRST, SECOND), "exactly the current"),
    "a policy is added": (
        lambda: arranged(FIRST, SECOND, THIRD, FOURTH),
        "exactly the current",
    ),
    "a policy is replaced": (
        lambda: arranged(FIRST, SECOND, FOURTH),
        "exactly the current",
    ),
    "nothing changes": (lambda: arranged(FIRST, SECOND, THIRD), "must differ"),
}


@pytest.mark.parametrize(
    ("new_order", "message"), list(REFUSED_ORDERS.values()), ids=list(REFUSED_ORDERS)
)
def test_a_new_order_must_be_a_changed_permutation_of_the_current_policies(
    new_order, message
):
    controller, api = three()
    with pytest.raises(UniFiApiError, match=f"UNIFI_INPUT_INVALID.*{message}"):
        preview(controller, new_order())
    assert api.calls == []


def test_a_zone_pair_without_user_policies_has_nothing_to_reorder():
    controller, api = fixture()
    with pytest.raises(UniFiApiError, match="UNIFI_INPUT_INVALID.*at least one"):
        preview(controller, arranged(FIRST, SECOND))
    assert api.calls == []


def test_an_order_names_each_policy_once():
    with pytest.raises(ValidationError, match="duplicate"):
        arranged(FIRST, FIRST)
    with pytest.raises(ValidationError, match="duplicate"):
        arranged(FIRST, before=(FIRST,))


def protected() -> tuple[FirewallController, SyntheticController]:
    controller, api = fixture(protected_policy_ids={SECOND})
    user_policies(api, FIRST, SECOND, THIRD, FOURTH)
    return controller, api


def test_the_other_policies_may_move_around_a_protected_policy_that_stays():
    controller, api = protected()
    proposal = preview(controller, arranged(THIRD, SECOND, FIRST, FOURTH))
    assert approved(controller, proposal) == SUCCEEDED
    assert api.order["afterSystemDefined"] == [
        str(THIRD),
        str(SECOND),
        str(FIRST),
        str(FOURTH),
    ]


def test_a_protected_policy_outside_the_zone_pair_does_not_matter():
    controller, api = fixture(protected_policy_ids={FOURTH})
    user_policies(api, FIRST, SECOND, THIRD)
    proposal = preview(controller, arranged(THIRD, SECOND, FIRST))
    assert approved(controller, proposal) == SUCCEEDED


MOVES_OF_A_PROTECTED_POLICY = {
    "to the front": arranged(SECOND, FIRST, THIRD, FOURTH),
    "down by an insertion": arranged(THIRD, FIRST, SECOND, FOURTH),
    "to the back": arranged(FIRST, THIRD, FOURTH, SECOND),
    "before the system-defined policies": arranged(
        FIRST, THIRD, FOURTH, before=(SECOND,)
    ),
}


@pytest.mark.parametrize(
    "new_order",
    list(MOVES_OF_A_PROTECTED_POLICY.values()),
    ids=list(MOVES_OF_A_PROTECTED_POLICY),
)
def test_a_protected_policy_keeps_its_list_and_its_index(new_order):
    controller, api = protected()
    with pytest.raises(UniFiApiError, match="UNIFI_TARGET_REFUSED.*protected"):
        preview(controller, new_order)
    assert api.calls == []
    # A requester whose scope protects nothing can still submit the ordering. The
    # executor refuses it, because its own scope protects the policy.
    requester = FirewallController(
        api, PolicyScope(targets=[TARGET], allow_reorder=True)
    )
    proposal = preview(requester, new_order)
    assert approved(controller, proposal) == {
        "state": "refused",
        "code": "UNIFI_TARGET_REFUSED",
    }
    assert api.calls == []


def test_a_protected_policy_may_not_swap_lists_at_the_same_index():
    controller, api = fixture(protected_policy_ids={SECOND})
    user_policies(api, FIRST, SECOND, THIRD)
    api.order = put_body(SECOND, THIRD, before=(FIRST,))["orderedFirewallPolicyIds"]
    with pytest.raises(UniFiApiError, match="UNIFI_TARGET_REFUSED"):
        preview(controller, arranged(THIRD, before=(SECOND, FIRST)))
    assert api.calls == []


CHANGES_AFTER_THE_PREVIEW = {
    "a policy is added": lambda api: api.order["afterSystemDefined"].append(
        str(FOURTH)
    ),
    "a policy is removed": lambda api: api.order["afterSystemDefined"].pop(),
    "the policies are reordered": lambda api: api.order["afterSystemDefined"].reverse(),
}


@pytest.mark.parametrize(
    "change",
    list(CHANGES_AFTER_THE_PREVIEW.values()),
    ids=list(CHANGES_AFTER_THE_PREVIEW),
)
def test_an_order_that_changed_since_the_preview_is_refused_before_a_write(change):
    controller, api = three()
    proposal = preview(controller, arranged(THIRD, FIRST, SECOND))
    change(api)
    assert approved(controller, proposal) == {
        "state": "refused",
        "code": "UNIFI_POLICY_CHANGED",
    }
    assert api.calls == []


def forged(proposal: ReorderProposal, **fields: Any) -> ReorderProposal:
    return proposal.model_copy(update=fields)


def test_the_executor_refuses_a_reorder_that_is_not_a_changed_permutation():
    controller, api = three()
    proposal = preview(controller, arranged(THIRD, FIRST, SECOND))
    for after_order in (
        proposal.order,
        arranged(FIRST, SECOND),
        arranged(FIRST, SECOND, FOURTH),
    ):
        outcome = run(controller, forged(proposal, after_order=after_order))
        assert outcome == {"state": "refused", "code": "UNIFI_TARGET_REFUSED"}
    assert api.calls == []


def test_a_reorder_model_cannot_describe_an_unchanged_or_partial_order():
    controller, _ = three()
    proposal = preview(controller, arranged(THIRD, FIRST, SECOND))
    wire = proposal.model_dump(mode="json")
    for after_order in (
        wire["order"],
        {"beforeSystemDefined": [], "afterSystemDefined": [str(FIRST)]},
    ):
        with pytest.raises(ValidationError):
            PROPOSAL_ADAPTER.validate_python(wire | {"after_order": after_order})
    with pytest.raises(ValidationError):
        PROPOSAL_ADAPTER.validate_python(wire | {"operation": "update"})
    with pytest.raises(ValidationError):
        PROPOSAL_ADAPTER.validate_python(wire | {"policy_id": str(FIRST)})


def test_a_lost_response_is_verified_by_one_read_back_without_a_second_write():
    controller, api = three()
    proposal = preview(controller, arranged(THIRD, FIRST, SECOND))
    api.lose_response = True
    assert approved(controller, proposal) == SUCCEEDED
    assert api.writes() == ["PUT"]


def test_a_failed_write_is_read_back_once_and_never_retried():
    controller, api = three()
    proposal = preview(controller, arranged(THIRD, FIRST, SECOND))
    api.write_error = UniFiApiError("UNIFI_UPSTREAM_UNAVAILABLE", "controller down")
    assert approved(controller, proposal) == {
        "state": "uncertain",
        "code": "UNIFI_READBACK_UNVERIFIED",
    }
    assert api.writes() == ["PUT"]


def listed_in_reverse(order: dict[str, Any]) -> dict[str, Any]:
    return {**order, "afterSystemDefined": order["afterSystemDefined"][::-1]}


def with_a_new_policy(api: SyntheticController) -> None:
    api.order["afterSystemDefined"].append(str(FOURTH))


def with_an_unreadable_order(api: SyntheticController) -> None:
    api.order = {"beforeSystemDefined": "unreadable"}  # type: ignore[assignment]


READ_BACK_DIFFERENCES = {
    "the controller ignores the write": lambda api: setattr(
        api, "ignore_order_write", True
    ),
    "the controller stores another order": lambda api: setattr(
        api, "rewrite_order", listed_in_reverse
    ),
    "a policy appears after the write": lambda api: setattr(
        api, "after_write", lambda: with_a_new_policy(api)
    ),
    "the order cannot be read back": lambda api: setattr(
        api, "after_write", lambda: with_an_unreadable_order(api)
    ),
}


@pytest.mark.parametrize(
    "difference",
    list(READ_BACK_DIFFERENCES.values()),
    ids=list(READ_BACK_DIFFERENCES),
)
def test_the_read_back_needs_exactly_the_approved_order(difference):
    controller, api = three()
    proposal = preview(controller, arranged(THIRD, FIRST, SECOND))
    difference(api)
    assert approved(controller, proposal) == {
        "state": "uncertain",
        "code": "UNIFI_READBACK_UNVERIFIED",
    }
    assert api.writes() == ["PUT"]


def test_a_consumed_reorder_claim_is_reconciled_by_reads_alone():
    controller, api = three()
    proposal = preview(controller, arranged(THIRD, FIRST, SECOND))
    assert reconcile(controller, proposal) == {
        "state": "uncertain",
        "code": "UNIFI_READBACK_UNVERIFIED",
    }
    api.order = copy.deepcopy(
        put_body(THIRD, FIRST, SECOND)["orderedFirewallPolicyIds"]
    )
    assert reconcile(controller, proposal) == SUCCEEDED
    api.order["afterSystemDefined"].reverse()
    assert reconcile(controller, proposal)["state"] == "uncertain"
    assert api.calls == []


def test_reconciling_a_reorder_outside_the_scope_reads_nothing():
    requester, api = three()
    proposal = preview(requester, arranged(THIRD, FIRST, SECOND))
    api.order = put_body(THIRD, FIRST, SECOND)["orderedFirewallPolicyIds"]
    executor = FirewallController(api, PolicyScope(targets=[TARGET]))
    reads = len(api.reads)
    assert reconcile(executor, proposal)["state"] == "uncertain"
    assert len(api.reads) == reads
    assert api.calls == []


def reorder_arguments(new_order: dict[str, Any]) -> dict[str, Any]:
    return {
        "site_id": str(SITE),
        "source_zone": str(SOURCE),
        "destination_zone": str(DESTINATION),
        "order": new_order,
        "reason": "Put the narrow rule first",
    }


def test_the_reorder_tool_submits_the_previewed_proposal():
    controller, api = three()
    server, broker = approval_server(controller)
    arguments = reorder_arguments(
        put_body(THIRD, FIRST, SECOND)["orderedFirewallPolicyIds"]
    )
    assert call_tool(server, "unifi_firewall_reorder_request", arguments) == {
        "status": "pending"
    }
    assert broker.submitted == [preview(controller, arranged(THIRD, FIRST, SECOND))]
    assert api.calls == []


@pytest.mark.parametrize(
    ("new_order", "message"),
    [
        (
            {"beforeSystemDefined": [], "afterSystemDefined": [str(FIRST)]},
            "UNIFI_INPUT_INVALID",
        ),
        (
            {
                "beforeSystemDefined": [],
                "afterSystemDefined": [str(FIRST), str(SECOND), str(THIRD)],
            },
            "must differ",
        ),
        (
            {"beforeSystemDefined": [], "afterSystemDefined": [str(FIRST), str(FIRST)]},
            "duplicate",
        ),
        (
            {"before_system_defined": [], "after_system_defined": [str(FIRST)]},
            "beforeSystemDefined",
        ),
        (
            {"beforeSystemDefined": [], "afterSystemDefined": [], "extra": []},
            "extra",
        ),
    ],
    ids=["partial", "unchanged", "duplicate", "snake case names", "extra field"],
)
def test_the_reorder_tool_refuses_an_order_before_anything_reaches_the_broker(
    new_order, message
):
    controller, _ = three()
    server, broker = approval_server(controller)
    with pytest.raises(ToolError, match=message):
        call_tool(
            server, "unifi_firewall_reorder_request", reorder_arguments(new_order)
        )
    assert broker.submitted == []
