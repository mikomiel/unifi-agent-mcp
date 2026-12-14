"""Typed traffic matching list bodies and the scan that guards a list change.

A list body validates into one canonical form, so the preview, the operator's
approval, and the executor's re-check compare the same data. The Integration
API has no conditional write. Before an update or delete, the caller therefore
scans every firewall policy of the site for a reference to the list, and an
incomplete scan counts as a failure.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Any, Literal, Self
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from .network_api import (
    MAX_ITEMS_PER_FAMILY,
    PAGE_LIMIT,
    UniFiApiError,
    UniFiNetworkApi,
)
from .policy_schema import (
    IpAddressItem,
    IpRangeItem,
    Name,
    PortNumberItem,
    PortRangeItem,
    SubnetItem,
    _unique_models,
    normalized,
)

# The most members a list may hold, as the broker bounds it.
MAX_LIST_ITEMS = 2_000

ListType = Literal["PORTS", "IPV4_ADDRESSES", "IPV6_ADDRESSES"]
ListItem = Annotated[
    PortNumberItem | PortRangeItem | IpAddressItem | SubnetItem | IpRangeItem,
    Field(discriminator="type"),
]


class TrafficListBody(BaseModel):
    """The writable fields of a traffic matching list.

    The API lets an IPv6 list hold addresses and subnets only, so a range fits
    an IPv4 list alone.
    """

    model_config = ConfigDict(extra="forbid")

    name: Name
    type: ListType
    items: Annotated[
        list[ListItem],
        Field(min_length=1, max_length=MAX_LIST_ITEMS),
        AfterValidator(_unique_models),
    ]

    @model_validator(mode="after")
    def _items_fit_the_type(self) -> Self:
        for item in self.items:
            if isinstance(item, PortNumberItem | PortRangeItem):
                if self.type != "PORTS":
                    raise ValueError(f"a {self.type} list does not take port items")
                continue
            if self.type == "PORTS":
                raise ValueError("a PORTS list takes port items only")
            if isinstance(item, IpRangeItem) and self.type == "IPV6_ADDRESSES":
                raise ValueError("an IPv6 list does not take an address range")
            text = item.start if isinstance(item, IpRangeItem) else item.value
            if (":" in text) != (self.type == "IPV6_ADDRESSES"):
                raise ValueError(f"address {text!r} does not fit {self.type}")
        return self


def canonical_list(body: Mapping[str, Any] | TrafficListBody) -> dict[str, Any]:
    """Validate a list write body and return its one canonical form."""
    return TrafficListBody.model_validate(body).model_dump(mode="json")


def list_items_normalized(items: Any) -> Any:
    """Return list members in one spelling and order, to compare list contents."""
    return normalized({"items": items})["items"]


def list_projection(raw: Mapping[str, Any], list_id: UUID) -> dict[str, Any]:
    """Return the ID, name, type, and items of a controller list, or refuse it."""
    projected = {key: raw.get(key) for key in ("id", "name", "type", "items")}
    if (
        projected["id"] != str(list_id)
        or not isinstance(projected["name"], str)
        or not isinstance(projected["type"], str)
        or not isinstance(projected["items"], list)
    ):
        raise UniFiApiError(
            "UNIFI_RULE_UNSUPPORTED",
            "controller traffic matching list is outside the supported profile",
        )
    return projected


def _incomplete(detail: str) -> UniFiApiError:
    return UniFiApiError(
        "UNIFI_SCAN_INCOMPLETE", f"the firewall policy scan is incomplete: {detail}"
    )


def _names_list(value: object, list_id: str) -> bool:
    """Whether a policy holds a `trafficMatchingListId` for `list_id` at any depth."""
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            for key, member in item.items():
                if (
                    key == "trafficMatchingListId"
                    and isinstance(member, str)
                    and member.lower() == list_id
                ):
                    return True
                pending.append(member)
        elif isinstance(item, list):
            pending.extend(item)
    return False


def scan_references(
    api: UniFiNetworkApi, site_id: UUID, list_id: UUID
) -> list[dict[str, Any]]:
    """Return every policy of a site that references a list, or fail closed.

    The scan reads each page itself, because a missing total would end a
    shared pager silently. It needs one integer `totalCount` that stays the
    same on every page, readable policies, and as many policies as the count
    names. Anything else raises `UNIFI_SCAN_INCOMPLETE`.
    """
    path = f"/v1/sites/{site_id}/firewall/policies"
    policies: list[dict[str, Any]] = []
    known: set[str] = set()
    total: int | None = None
    while True:
        try:
            page = api.get(path, {"offset": len(policies), "limit": PAGE_LIMIT})
        except UniFiApiError as error:
            raise _incomplete(error.code) from None
        count = page.get("totalCount")
        if (
            isinstance(count, bool)
            or not isinstance(count, int)
            or not 0 <= count <= MAX_ITEMS_PER_FAMILY
            or (total is not None and count != total)
        ):
            raise _incomplete("the policy count is missing, changing, or too large")
        total = count
        members = page.get("data")
        if not isinstance(members, list) or not all(
            isinstance(member, dict) and isinstance(member.get("id"), str)
            for member in members
        ):
            raise _incomplete("a page holds a policy that cannot be read")
        for member in members:
            if member["id"] in known:
                raise _incomplete("a policy appeared on two pages")
            known.add(member["id"])
        policies.extend(members)
        if len(policies) == total:
            break
        if not members or len(policies) > total:
            raise _incomplete("the pages do not add up to the policy count")
    return [policy for policy in policies if _names_list(policy, str(list_id))]
