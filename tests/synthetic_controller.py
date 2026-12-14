"""An in-memory UniFi Integration API for the ordering and list approval tests.

It serves the routes that the executor reads and writes for these operations:
one zone-pair ordering, the paged policy list, and traffic matching lists. A
route outside that set fails the test. Every identifier is synthetic.
"""

from __future__ import annotations

import asyncio
import copy
import time
from collections.abc import Callable
from typing import Any
from uuid import UUID

from fastmcp import Client, FastMCP

from unifi_agent_mcp.executor import execute
from unifi_agent_mcp.firewall import (
    PROPOSAL_ADAPTER,
    FirewallController,
    PolicyScope,
    RuleTarget,
)
from unifi_agent_mcp.network_api import UniFiApiError
from unifi_agent_mcp.server import create_server

SITE = UUID("a1000000-0000-4000-8000-000000000001")
SOURCE = UUID("a1000000-0000-4000-8000-000000000002")
DESTINATION = UUID("a1000000-0000-4000-8000-000000000003")
OTHER_SITE = UUID("a1000000-0000-4000-8000-000000000004")
OTHER_ZONE = UUID("a1000000-0000-4000-8000-000000000005")
FIRST = UUID("a2000000-0000-4000-8000-000000000001")
SECOND = UUID("a2000000-0000-4000-8000-000000000002")
THIRD = UUID("a2000000-0000-4000-8000-000000000003")
FOURTH = UUID("a2000000-0000-4000-8000-000000000004")
NEW_POLICY = UUID("a2000000-0000-4000-8000-0000000000ff")
LIST = UUID("a3000000-0000-4000-8000-000000000001")
OTHER_LIST = UUID("a3000000-0000-4000-8000-000000000002")
NEW_LIST = UUID("a3000000-0000-4000-8000-0000000000ff")
TARGET = RuleTarget(site_id=SITE, source_zone=SOURCE, destination_zone=DESTINATION)

BASE = f"/v1/sites/{SITE}"
POLICIES = f"{BASE}/firewall/policies"
ORDERING = f"{POLICIES}/ordering"
LISTS = f"{BASE}/traffic-matching-lists"
ZONE_QUERY = {
    "sourceFirewallZoneId": str(SOURCE),
    "destinationFirewallZoneId": str(DESTINATION),
}
SENTINEL_INDEX = 2_147_483_647

ADDRESSES = {
    "name": "Synthetic hosts",
    "type": "IPV4_ADDRESSES",
    "items": [
        {"type": "IP_ADDRESS", "value": "192.0.2.10"},
        {"type": "SUBNET", "value": "198.51.100.0/24"},
        {"type": "IP_ADDRESS_RANGE", "start": "203.0.113.10", "stop": "203.0.113.20"},
    ],
}
PORTS = {
    "name": "Synthetic ports",
    "type": "PORTS",
    "items": [
        {"type": "PORT_NUMBER", "value": 443},
        {"type": "PORT_NUMBER_RANGE", "start": 8000, "stop": 8080},
    ],
}
V6_ADDRESSES = {
    "name": "Synthetic v6 hosts",
    "type": "IPV6_ADDRESSES",
    "items": [
        {"type": "IP_ADDRESS", "value": "2001:db8::10"},
        {"type": "SUBNET", "value": "2001:db8:1::/48"},
    ],
}


def list_filter(list_id: UUID, kind: str = "ip") -> dict[str, Any]:
    """A traffic selector that names a traffic matching list."""
    if kind == "port":
        return {
            "type": "PORT",
            "portFilter": {
                "type": "TRAFFIC_MATCHING_LIST",
                "matchOpposite": False,
                "trafficMatchingListId": str(list_id),
            },
        }
    return {
        "type": "IP_ADDRESS",
        "ipAddressFilter": {
            "type": "TRAFFIC_MATCHING_LIST",
            "matchOpposite": False,
            "trafficMatchingListId": str(list_id),
        },
    }


def policy(
    policy_id: UUID,
    *,
    origin: str = "USER_DEFINED",
    index: int = 10000,
    source: UUID = SOURCE,
    destination: UUID = DESTINATION,
    uses: UUID | None = None,
    uses_on_destination: UUID | None = None,
    enabled: bool = False,
) -> dict[str, Any]:
    """A controller policy. `uses` names a list on its source side."""
    source_side: dict[str, Any] = {"zoneId": str(source)}
    if uses is not None:
        source_side["trafficFilter"] = list_filter(uses)
    destination_side: dict[str, Any] = {"zoneId": str(destination)}
    if uses_on_destination is not None:
        destination_side["trafficFilter"] = list_filter(uses_on_destination, "port")
    return {
        "id": str(policy_id),
        "name": f"Policy {str(policy_id)[-2:]}",
        "enabled": enabled,
        "index": index,
        "metadata": {"origin": origin},
        "source": source_side,
        "destination": destination_side,
    }


def stored_list(list_id: UUID, body: dict[str, Any]) -> dict[str, Any]:
    return {"id": str(list_id), **copy.deepcopy(body)}


class SyntheticController:
    """The controller state and the knobs that make a write or a read fail."""

    def __init__(self) -> None:
        self.policies: list[dict[str, Any]] = []
        self.order: dict[str, list[str]] = {
            "beforeSystemDefined": [],
            "afterSystemDefined": [],
        }
        self.lists: dict[str, dict[str, Any]] = {}
        # Every write as (method, path, query, body). Reads are not recorded.
        self.calls: list[tuple[str, str, Any, Any]] = []
        self.reads: list[str] = []
        self.policy_queries: list[dict[str, Any]] = []
        self.policy_pages = 0
        # The most policies a page returns, whatever limit the caller asks for.
        self.page_cap = 200
        # Reshape a policy page before it is returned: (page number, page) -> page.
        self.shape_page: Callable[[int, dict[str, Any]], dict[str, Any]] | None = None
        # Raised in place of a write, which then does not apply.
        self.write_error: UniFiApiError | None = None
        # Apply the write, then fail the response.
        self.lose_response = False
        # Return success without applying an ordering or list write.
        self.ignore_order_write = False
        self.ignore_list_writes = False
        self.omit_created_id = False
        self.null_created_id = False
        # Reshape what the controller stores after a write.
        self.rewrite_order: Callable[[dict[str, Any]], dict[str, Any]] | None = None
        self.rewrite_list: Callable[[dict[str, Any]], dict[str, Any]] | None = None
        # Fail every list read while set.
        self.list_read_error: UniFiApiError | None = None
        # Runs after a write applied and before its response returns.
        self.after_write: Callable[[], None] | None = None

    def get(self, path: str, query: dict[str, Any] | None = None) -> dict[str, Any]:
        self.reads.append(path)
        if path == ORDERING:
            assert query == ZONE_QUERY
            return {"orderedFirewallPolicyIds": copy.deepcopy(self.order)}
        if path == POLICIES:
            return self._policy_page(query or {})
        if path.startswith(POLICIES + "/"):
            found = self._policy(path.rsplit("/", 1)[1])
            if found is None:
                raise UniFiApiError("UNIFI_API_UNSUPPORTED", "policy is absent")
            return copy.deepcopy(found)
        if path.startswith(LISTS + "/"):
            if self.list_read_error is not None:
                raise self.list_read_error
            found = self.lists.get(path.rsplit("/", 1)[1])
            if found is None:
                raise UniFiApiError("UNIFI_API_UNSUPPORTED", "list is absent")
            return copy.deepcopy(found)
        raise AssertionError(f"unexpected read {path}")

    def _policy(self, policy_id: str) -> dict[str, Any] | None:
        return next((item for item in self.policies if item["id"] == policy_id), None)

    def _policy_page(self, query: dict[str, Any]) -> dict[str, Any]:
        assert set(query) == {"offset", "limit"}
        assert 1 <= query["limit"] <= 200
        self.policy_queries.append(dict(query))
        offset, size = query["offset"], min(query["limit"], self.page_cap)
        members = self.policies[offset : offset + size]
        page = {
            "offset": offset,
            "limit": size,
            "count": len(members),
            "totalCount": len(self.policies),
            "data": copy.deepcopy(members),
        }
        self.policy_pages += 1
        if self.shape_page is not None:
            page = self.shape_page(self.policy_pages, page)
        return page

    def _request(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.calls.append((method, path, query, copy.deepcopy(body)))
        if self.write_error is not None:
            raise self.write_error
        response = self._apply(method, path, query, body)
        if self.after_write is not None:
            self.after_write()
        if self.lose_response:
            raise UniFiApiError("UNIFI_UPSTREAM_UNAVAILABLE", "response lost")
        return response

    def _apply(
        self, method: str, path: str, query: Any, body: dict[str, Any] | None
    ) -> dict[str, Any]:
        if (method, path) == ("PUT", ORDERING):
            assert query == ZONE_QUERY
            assert body is not None and set(body) == {"orderedFirewallPolicyIds"}
            if not self.ignore_order_write:
                self.order = copy.deepcopy(body["orderedFirewallPolicyIds"])
                if self.rewrite_order is not None:
                    self.order = self.rewrite_order(self.order)
            return {"orderedFirewallPolicyIds": copy.deepcopy(self.order)}
        assert query is None
        if (method, path) == ("POST", LISTS):
            assert body is not None
            created = self._store(NEW_LIST, body)
            if self.omit_created_id:
                del created["id"]
            if self.null_created_id:
                created["id"] = None
            return created
        if path.startswith(LISTS + "/"):
            list_id = UUID(path.rsplit("/", 1)[1])
            if method == "DELETE":
                assert body is None
                if not self.ignore_list_writes:
                    self.lists.pop(str(list_id))
                return {}
            if method == "PUT":
                assert body is not None
                if self.ignore_list_writes:
                    return copy.deepcopy(self.lists[str(list_id)])
                return self._store(list_id, body)
        if (method, path) == ("POST", POLICIES):
            assert body is not None
            created = {
                **copy.deepcopy(body),
                "id": str(NEW_POLICY),
                "index": 10000,
                "metadata": {"origin": "USER_DEFINED"},
            }
            self.policies.append(created)
            self.order["afterSystemDefined"].append(created["id"])
            return copy.deepcopy(created)
        if path.startswith(POLICIES + "/"):
            policy_id = path.rsplit("/", 1)[1]
            stored = self._policy(policy_id)
            assert stored is not None
            if method == "DELETE":
                self.policies.remove(stored)
                for side in self.order.values():
                    if policy_id in side:
                        side.remove(policy_id)
                return {}
            if method == "PUT":
                assert body is not None
                kept = {key: stored[key] for key in ("id", "index", "metadata")}
                stored.clear()
                stored.update(copy.deepcopy(body) | kept)
                return copy.deepcopy(stored)
        raise AssertionError(f"unexpected write {method} {path}")

    def _store(self, list_id: UUID, body: dict[str, Any]) -> dict[str, Any]:
        stored = stored_list(list_id, body)
        if self.rewrite_list is not None:
            stored = self.rewrite_list(stored)
        self.lists[str(list_id)] = stored
        return copy.deepcopy(stored)

    def writes(self) -> list[str]:
        """The method of each write, in order."""
        return [call[0] for call in self.calls]


def fixture(**scope: Any) -> tuple[FirewallController, SyntheticController]:
    """A controller whose scope allows the one zone pair, reordering, and the site."""
    api = SyntheticController()
    fields = {
        "targets": [TARGET],
        "allow_reorder": True,
        "traffic_list_sites": [SITE],
    } | scope
    return FirewallController(api, PolicyScope(**fields)), api  # type: ignore[arg-type]


def user_policies(api: SyntheticController, *policy_ids: UUID) -> None:
    """Hold these user-defined policies in the zone pair, after the system ones."""
    api.policies = [policy(policy_id) for policy_id in policy_ids]
    api.order = {
        "beforeSystemDefined": [],
        "afterSystemDefined": [str(policy_id) for policy_id in policy_ids],
    }


def delivered(proposal: Any) -> Any:
    """The proposal as the executor receives it: through the broker's JSON."""
    return PROPOSAL_ADAPTER.validate_json(proposal.model_dump_json())


def approved(controller: FirewallController, proposal: Any) -> dict[str, Any]:
    """Run the executor on a proposal as the broker delivers it."""
    return execute(controller, delivered(proposal), int(time.time()) + 90)


def run(controller: FirewallController, proposal: Any) -> dict[str, Any]:
    """Run the executor on a proposal as given, for a forged one."""
    return execute(controller, proposal, int(time.time()) + 90)


class CapturingBroker:
    """A broker that records each proposal that reaches it."""

    def __init__(self) -> None:
        self.submitted: list[Any] = []

    def submit(self, proposal: Any) -> dict[str, str]:
        self.submitted.append(proposal)
        return {"status": "pending"}

    def status(self, request_id: UUID) -> dict[str, Any]:
        raise AssertionError("unexpected status call")


def approval_server(
    controller: FirewallController,
) -> tuple[FastMCP, CapturingBroker]:
    """An isolated approval endpoint over the controller and a capturing broker."""
    broker = CapturingBroker()
    server = create_server(
        controller.api, approval=(controller, broker), isolated_approval=True
    )
    return server, broker


def call_tool(server: FastMCP, name: str, arguments: dict[str, Any]) -> Any:
    async def call() -> Any:
        async with Client(server) as client:
            return await client.call_tool(name, arguments)

    return asyncio.run(call()).data
