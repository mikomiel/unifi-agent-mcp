"""The supported subset of the UniFi Integration API firewall policy body.

The models follow the API write schema, field for field and discriminator for
discriminator. A selector outside the subset (domain, region, application,
site-to-site tunnel, ICMP type filters) fails validation instead of passing
through. A body validates into one canonical form, so the preview, the
operator's approval, and the executor's re-check compare the same data.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import re
from collections.abc import Callable, Mapping
from typing import Annotated, Any, Literal, Self
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StringConstraints,
    model_validator,
)

from .network_api import MAX_SELECTOR_ITEMS

_MAC = re.compile(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_TIME = r"^([01][0-9]|2[0-3]):[0-5][0-9]$"

# Named protocols per ipVersion, as the API's discriminator mappings list them.
# The dual-stack mapping is exactly the set every mapping shares.
_SHARED_PROTOCOLS = frozenset(
    {
        "AH",
        "DCCP",
        "EIGRP",
        "ESP",
        "GRE",
        "IPCOMP",
        "ISIS",
        "L2TP",
        "MANET",
        "MOBILITY_HEADER",
        "MPLS_IN_IP",
        "OSPF",
        "PIM",
        "RSVP",
        "SCTP",
        "SHIM6",
        "TCP",
        "UDP",
        "VRRP",
    }
)
_NAMED_PROTOCOLS = {
    "IPV4": _SHARED_PROTOCOLS
    | {
        "AX_25",
        "DDP",
        "EGP",
        "ENCAP",
        "ETHERIP",
        "FC",
        "GGP",
        "HIP",
        "HMP",
        "ICMP",
        "IDPR_CMTP",
        "IDRP",
        "IGMP",
        "IGP",
        "IP",
        "IPENCAP",
        "IPIP",
        "ISO_TP4",
        "PUP",
        "RDP",
        "ROHC",
        "RSPF",
        "SKIP",
        "ST",
        "UDPLITE",
        "VMTP",
        "WESP",
        "XNS_IDP",
        "XTP",
    },
    "IPV4_AND_IPV6": _SHARED_PROTOCOLS,
    "IPV6": _SHARED_PROTOCOLS
    | {
        "ICMPV6",
        "IPV6",
        "IPV6_FRAG",
        "IPV6_NONXT",
        "IPV6_OPTS",
        "IPV6_ROUTE",
    },
}
# Arrays whose order the controller may change without changing the rule.
_UNORDERED = (
    "items",
    "connectionStateFilter",
    "networkIds",
    "macAddresses",
    "vpnServerIds",
    "repeatOnDays",
)


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _unique(values: list[Any]) -> list[Any]:
    if len(set(values)) != len(values):
        raise ValueError("members must be unique after canonicalization")
    return values


def _unique_models(items: list[BaseModel]) -> list[BaseModel]:
    _unique([item.model_dump_json() for item in items])
    return items


def _canonical_address(text: str) -> str:
    if "%" in text:
        raise ValueError("a scoped IPv6 address is not supported")
    return str(ipaddress.ip_address(text))


def _canonical_network(text: str) -> str:
    if "%" in text:
        raise ValueError("a scoped IPv6 network is not supported")
    return str(ipaddress.ip_network(text, strict=True))


def _canonical_mac(text: str) -> str:
    if _MAC.fullmatch(text) is None:
        raise ValueError("a MAC address needs six colon-separated hex octets")
    return text.lower()


def _canonical_date(text: str) -> str:
    if _DATE.fullmatch(text) is None:
        raise ValueError("a date must use the form YYYY-MM-DD")
    try:
        datetime.date.fromisoformat(text)
    except ValueError:
        raise ValueError("a date must be a real calendar date") from None
    return text


def _members(item: Any, limit: int = MAX_SELECTOR_ITEMS) -> Any:
    """Return a non-empty, bounded array type of unique members."""
    return Annotated[
        list[item], Field(min_length=1, max_length=limit), AfterValidator(_unique)
    ]


Name = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)
]
Description = Annotated[str, Field(max_length=512)]
IpAddress = Annotated[str, AfterValidator(_canonical_address)]
Subnet = Annotated[str, AfterValidator(_canonical_network)]
MacAddress = Annotated[str, AfterValidator(_canonical_mac)]
IsoDate = Annotated[str, AfterValidator(_canonical_date)]
Port = Annotated[StrictInt, Field(ge=1, le=65535)]
UuidSet = _members(UUID)
MacSet = _members(MacAddress)


class AllowAction(_Model):
    type: Literal["ALLOW"]
    allowReturnTraffic: StrictBool


class BlockAction(_Model):
    type: Literal["BLOCK"]


class RejectAction(_Model):
    type: Literal["REJECT"]


Action = Annotated[
    AllowAction | BlockAction | RejectAction, Field(discriminator="type")
]


class NamedProtocol(_Model):
    name: str


class NamedProtocolFilter(_Model):
    type: Literal["NAMED_PROTOCOL"]
    protocol: NamedProtocol
    matchOpposite: StrictBool


class ProtocolPreset(_Model):
    name: Literal["TCP_UDP"]


class PresetProtocolFilter(_Model):
    type: Literal["PRESET"]
    preset: ProtocolPreset


class ProtocolNumberFilter(_Model):
    type: Literal["PROTOCOL_NUMBER"]
    protocolNumber: Annotated[StrictInt, Field(ge=0, le=255)]
    matchOpposite: StrictBool


ProtocolFilter = Annotated[
    NamedProtocolFilter | PresetProtocolFilter | ProtocolNumberFilter,
    Field(discriminator="type"),
]


class IpProtocolScope(_Model):
    ipVersion: Literal["IPV4", "IPV6", "IPV4_AND_IPV6"]
    protocolFilter: ProtocolFilter | None = None

    @model_validator(mode="after")
    def _name_fits_the_ip_version(self) -> Self:
        selected = self.protocolFilter
        if isinstance(selected, NamedProtocolFilter):
            allowed = _NAMED_PROTOCOLS[self.ipVersion]
            if selected.protocol.name not in allowed:
                raise ValueError(
                    f"protocol {selected.protocol.name!r} is not allowed for "
                    f"{self.ipVersion}; allowed: {', '.join(sorted(allowed))}"
                )
        return self


class PortNumberItem(_Model):
    type: Literal["PORT_NUMBER"]
    value: Port


class PortRangeItem(_Model):
    type: Literal["PORT_NUMBER_RANGE"]
    start: Port
    stop: Port

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.start > self.stop:
            raise ValueError("a port range must not stop below its start")
        return self


PortItem = Annotated[PortNumberItem | PortRangeItem, Field(discriminator="type")]


class TrafficMatchingListFilter(_Model):
    """Reference an existing traffic matching list by ID."""

    type: Literal["TRAFFIC_MATCHING_LIST"]
    matchOpposite: StrictBool
    trafficMatchingListId: UUID


class PortsFilter(_Model):
    type: Literal["PORTS"]
    matchOpposite: StrictBool
    items: Annotated[
        list[PortItem],
        Field(min_length=1, max_length=MAX_SELECTOR_ITEMS),
        AfterValidator(_unique_models),
    ]


PortFilter = Annotated[
    PortsFilter | TrafficMatchingListFilter, Field(discriminator="type")
]


class IpAddressItem(_Model):
    type: Literal["IP_ADDRESS"]
    value: IpAddress


class SubnetItem(_Model):
    type: Literal["SUBNET"]
    value: Subnet


class IpRangeItem(_Model):
    type: Literal["IP_ADDRESS_RANGE"]
    start: IpAddress
    stop: IpAddress

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        first, last = ipaddress.ip_address(self.start), ipaddress.ip_address(self.stop)
        if first.version != last.version:
            raise ValueError("a range needs one address family")
        if first > last:
            raise ValueError("a range must not stop below its start")
        return self


IpItem = Annotated[
    IpAddressItem | SubnetItem | IpRangeItem, Field(discriminator="type")
]


class IpAddressesFilter(_Model):
    type: Literal["IP_ADDRESSES"]
    matchOpposite: StrictBool
    items: Annotated[
        list[IpItem],
        Field(min_length=1, max_length=MAX_SELECTOR_ITEMS),
        AfterValidator(_unique_models),
    ]


IpAddressFilter = Annotated[
    IpAddressesFilter | TrafficMatchingListFilter, Field(discriminator="type")
]


class NetworkFilter(_Model):
    networkIds: UuidSet
    matchOpposite: StrictBool


class VpnServerFilter(_Model):
    vpnServerIds: UuidSet
    matchOpposite: StrictBool


class MacAddressFilter(_Model):
    macAddresses: MacSet


class IpAddressTraffic(_Model):
    type: Literal["IP_ADDRESS"]
    ipAddressFilter: IpAddressFilter
    portFilter: PortFilter | None = None


class NetworkTraffic(_Model):
    type: Literal["NETWORK"]
    networkFilter: NetworkFilter
    portFilter: PortFilter | None = None


class MacAddressTraffic(_Model):
    type: Literal["MAC_ADDRESS"]
    macAddressFilter: MacAddressFilter
    portFilter: PortFilter | None = None


class PortTraffic(_Model):
    type: Literal["PORT"]
    portFilter: PortFilter


class VpnServerTraffic(_Model):
    type: Literal["VPN_SERVER"]
    vpnServerFilter: VpnServerFilter
    portFilter: PortFilter | None = None


SourceTrafficFilter = Annotated[
    IpAddressTraffic
    | NetworkTraffic
    | MacAddressTraffic
    | PortTraffic
    | VpnServerTraffic,
    Field(discriminator="type"),
]
DestinationTrafficFilter = Annotated[
    IpAddressTraffic | NetworkTraffic | PortTraffic | VpnServerTraffic,
    Field(discriminator="type"),
]


class PolicySource(_Model):
    zoneId: UUID
    trafficFilter: SourceTrafficFilter | None = None


class PolicyDestination(_Model):
    zoneId: UUID
    trafficFilter: DestinationTrafficFilter | None = None


class TimeFilter(_Model):
    startTime: Annotated[str, Field(pattern=_TIME)]
    stopTime: Annotated[str, Field(pattern=_TIME)]


Weekdays = _members(
    Literal[
        "MONDAY",
        "TUESDAY",
        "WEDNESDAY",
        "THURSDAY",
        "FRIDAY",
        "SATURDAY",
        "SUNDAY",
    ],
    7,
)


class EveryDaySchedule(_Model):
    mode: Literal["EVERY_DAY"]
    timeFilter: TimeFilter


class EveryWeekSchedule(_Model):
    mode: Literal["EVERY_WEEK"]
    repeatOnDays: Weekdays
    timeFilter: TimeFilter | None = None


class OneTimeSchedule(_Model):
    mode: Literal["ONE_TIME_ONLY"]
    date: IsoDate
    timeFilter: TimeFilter


class CustomSchedule(_Model):
    mode: Literal["CUSTOM"]
    repeatOnDays: Weekdays
    startDate: IsoDate
    stopDate: IsoDate
    timeFilter: TimeFilter | None = None

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.startDate > self.stopDate:
            raise ValueError("a schedule must not stop before it starts")
        return self


Schedule = Annotated[
    EveryDaySchedule | EveryWeekSchedule | OneTimeSchedule | CustomSchedule,
    Field(discriminator="mode"),
]
ConnectionStates = _members(Literal["NEW", "INVALID", "ESTABLISHED", "RELATED"], 4)
IpsecFilter = Literal["MATCH_ENCRYPTED", "MATCH_NOT_ENCRYPTED"]


class PolicyFields(_Model):
    """Every write field except `enabled`, which the caller may not choose."""

    name: Name
    description: Description | None = None
    loggingEnabled: StrictBool
    reportFlowEnabled: StrictBool | None = None
    action: Action
    source: PolicySource
    destination: PolicyDestination
    ipProtocolScope: IpProtocolScope
    connectionStateFilter: ConnectionStates | None = None
    ipsecFilter: IpsecFilter | None = None
    schedule: Schedule | None = None

    @model_validator(mode="after")
    def _addresses_fit_the_ip_version(self) -> Self:
        version = self.ipProtocolScope.ipVersion
        for side in (self.source, self.destination):
            selector = getattr(side.trafficFilter, "ipAddressFilter", None)
            if not isinstance(selector, IpAddressesFilter):
                continue
            for item in selector.items:
                text = item.start if isinstance(item, IpRangeItem) else item.value
                if version != "IPV4_AND_IPV6" and (":" in text) != (version == "IPV6"):
                    raise ValueError(f"address {text!r} does not fit {version}")
        return self


class PolicyBody(PolicyFields):
    enabled: StrictBool


def canonical(body: Mapping[str, Any]) -> dict[str, Any]:
    """Validate a policy write body and return its one canonical form."""
    return PolicyBody.model_validate(body).model_dump(mode="json", exclude_none=True)


def list_references(body: Mapping[str, Any]) -> list[tuple[str, UUID]]:
    """Return ("ip" | "port", id) for each traffic matching list a body names."""
    policy = PolicyBody.model_validate(body)
    references: list[tuple[str, UUID]] = []
    for side in (policy.source, policy.destination):
        for kind, name in (("ip", "ipAddressFilter"), ("port", "portFilter")):
            selector = getattr(side.trafficFilter, name, None)
            if isinstance(selector, TrafficMatchingListFilter):
                references.append((kind, selector.trafficMatchingListId))
    return references


_IP_SPELLINGS: dict[str, tuple[tuple[str, ...], Callable[[str], str]]] = {
    "IP_ADDRESS": (("value",), _canonical_address),
    "SUBNET": (("value",), _canonical_network),
    "IP_ADDRESS_RANGE": (("start", "stop"), _canonical_address),
}


def _sort_key(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _respelled(canonicalize: Callable[[str], str], text: str) -> str:
    try:
        return canonicalize(text)
    except ValueError:
        return text


def normalized(value: Any) -> Any:
    """Return a value that ignores controller ordering and address spelling.

    Only the arrays named in `_UNORDERED` are sorted. Every other list keeps
    its order, because its order can change what a rule matches.
    """
    if isinstance(value, list):
        return [normalized(member) for member in value]
    if not isinstance(value, dict):
        return value
    result = {key: normalized(member) for key, member in value.items()}
    kind = result.get("type")
    spelling = _IP_SPELLINGS.get(kind) if isinstance(kind, str) else None
    if spelling is not None:
        for field in spelling[0]:
            if isinstance(result.get(field), str):
                result[field] = _respelled(spelling[1], result[field])
    macs = result.get("macAddresses")
    if isinstance(macs, list):
        result["macAddresses"] = [
            mac.lower() if isinstance(mac, str) else mac for mac in macs
        ]
    for key in _UNORDERED:
        if isinstance(result.get(key), list):
            result[key] = sorted(result[key], key=_sort_key)
    return result
