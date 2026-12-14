from __future__ import annotations

import copy
import ipaddress
from uuid import UUID

import pytest
from pydantic import ValidationError

from unifi_agent_mcp.network_api import MAX_SELECTOR_ITEMS
from unifi_agent_mcp.policy_schema import canonical, list_references, normalized

SOURCE = "a2000000-0000-4000-8000-000000000001"
DESTINATION = "a2000000-0000-4000-8000-000000000002"
NETWORK_A = "a2000000-0000-4000-8000-000000000003"
NETWORK_B = "a2000000-0000-4000-8000-000000000004"
VPN_SERVER = "a2000000-0000-4000-8000-000000000005"
PORT_LIST = "a2000000-0000-4000-8000-000000000006"
ADDRESS_LIST = "a2000000-0000-4000-8000-000000000007"


def policy(**overrides):
    body = {
        "name": "Example",
        "enabled": False,
        "loggingEnabled": False,
        "action": {"type": "BLOCK"},
        "source": {"zoneId": SOURCE},
        "destination": {"zoneId": DESTINATION},
        "ipProtocolScope": {"ipVersion": "IPV4"},
    }
    body.update(overrides)
    return body


def side(zone, traffic_filter=None):
    return {"zoneId": zone} | (
        {} if traffic_filter is None else {"trafficFilter": traffic_filter}
    )


def source(traffic_filter):
    return policy(source=side(SOURCE, traffic_filter))


def destination(traffic_filter):
    return policy(destination=side(DESTINATION, traffic_filter))


def addresses(*items, opposite=False):
    return {
        "type": "IP_ADDRESS",
        "ipAddressFilter": {
            "type": "IP_ADDRESSES",
            "matchOpposite": opposite,
            "items": list(items),
        },
    }


def ip(value):
    return {"type": "IP_ADDRESS", "value": value}


def subnet(value):
    return {"type": "SUBNET", "value": value}


def span(start, stop):
    return {"type": "IP_ADDRESS_RANGE", "start": start, "stop": stop}


def ports(*items, opposite=False):
    return {
        "type": "PORT",
        "portFilter": {
            "type": "PORTS",
            "matchOpposite": opposite,
            "items": list(items),
        },
    }


def port(value):
    return {"type": "PORT_NUMBER", "value": value}


def port_span(start, stop):
    return {"type": "PORT_NUMBER_RANGE", "start": start, "stop": stop}


def scope(version, protocol_filter=None):
    value = {"ipVersion": version}
    if protocol_filter is not None:
        value["protocolFilter"] = protocol_filter
    return policy(ipProtocolScope=value)


def named(name, opposite=False):
    return {
        "type": "NAMED_PROTOCOL",
        "protocol": {"name": name},
        "matchOpposite": opposite,
    }


def week(**overrides):
    return policy(
        schedule={
            "mode": "EVERY_WEEK",
            "repeatOnDays": ["MONDAY", "FRIDAY"],
            "timeFilter": {"startTime": "08:00", "stopTime": "17:30"},
        }
        | overrides
    )


SHARED_SELECTORS = {
    "ip-addresses": addresses(
        ip("192.0.2.10"),
        subnet("198.51.100.0/24"),
        span("203.0.113.10", "203.0.113.20"),
        opposite=True,
    ),
    "ip-addresses-with-ports": addresses(ip("192.0.2.10"))
    | {
        "portFilter": {
            "type": "PORTS",
            "matchOpposite": False,
            "items": [port(443), port_span(8000, 8080)],
        }
    },
    "ip-list": {
        "type": "IP_ADDRESS",
        "ipAddressFilter": {
            "type": "TRAFFIC_MATCHING_LIST",
            "matchOpposite": True,
            "trafficMatchingListId": ADDRESS_LIST,
        },
    },
    "network": {
        "type": "NETWORK",
        "networkFilter": {"networkIds": [NETWORK_A, NETWORK_B], "matchOpposite": False},
        "portFilter": {
            "type": "TRAFFIC_MATCHING_LIST",
            "matchOpposite": False,
            "trafficMatchingListId": PORT_LIST,
        },
    },
    "ports": ports(port(53), port_span(1024, 2048), opposite=True),
    "port-list": {
        "type": "PORT",
        "portFilter": {
            "type": "TRAFFIC_MATCHING_LIST",
            "matchOpposite": False,
            "trafficMatchingListId": PORT_LIST,
        },
    },
    "vpn-server": {
        "type": "VPN_SERVER",
        "vpnServerFilter": {"vpnServerIds": [VPN_SERVER], "matchOpposite": True},
    },
}
MAC_SELECTOR = {
    "type": "MAC_ADDRESS",
    "macAddressFilter": {"macAddresses": ["00:00:5e:00:53:01", "00:00:5e:00:53:02"]},
}


@pytest.mark.parametrize("name", SHARED_SELECTORS)
@pytest.mark.parametrize("build", [source, destination], ids=["source", "destination"])
def test_each_shared_selector_family_round_trips(name, build):
    body = build(SHARED_SELECTORS[name])
    assert canonical(body) == body
    assert canonical(canonical(body)) == canonical(body)


def test_a_mac_selector_exists_for_the_source_only():
    body = source(MAC_SELECTOR)
    assert canonical(body) == body
    with pytest.raises(ValidationError, match="MAC_ADDRESS"):
        canonical(destination(MAC_SELECTOR))


@pytest.mark.parametrize(
    ("version", "members"),
    [
        (
            "IPV6",
            [
                ip("2001:db8::1"),
                subnet("2001:db8:1::/48"),
                span("2001:db8::10", "2001:db8::20"),
            ],
        ),
        (
            "IPV4_AND_IPV6",
            [ip("192.0.2.1"), ip("2001:db8::1"), span("192.0.2.1", "192.0.2.9")],
        ),
    ],
)
def test_address_families_follow_the_ip_version(version, members):
    body = source(addresses(*members)) | {"ipProtocolScope": {"ipVersion": version}}
    assert canonical(body) == body


@pytest.mark.parametrize(
    "action",
    [
        {"type": "ALLOW", "allowReturnTraffic": False},
        {"type": "ALLOW", "allowReturnTraffic": True},
        {"type": "BLOCK"},
        {"type": "REJECT"},
    ],
)
def test_each_action_round_trips(action):
    body = policy(action=action)
    assert canonical(body) == body


@pytest.mark.parametrize(
    "protocol_scope",
    [
        scope("IPV4"),
        scope("IPV4", named("TCP")),
        scope("IPV4", named("ICMP", opposite=True)),
        scope("IPV4", {"type": "PRESET", "preset": {"name": "TCP_UDP"}}),
        scope(
            "IPV4",
            {"type": "PROTOCOL_NUMBER", "protocolNumber": 0, "matchOpposite": False},
        ),
        scope("IPV4_AND_IPV6", named("UDP")),
        scope("IPV4_AND_IPV6", {"type": "PRESET", "preset": {"name": "TCP_UDP"}}),
        scope("IPV6", named("ICMPV6")),
        scope("IPV6", named("IPV6_FRAG")),
        scope(
            "IPV6",
            {"type": "PROTOCOL_NUMBER", "protocolNumber": 255, "matchOpposite": True},
        ),
    ],
)
def test_each_protocol_filter_round_trips(protocol_scope):
    assert canonical(protocol_scope) == protocol_scope


@pytest.mark.parametrize(
    "schedule",
    [
        {
            "mode": "EVERY_DAY",
            "timeFilter": {"startTime": "00:00", "stopTime": "23:59"},
        },
        {"mode": "EVERY_WEEK", "repeatOnDays": ["SUNDAY"]},
        {
            "mode": "EVERY_WEEK",
            "repeatOnDays": ["MONDAY", "TUESDAY"],
            "timeFilter": {"startTime": "22:00", "stopTime": "06:00"},
        },
        {
            "mode": "ONE_TIME_ONLY",
            "date": "2030-02-28",
            "timeFilter": {"startTime": "08:00", "stopTime": "09:00"},
        },
        {
            "mode": "CUSTOM",
            "repeatOnDays": ["SATURDAY", "SUNDAY"],
            "startDate": "2030-01-01",
            "stopDate": "2030-01-01",
        },
        {
            "mode": "CUSTOM",
            "repeatOnDays": ["MONDAY"],
            "startDate": "2030-01-01",
            "stopDate": "2030-12-31",
            "timeFilter": {"startTime": "08:00", "stopTime": "17:00"},
        },
    ],
)
def test_each_schedule_mode_round_trips(schedule):
    body = policy(schedule=schedule)
    assert canonical(body) == body


def test_optional_policy_fields_round_trip():
    body = policy(
        description="Synthetic description",
        reportFlowEnabled=True,
        connectionStateFilter=["NEW", "RELATED"],
        ipsecFilter="MATCH_ENCRYPTED",
    )
    assert canonical(body) == body


def test_canonical_form_respells_values_and_keeps_member_order():
    body = policy(
        name="  Padded name  ",
        source=side(
            SOURCE.upper(),
            addresses(
                ip("2001:DB8:0:0:0:0:0:1"),
                subnet("192.0.2.0/255.255.255.0"),
                span("2001:db8::0010", "2001:DB8::20"),
                subnet("192.0.2.77"),
            )
            | {"portFilter": ports(port(8080), port(80))["portFilter"]},
        ),
        ipProtocolScope={"ipVersion": "IPV4_AND_IPV6"},
    )
    expected = canonical(body)
    assert expected["name"] == "Padded name"
    assert expected["source"]["zoneId"] == SOURCE
    filter_ = expected["source"]["trafficFilter"]
    assert filter_["ipAddressFilter"]["items"] == [
        ip("2001:db8::1"),
        subnet("192.0.2.0/24"),
        span("2001:db8::10", "2001:db8::20"),
        subnet("192.0.2.77/32"),
    ]
    assert [item["value"] for item in filter_["portFilter"]["items"]] == [8080, 80]
    network = policy(
        source=side(
            SOURCE,
            {
                "type": "NETWORK",
                "networkFilter": {
                    "networkIds": [NETWORK_A.upper()],
                    "matchOpposite": False,
                },
            },
        )
    )
    assert canonical(network)["source"]["trafficFilter"]["networkFilter"] == {
        "networkIds": [NETWORK_A],
        "matchOpposite": False,
    }
    macs = policy(
        source=side(
            SOURCE,
            {
                "type": "MAC_ADDRESS",
                "macAddressFilter": {"macAddresses": ["00:00:5E:00:53:0A"]},
            },
        )
    )
    assert canonical(macs)["source"]["trafficFilter"]["macAddressFilter"] == {
        "macAddresses": ["00:00:5e:00:53:0a"]
    }


def test_canonical_form_omits_absent_optional_fields():
    assert set(canonical(policy())) == {
        "name",
        "enabled",
        "loggingEnabled",
        "action",
        "source",
        "destination",
        "ipProtocolScope",
    }


def many_addresses(count):
    start = ipaddress.ip_address("203.0.113.0")
    return [ip(str(start + offset)) for offset in range(count)]


def many_macs(count):
    return [f"00:00:5e:00:53:{offset:02x}" for offset in range(count)]


def many_ids(count):
    return [
        str(UUID(int=0xA2000000_0000_4000_8000_000000000100 + n)) for n in range(count)
    ]


def test_a_selector_array_holds_at_most_the_shared_bound():
    assert MAX_SELECTOR_ITEMS == 200
    limit = MAX_SELECTOR_ITEMS
    accepted = [
        source(addresses(*many_addresses(limit))),
        source(ports(*[port(n) for n in range(1, limit + 1)])),
        source(
            {
                "type": "NETWORK",
                "networkFilter": {
                    "networkIds": many_ids(limit),
                    "matchOpposite": False,
                },
            }
        ),
        source(
            {
                "type": "VPN_SERVER",
                "vpnServerFilter": {
                    "vpnServerIds": many_ids(limit),
                    "matchOpposite": False,
                },
            }
        ),
        source(
            {
                "type": "MAC_ADDRESS",
                "macAddressFilter": {"macAddresses": many_macs(limit)},
            }
        ),
    ]
    for body in accepted:
        assert canonical(body) == body
    refused = [
        source(addresses(*many_addresses(limit + 1))),
        source(ports(*[port(n) for n in range(1, limit + 2)])),
        source(
            {
                "type": "NETWORK",
                "networkFilter": {
                    "networkIds": many_ids(limit + 1),
                    "matchOpposite": False,
                },
            }
        ),
        source(
            {
                "type": "VPN_SERVER",
                "vpnServerFilter": {
                    "vpnServerIds": many_ids(limit + 1),
                    "matchOpposite": False,
                },
            }
        ),
        source(
            {
                "type": "MAC_ADDRESS",
                "macAddressFilter": {"macAddresses": many_macs(limit + 1)},
            }
        ),
    ]
    for body in refused:
        with pytest.raises(ValidationError, match="at most 200"):
            canonical(body)


REFUSED = {
    "ipv6-address-in-an-ipv4-policy": (
        source(addresses(ip("2001:db8::1"))),
        "does not fit IPV4",
    ),
    "ipv6-subnet-in-an-ipv4-policy": (
        source(addresses(subnet("2001:db8::/32"))),
        "does not fit IPV4",
    ),
    "ipv6-range-in-an-ipv4-policy": (
        source(addresses(span("2001:db8::1", "2001:db8::2"))),
        "does not fit IPV4",
    ),
    "ipv4-address-in-an-ipv6-policy": (
        source(addresses(ip("192.0.2.1"))) | {"ipProtocolScope": {"ipVersion": "IPV6"}},
        "does not fit IPV6",
    ),
    "ipv4-subnet-on-the-destination-of-an-ipv6-policy": (
        destination(addresses(subnet("192.0.2.0/24")))
        | {"ipProtocolScope": {"ipVersion": "IPV6"}},
        "does not fit IPV6",
    ),
    "range-across-families": (
        source(addresses(span("192.0.2.1", "2001:db8::1")))
        | {"ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"}},
        "one address family",
    ),
    "range-that-stops-below-its-start": (
        source(addresses(span("192.0.2.9", "192.0.2.1"))),
        "must not stop below",
    ),
    "scoped-ipv6-address": (
        source(addresses(ip("fe80::1%eth0")))
        | {"ipProtocolScope": {"ipVersion": "IPV6"}},
        "scoped",
    ),
    "scoped-ipv6-range-end": (
        source(addresses(span("fe80::1", "fe80::2%eth0")))
        | {"ipProtocolScope": {"ipVersion": "IPV6"}},
        "scoped",
    ),
    "host-bits-in-a-subnet": (source(addresses(subnet("192.0.2.5/24"))), "host bits"),
    "not-an-address": (source(addresses(ip("192.0.2.256"))), "does not appear"),
    "address-with-whitespace": (source(addresses(ip(" 192.0.2.1"))), "does not appear"),
    "duplicate-address": (
        source(addresses(ip("192.0.2.1"), ip("192.0.2.1"))),
        "unique",
    ),
    "duplicate-after-ipv6-respelling": (
        source(addresses(ip("2001:db8::1"), ip("2001:0DB8:0:0:0:0:0:1")))
        | {"ipProtocolScope": {"ipVersion": "IPV6"}},
        "unique",
    ),
    "duplicate-after-subnet-respelling": (
        source(addresses(subnet("192.0.2.0/24"), subnet("192.0.2.0/255.255.255.0"))),
        "unique",
    ),
    "duplicate-port": (source(ports(port(80), port(80))), "unique"),
    "duplicate-port-range": (source(ports(port_span(1, 5), port_span(1, 5))), "unique"),
    "duplicate-network-after-case-folding": (
        source(
            {
                "type": "NETWORK",
                "networkFilter": {
                    "networkIds": [NETWORK_A, NETWORK_A.upper()],
                    "matchOpposite": False,
                },
            }
        ),
        "unique",
    ),
    "duplicate-mac-after-case-folding": (
        source(
            {
                "type": "MAC_ADDRESS",
                "macAddressFilter": {
                    "macAddresses": ["00:00:5e:00:53:0a", "00:00:5E:00:53:0A"]
                },
            }
        ),
        "unique",
    ),
    "empty-address-items": (source(addresses()), "at least 1"),
    "empty-port-items": (source(ports()), "at least 1"),
    "port-range-below-its-start": (
        source(ports(port_span(2000, 1000))),
        "must not stop below",
    ),
    "port-zero": (source(ports(port(0))), "greater than or equal to 1"),
    "port-above-65535": (source(ports(port(65536))), "less than or equal to 65535"),
    "port-range-end-above-65535": (
        source(ports(port_span(1, 70000))),
        "less than or equal to 65535",
    ),
    "boolean-as-a-port": (source(ports(port(True))), "valid integer"),
    "text-as-a-port": (source(ports(port("80"))), "valid integer"),
    "icmp-on-ipv6": (scope("IPV6", named("ICMP")), "not allowed for IPV6"),
    "icmpv6-on-ipv4": (scope("IPV4", named("ICMPV6")), "not allowed for IPV4"),
    "icmp-on-dual-stack": (
        scope("IPV4_AND_IPV6", named("ICMP")),
        "not allowed for IPV4_AND_IPV6",
    ),
    "ipv4-only-protocol-on-dual-stack": (
        scope("IPV4_AND_IPV6", named("AX_25")),
        "not allowed",
    ),
    "ipv6-only-protocol-on-ipv4": (
        scope("IPV4", named("IPV6_ROUTE")),
        "not allowed for IPV4",
    ),
    "lower-case-protocol-name": (scope("IPV4", named("tcp")), "not allowed"),
    "unknown-protocol-name": (scope("IPV4", named("NOT_A_PROTOCOL")), "not allowed"),
    "icmp-type-filter": (
        scope("IPV4", named("ICMP") | {"typenameFilter": "ECHO_REQUEST"}),
        "Extra inputs",
    ),
    "icmpv6-type-filter": (
        scope("IPV6", named("ICMPV6") | {"typenameFilter": "ECHO_REQUEST"}),
        "Extra inputs",
    ),
    "icmp-type-filter-inside-the-protocol": (
        scope(
            "IPV4",
            {
                "type": "NAMED_PROTOCOL",
                "protocol": {"name": "ICMP", "typenameFilter": "ECHO_REQUEST"},
                "matchOpposite": False,
            },
        ),
        "Extra inputs",
    ),
    "preset-with-match-opposite": (
        scope(
            "IPV4",
            {"type": "PRESET", "preset": {"name": "TCP_UDP"}, "matchOpposite": False},
        ),
        "Extra inputs",
    ),
    "unknown-preset": (
        scope("IPV4", {"type": "PRESET", "preset": {"name": "ICMP_ALL"}}),
        "TCP_UDP",
    ),
    "protocol-number-256": (
        scope(
            "IPV4",
            {"type": "PROTOCOL_NUMBER", "protocolNumber": 256, "matchOpposite": False},
        ),
        "less than or equal to 255",
    ),
    "negative-protocol-number": (
        scope(
            "IPV4",
            {"type": "PROTOCOL_NUMBER", "protocolNumber": -1, "matchOpposite": False},
        ),
        "greater than or equal to 0",
    ),
    "domain-source": (
        source(
            {
                "type": "DOMAIN",
                "domainFilter": {"type": "DOMAINS", "domains": ["example.test"]},
            }
        ),
        "DOMAIN",
    ),
    "domain-destination": (
        destination(
            {
                "type": "DOMAIN",
                "domainFilter": {"type": "DOMAINS", "domains": ["example.test"]},
            }
        ),
        "DOMAIN",
    ),
    "region-destination": (
        destination({"type": "REGION", "regionFilter": {"regions": ["PL"]}}),
        "REGION",
    ),
    "application-destination": (
        destination(
            {"type": "APPLICATION", "applicationFilter": {"applicationIds": [1]}}
        ),
        "APPLICATION",
    ),
    "application-category-destination": (
        destination(
            {
                "type": "APPLICATION_CATEGORY",
                "applicationCategoryFilter": {"applicationCategoryIds": [1]},
            }
        ),
        "APPLICATION_CATEGORY",
    ),
    "ipv6-interface-identifier-destination": (
        destination(
            {
                "type": "IPV6_IID",
                "ipv6IidFilter": {"ipv6Iid": "::1", "matchOpposite": False},
            }
        ),
        "IPV6_IID",
    ),
    "site-to-site-tunnel-source": (
        source(
            {
                "type": "SITE_TO_SITE_VPN_TUNNEL",
                "siteToSiteVpnTunnelFilter": {"siteToSiteVpnTunnelId": NETWORK_A},
            }
        ),
        "SITE_TO_SITE_VPN_TUNNEL",
    ),
    "source-mac-string-variant": (
        source(addresses(ip("192.0.2.1")) | {"macAddressFilter": "00:00:5e:00:53:01"}),
        "Extra inputs",
    ),
    "unknown-selector-type": (source({"type": "SOMETHING_ELSE"}), "SOMETHING_ELSE"),
    "selector-missing-its-filter": (source({"type": "NETWORK"}), "networkFilter"),
    "selector-with-a-foreign-filter": (
        source(
            addresses(ip("192.0.2.1"))
            | {"networkFilter": {"networkIds": [NETWORK_A], "matchOpposite": False}}
        ),
        "Extra inputs",
    ),
    "network-selector-without-networks": (
        source(
            {
                "type": "NETWORK",
                "networkFilter": {"networkIds": [], "matchOpposite": False},
            }
        ),
        "at least 1",
    ),
    "network-id-that-is-not-a-uuid": (
        source(
            {
                "type": "NETWORK",
                "networkFilter": {"networkIds": ["not-a-uuid"], "matchOpposite": False},
            }
        ),
        "UUID",
    ),
    "mac-with-hyphens": (
        source(
            {
                "type": "MAC_ADDRESS",
                "macAddressFilter": {"macAddresses": ["00-00-5e-00-53-01"]},
            }
        ),
        "six colon-separated",
    ),
    "mac-with-five-octets": (
        source(
            {
                "type": "MAC_ADDRESS",
                "macAddressFilter": {"macAddresses": ["00:00:5e:00:53"]},
            }
        ),
        "six colon-separated",
    ),
    "mac-that-is-not-hex": (
        source(
            {
                "type": "MAC_ADDRESS",
                "macAddressFilter": {"macAddresses": ["00:00:5e:00:53:zz"]},
            }
        ),
        "six colon-separated",
    ),
    "mac-filter-with-match-opposite": (
        source(
            {
                "type": "MAC_ADDRESS",
                "macAddressFilter": {
                    "macAddresses": ["00:00:5e:00:53:01"],
                    "matchOpposite": False,
                },
            }
        ),
        "Extra inputs",
    ),
    "list-reference-with-items": (
        source(
            {
                "type": "PORT",
                "portFilter": {
                    "type": "TRAFFIC_MATCHING_LIST",
                    "matchOpposite": False,
                    "trafficMatchingListId": PORT_LIST,
                    "items": [],
                },
            }
        ),
        "Extra inputs",
    ),
    "action-allow-without-return-traffic": (
        policy(action={"type": "ALLOW"}),
        "allowReturnTraffic",
    ),
    "action-block-with-return-traffic": (
        policy(action={"type": "BLOCK", "allowReturnTraffic": True}),
        "Extra inputs",
    ),
    "unknown-action": (policy(action={"type": "DROP"}), "DROP"),
    "text-as-a-boolean": (policy(enabled="false"), "valid boolean"),
    "number-as-a-boolean": (policy(loggingEnabled=0), "valid boolean"),
    "empty-name": (policy(name="   "), "at least 1"),
    "name-over-128": (policy(name="n" * 129), "at most 128"),
    "description-over-512": (policy(description="d" * 513), "at most 512"),
    "unknown-top-level-field": (policy(newControllerField="x"), "Extra inputs"),
    "missing-name": (
        {key: value for key, value in policy().items() if key != "name"},
        "name",
    ),
    "empty-connection-states": (policy(connectionStateFilter=[]), "at least 1"),
    "duplicate-connection-states": (
        policy(connectionStateFilter=["NEW", "NEW"]),
        "unique",
    ),
    "unknown-connection-state": (policy(connectionStateFilter=["UNTRACKED"]), "NEW"),
    "unknown-ipsec-filter": (policy(ipsecFilter="MATCH_ANY"), "MATCH_ENCRYPTED"),
    "time-without-leading-zero": (
        week(timeFilter={"startTime": "8:00", "stopTime": "17:00"}),
        "pattern",
    ),
    "time-24-00": (
        week(timeFilter={"startTime": "08:00", "stopTime": "24:00"}),
        "pattern",
    ),
    "minute-60": (
        week(timeFilter={"startTime": "08:60", "stopTime": "17:00"}),
        "pattern",
    ),
    "time-with-seconds": (
        week(timeFilter={"startTime": "08:00:00", "stopTime": "17:00"}),
        "pattern",
    ),
    "time-with-trailing-newline": (
        week(timeFilter={"startTime": "08:00\n", "stopTime": "17:00"}),
        "pattern",
    ),
    # Arabic-Indic digits, placed where a Unicode-aware \d would accept them.
    "time-with-a-non-ascii-hour-digit": (
        week(timeFilter={"startTime": "0\u0668:00", "stopTime": "17:00"}),
        "pattern",
    ),
    "time-with-a-non-ascii-minute-digit": (
        week(timeFilter={"startTime": "08:00", "stopTime": "17:3\u0660"}),
        "pattern",
    ),
    "week-without-days": (week(repeatOnDays=[]), "at least 1"),
    "week-with-duplicate-days": (week(repeatOnDays=["MONDAY", "MONDAY"]), "unique"),
    "week-with-unknown-day": (week(repeatOnDays=["FUNDAY"]), "MONDAY"),
    "every-day-without-times": (policy(schedule={"mode": "EVERY_DAY"}), "timeFilter"),
    "one-time-without-times": (
        policy(schedule={"mode": "ONE_TIME_ONLY", "date": "2030-01-01"}),
        "timeFilter",
    ),
    "unknown-schedule-mode": (policy(schedule={"mode": "ALWAYS"}), "ALWAYS"),
    "date-with-month-13": (
        policy(
            schedule={
                "mode": "ONE_TIME_ONLY",
                "date": "2030-13-01",
                "timeFilter": {"startTime": "08:00", "stopTime": "09:00"},
            }
        ),
        "real calendar date",
    ),
    "date-that-does-not-exist": (
        policy(
            schedule={
                "mode": "ONE_TIME_ONLY",
                "date": "2030-02-30",
                "timeFilter": {"startTime": "08:00", "stopTime": "09:00"},
            }
        ),
        "real calendar date",
    ),
    "compact-date": (
        policy(
            schedule={
                "mode": "ONE_TIME_ONLY",
                "date": "20300101",
                "timeFilter": {"startTime": "08:00", "stopTime": "09:00"},
            }
        ),
        "YYYY-MM-DD",
    ),
    "iso-week-date-of-length-ten": (
        policy(
            schedule={
                "mode": "ONE_TIME_ONLY",
                "date": "2030-W01-1",
                "timeFilter": {"startTime": "08:00", "stopTime": "09:00"},
            }
        ),
        "YYYY-MM-DD",
    ),
    "date-without-zero-padding": (
        policy(
            schedule={
                "mode": "ONE_TIME_ONLY",
                "date": "2030-1-1",
                "timeFilter": {"startTime": "08:00", "stopTime": "09:00"},
            }
        ),
        "YYYY-MM-DD",
    ),
    "date-with-a-time-part": (
        policy(
            schedule={
                "mode": "ONE_TIME_ONLY",
                "date": "2030-01-01T00:00",
                "timeFilter": {"startTime": "08:00", "stopTime": "09:00"},
            }
        ),
        "YYYY-MM-DD",
    ),
    "custom-schedule-that-stops-before-it-starts": (
        policy(
            schedule={
                "mode": "CUSTOM",
                "repeatOnDays": ["MONDAY"],
                "startDate": "2030-06-01",
                "stopDate": "2030-05-31",
            }
        ),
        "must not stop before",
    ),
}


@pytest.mark.parametrize(("body", "message"), list(REFUSED.values()), ids=list(REFUSED))
def test_everything_outside_the_supported_profile_is_refused(body, message):
    with pytest.raises(ValidationError, match=message):
        canonical(body)


def test_canonical_does_not_mutate_its_input():
    body = source(addresses(ip("192.0.2.1")))
    before = copy.deepcopy(body)
    canonical(body)
    assert body == before


def test_list_references_name_both_sides_and_both_kinds():
    body = policy(
        source=side(
            SOURCE,
            SHARED_SELECTORS["ip-list"]
            | {"portFilter": SHARED_SELECTORS["port-list"]["portFilter"]},
        ),
        destination=side(DESTINATION, SHARED_SELECTORS["port-list"]),
    )
    assert list_references(body) == [
        ("ip", UUID(ADDRESS_LIST)),
        ("port", UUID(PORT_LIST)),
        ("port", UUID(PORT_LIST)),
    ]
    assert list_references(policy()) == []
    assert list_references(source(addresses(ip("192.0.2.1")))) == []


def test_list_references_refuse_an_invalid_body():
    with pytest.raises(ValidationError):
        list_references(policy(newControllerField="x"))


def test_normalized_ignores_the_order_of_unordered_arrays_only():
    low = {"type": "PORT_NUMBER", "value": 80}
    high = {"type": "PORT_NUMBER", "value": 443}
    left = {
        "items": [low, high],
        "connectionStateFilter": ["NEW", "RELATED"],
        "networkIds": [NETWORK_A, NETWORK_B],
        "vpnServerIds": [VPN_SERVER, NETWORK_A],
        "repeatOnDays": ["MONDAY", "FRIDAY"],
        "macAddresses": ["00:00:5e:00:53:01", "00:00:5e:00:53:02"],
        "ordered": [low, high],
        "nested": {"ordered": [3, 1, 2], "list": [["b", "a"], ["d", "c"]]},
    }
    right = {
        "items": [high, low],
        "connectionStateFilter": ["RELATED", "NEW"],
        "networkIds": [NETWORK_B, NETWORK_A],
        "vpnServerIds": [NETWORK_A, VPN_SERVER],
        "repeatOnDays": ["FRIDAY", "MONDAY"],
        "macAddresses": ["00:00:5E:00:53:02", "00:00:5E:00:53:01"],
        "ordered": [low, high],
        "nested": {"ordered": [3, 1, 2], "list": [["b", "a"], ["d", "c"]]},
    }
    assert normalized(left) == normalized(right)
    for key in ("ordered", "nested"):
        assert normalized(left)[key] == left[key]
    # A reordered list under any other key is a real difference.
    for changed in (
        {**right, "ordered": [high, low]},
        {**right, "nested": {"ordered": [1, 2, 3], "list": [["b", "a"], ["d", "c"]]}},
        {**right, "nested": {"ordered": [3, 1, 2], "list": [["d", "c"], ["b", "a"]]}},
        {**right, "nested": {"ordered": [3, 1, 2], "list": [["a", "b"], ["d", "c"]]}},
    ):
        assert normalized(left) != normalized(changed)


def test_normalized_never_reorders_a_list_it_does_not_name():
    value = {"zzz": [3, 1, 2], "other": [{"b": 1}, {"a": 1}], "tuples": [["b"], ["a"]]}
    assert normalized(value) == value
    assert normalized([3, 1, 2]) == [3, 1, 2]
    assert normalized({"items": [{"b": 1}, {"a": 1}]})["items"] == [{"a": 1}, {"b": 1}]


def test_normalized_respells_addresses_inside_typed_items_only():
    left = {
        "items": [
            {"type": "IP_ADDRESS", "value": "2001:DB8:0:0:0:0:0:1"},
            {"type": "SUBNET", "value": "2001:0db8:1::/48"},
            {
                "type": "IP_ADDRESS_RANGE",
                "start": "2001:DB8::0010",
                "stop": "2001:db8::20",
            },
        ]
    }
    right = {
        "items": [
            {
                "type": "IP_ADDRESS_RANGE",
                "start": "2001:db8::10",
                "stop": "2001:DB8::20",
            },
            {"type": "IP_ADDRESS", "value": "2001:db8::1"},
            {"type": "SUBNET", "value": "2001:db8:1::/48"},
        ]
    }
    assert normalized(left) == normalized(right)
    untyped = {"type": "NAME", "value": "2001:DB8::1"}
    assert normalized(untyped) == untyped
    assert normalized({"value": "2001:DB8::1"}) == {"value": "2001:DB8::1"}


def test_normalized_keeps_what_it_cannot_parse_as_a_difference():
    left = {"items": [{"type": "IP_ADDRESS", "value": "not an address"}]}
    assert normalized(left) == left
    # Host bits are a real difference, not something to round away.
    assert normalized({"type": "SUBNET", "value": "192.0.2.5/24"}) != normalized(
        {"type": "SUBNET", "value": "192.0.2.0/24"}
    )
    assert normalized({"type": "SUBNET", "value": 5}) == {"type": "SUBNET", "value": 5}
    assert normalized({"type": ["IP_ADDRESS"], "value": "x"}) == {
        "type": ["IP_ADDRESS"],
        "value": "x",
    }


def test_normalized_does_not_touch_its_input_or_scalars():
    value = {
        "items": [{"type": "IP_ADDRESS", "value": "2001:DB8::1"}],
        "macAddresses": ["AA"],
    }
    before = copy.deepcopy(value)
    normalized(value)
    assert value == before
    assert normalized(None) is None
    assert normalized(7) == 7
    assert normalized("text") == "text"
    assert normalized({"macAddresses": ["AB", 1]}) == {"macAddresses": ["ab", 1]}


def test_canonical_bodies_are_stable_under_normalization():
    body = canonical(source(addresses(ip("192.0.2.1"), subnet("198.51.100.0/24"))))
    assert normalized(body) == normalized(canonical(body))
