"""Stdlib HTTPS fake UniFi Integration API and mTLS privilege-broker servers.

Both servers run in background daemon threads inside the contract runner so
state resets between cases are instantaneous and zero external dependencies are
needed.
"""

from __future__ import annotations

import copy
import errno
import json
import ssl
import sys
import threading
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

try:
    from .fixtures import (
        CLIENT_ID,
        DEST_ZONE_ID,
        DEVICE_ID,
        LIST_ID,
        NETWORK_ID,
        NEW_LIST_ID,
        NEW_POLICY_ID,
        OTHER_CLIENT_ID,
        OTHER_NETWORK_ID,
        OTHER_ZONE_ID,
        POLICY_1_ID,
        POLICY_2_ID,
        POLICY_3_ID,
        POLICY_SYSTEM_ID,
        REQUEST_1_ID,
        SITE_ID,
        SOURCE_ZONE_ID,
    )
except ImportError:
    from fixtures import (
        CLIENT_ID,
        DEST_ZONE_ID,
        DEVICE_ID,
        LIST_ID,
        NETWORK_ID,
        NEW_LIST_ID,
        NEW_POLICY_ID,
        OTHER_CLIENT_ID,
        OTHER_NETWORK_ID,
        OTHER_ZONE_ID,
        POLICY_1_ID,
        POLICY_2_ID,
        POLICY_3_ID,
        POLICY_SYSTEM_ID,
        REQUEST_1_ID,
        SITE_ID,
        SOURCE_ZONE_ID,
    )


def default_policy(
    policy_id: str,
    *,
    name: str,
    origin: str = "USER_DEFINED",
    index: int = 10000,
    source_zone: str = SOURCE_ZONE_ID,
    dest_zone: str = DEST_ZONE_ID,
    enabled: bool = False,
    description: str | None = "Contract fixture policy",
    report_flow_enabled: bool | None = None,
    schedule: dict[str, Any] | None = None,
    source_traffic_filter: dict[str, Any] | None = None,
    dest_traffic_filter: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a synthetic UniFi firewall policy matching the Integration API."""
    source: dict[str, Any] = {"zoneId": source_zone}
    if source_traffic_filter is not None:
        source["trafficFilter"] = copy.deepcopy(source_traffic_filter)
    destination: dict[str, Any] = {"zoneId": dest_zone}
    if dest_traffic_filter is not None:
        destination["trafficFilter"] = copy.deepcopy(dest_traffic_filter)
    policy: dict[str, Any] = {
        "id": policy_id,
        "name": name,
        "enabled": enabled,
        "index": index,
        "metadata": {"origin": origin, "configurable": origin == "USER_DEFINED"},
        "action": {"type": "ALLOW", "allowReturnTraffic": True},
        "source": source,
        "destination": destination,
        "ipProtocolScope": {"ipVersion": "IPV4"},
        "loggingEnabled": False,
    }
    if description is not None:
        policy["description"] = description
    if report_flow_enabled is not None:
        policy["reportFlowEnabled"] = report_flow_enabled
    if schedule is not None:
        policy["schedule"] = copy.deepcopy(schedule)
    if extra:
        policy.update(copy.deepcopy(extra))
    return policy


def default_controller_state() -> dict[str, Any]:
    """Build a clean synthetic UniFi controller state for one contract case."""
    return {
        "info": {
            "applicationVersion": "9.1.120",
            "unlisted_info_field": "dropped-by-allowlist",
        },
        "sites": [
            {
                "id": SITE_ID,
                "name": "Lab Site",
                "internalReference": "lab-site",
                "unlisted_site_field": "dropped-by-allowlist",
            }
        ],
        "networks": [
            {
                "id": NETWORK_ID,
                "name": "Corp",
                "vlanId": 10,
                "enabled": True,
                "default": True,
                "management": "GATEWAY",
                "zoneId": SOURCE_ZONE_ID,
                "deviceId": DEVICE_ID,
                "ipv4Configuration": {
                    "hostIpAddress": "192.0.2.1",
                    "prefixLength": 24,
                    "additionalHostIpSubnets": ["198.51.100.0/24"],
                },
                "metadata": {"origin": "SYSTEM_DEFINED", "configurable": False},
                "unlisted_network_field": "dropped-by-allowlist",
            },
            {
                "id": OTHER_NETWORK_ID,
                "name": "Servers",
                "vlanId": 20,
                "enabled": True,
                "default": False,
                "management": "GATEWAY",
                "zoneId": DEST_ZONE_ID,
                "deviceId": DEVICE_ID,
                "ipv4Configuration": {
                    "hostIpAddress": "203.0.113.1",
                    "prefixLength": 24,
                },
                "metadata": {"origin": "USER_DEFINED", "configurable": True},
            },
        ],
        "zones": [
            {
                "id": SOURCE_ZONE_ID,
                "name": "CorpZone",
                "networkIds": [NETWORK_ID],
                "metadata": {"origin": "USER_DEFINED", "configurable": True},
                "unlisted_zone_field": "dropped-by-allowlist",
            },
            {
                "id": DEST_ZONE_ID,
                "name": "ServerZone",
                "networkIds": [OTHER_NETWORK_ID],
                "metadata": {"origin": "USER_DEFINED", "configurable": True},
            },
            {
                "id": OTHER_ZONE_ID,
                "name": "GuestZone",
                "networkIds": [],
                "metadata": {"origin": "USER_DEFINED", "configurable": True},
            },
        ],
        "devices": [
            {
                "id": DEVICE_ID,
                "name": "CoreGateway",
                "model": "UGW-SYN",
                "macAddress": "02:00:00:00:00:01",
                "ipAddress": "192.0.2.1",
                "state": "ONLINE",
                "supported": True,
                "firmwareVersion": "4.2.0",
                "features": {
                    "switching": True,
                    "routing": True,
                    "disabled_feat": False,
                },
                "interfaces": {
                    "ports": [
                        {
                            "idx": 1,
                            "state": "UP",
                            "connector": "RJ45",
                            "speedMbps": 1000,
                            "maxSpeedMbps": 2500,
                            "poeEnabled": True,
                            "poeState": "SUPPLYING",
                            "poePowerWatts": 4.5,
                            "unlisted_port_field": "dropped-by-allowlist",
                        }
                    ]
                },
                "unlisted_device_field": "dropped-by-allowlist",
            }
        ],
        "clients": [
            {
                "id": CLIENT_ID,
                "name": "Workstation-Alpha",
                "type": "WIRED",
                "macAddress": "02:00:00:00:00:10",
                "ipAddress": "192.0.2.10",
                "connectedAt": "2026-12-01T00:00:00Z",
                "uplinkDeviceId": DEVICE_ID,
                "access": {"type": "DEFAULT", "authorized": True},
                "unlisted_client_field": "dropped-by-allowlist",
            },
            {
                "id": OTHER_CLIENT_ID,
                "name": "Host-Beta",
                "type": "WIRELESS",
                "macAddress": "02:00:00:00:00:20",
                "ipAddress": "203.0.113.20",
                "connectedAt": "2026-12-01T00:05:00Z",
                "uplinkDeviceId": DEVICE_ID,
                "access": {"type": "DEFAULT", "authorized": True},
            },
        ],
        "traffic_lists": {
            LIST_ID: {
                "id": LIST_ID,
                "name": "Synthetic Hosts",
                "type": "IPV4_ADDRESSES",
                "items": [
                    {"type": "IP_ADDRESS", "value": "192.0.2.10"},
                    {"type": "SUBNET", "value": "198.51.100.0/24"},
                ],
                "unlisted_list_field": "dropped-by-allowlist",
            }
        },
        "policies": [
            default_policy(
                POLICY_1_ID,
                name="Allow App",
                index=10000,
                source_traffic_filter={
                    "type": "IP_ADDRESS",
                    "ipAddressFilter": {
                        "type": "TRAFFIC_MATCHING_LIST",
                        "matchOpposite": False,
                        "trafficMatchingListId": LIST_ID,
                    },
                    "unlisted_filter_field": "dropped-by-allowlist",
                },
                schedule={
                    "mode": "EVERY_DAY",
                    "timeFilter": {"startTime": "08:00", "stopTime": "18:00"},
                },
            ),
            default_policy(
                POLICY_2_ID,
                name="Allow Metrics",
                index=10001,
                enabled=True,
                description="Metrics flow",
            ),
            default_policy(
                POLICY_3_ID,
                name="Protected Rule",
                index=10002,
                enabled=True,
                description="Protected policy",
            ),
            default_policy(
                POLICY_SYSTEM_ID,
                name="System Default",
                origin="SYSTEM_DEFINED",
                index=2_147_483_647,
                enabled=True,
                description="System rule",
            ),
        ],
        "order": {
            "beforeSystemDefined": [],
            "afterSystemDefined": [POLICY_1_ID, POLICY_2_ID, POLICY_3_ID],
        },
        "acl_rules": [
            {
                "id": "a6000000-0000-4000-8000-000000000001",
                "name": "Allow Workstation ACL",
                "enabled": True,
                "index": 10000,
                "type": "IPV4",
                "action": "ALLOW",
                "networkIdFilter": {"networkIds": [NETWORK_ID]},
                "sourceFilter": {
                    "type": "MAC_ADDRESS",
                    "macAddresses": ["02:00:00:00:00:10"],
                    "ipAddressesOrSubnets": ["192.0.2.10"],
                    "unlisted_acl_field": "dropped-by-allowlist",
                },
                "metadata": {"origin": "USER_DEFINED", "configurable": True},
                "unlisted_acl_field": "dropped-by-allowlist",
            }
        ],
        "device_statistics": {
            DEVICE_ID: {
                "uptimeSec": 86400, "cpuUtilizationPct": 12.5,
                "memoryUtilizationPct": 41.2,
                "uplink": {"txRateBps": 1200000, "rxRateBps": 3400000},
                "unlisted_stat_field": "dropped-by-allowlist",
            }
        },
        "wans": [{
            "id": "a6000000-0000-4000-8000-000000000010", "name": "Primary WAN",
            "enabled": True, "state": "ONLINE", "ipAddress": "198.51.100.2",
            "unlisted_wan_field": "dropped-by-allowlist",
        }],
        "vpn_servers": [{
            "id": "a6000000-0000-4000-8000-000000000020", "name": "Lab VPN",
            "type": "WIREGUARD", "enabled": True, "port": 51820,
            "privateKey": "synthetic-decoy-privkey",
            "unlisted_vpn_field": "dropped-by-allowlist",
        }],
        "vpn_tunnels": [{
            "id": "a6000000-0000-4000-8000-000000000030", "name": "Branch Tunnel",
            "type": "IPSEC", "enabled": True, "state": "UP",
            "preSharedKey": "synthetic-decoy-psk",
            "unlisted_tunnel_field": "dropped-by-allowlist",
        }],
        "wifi_broadcasts": [{
            "id": "a6000000-0000-4000-8000-000000000040", "name": "LabWiFi",
            "enabled": True, "securityProtocol": "WPA3", "networkId": NETWORK_ID,
            "passphrase": "synthetic-decoy-passphrase",
            "unlisted_wifi_field": "dropped-by-allowlist",
        }],
        "dns_policies": [{
            "id": "a6000000-0000-4000-8000-000000000050", "type": "A_RECORD",
            "enabled": True, "domain": "app.example.test",
            "ipv4Address": "192.0.2.50", "ttlSeconds": 300,
            "unlisted_dns_field": "dropped-by-allowlist",
        }],
        "radius_profiles": [{
            "id": "a6000000-0000-4000-8000-000000000060", "name": "LabRADIUS",
            "sharedSecret": "synthetic-decoy-radius",
            "unlisted_radius_field": "dropped-by-allowlist",
        }],
    }


@dataclass
class ControllerFaults:
    """Fault injection knobs for the synthetic UniFi Integration API."""

    status_by_path: dict[str, int] = field(default_factory=dict)
    raw_by_path: dict[str, dict[str, Any]] = field(default_factory=dict)
    redirect_path: str | None = None
    oversize_path: str | None = None
    missing_relations: list[str] = field(default_factory=list)
    policy_page_mode: str | None = None
    write_status: int | None = None
    fail_write_at: int | None = None
    ignore_write: bool = False
    insert_at_front: bool = False
    readback_report_flow: bool | None = None
    readback_description: str | None = None


@dataclass
class BrokerFaults:
    """Fault injection knobs for the synthetic privilege-broker server."""

    submit_status: int | None = None
    status_status: int | None = None
    list_status: int | None = None
    work_status: int | None = None
    raw_submit: dict[str, Any] | None = None
    raw_status: dict[str, Any] | None = None
    status_body: dict[str, Any] | None = None
    list_body: dict[str, Any] | None = None
    oversize_response: bool = False


class _QuietHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(
            exc, (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError)
        ) or (
            isinstance(exc, OSError)
            and exc.errno in (errno.EPIPE, errno.ECONNRESET)
        ):
            return
        super().handle_error(request, client_address)


class FakeUniFiServer:
    """Stateful HTTPS fake of the UniFi Network Integration API."""

    def __init__(self, cert_file: Path, key_file: Path) -> None:
        self._lock = threading.Lock()
        self.state: dict[str, Any] = default_controller_state()
        self.faults = ControllerFaults()
        self.requests: list[tuple[str, str, dict[str, list[str]], Any]] = []
        self._page_calls = 0
        self._write_calls = 0
        self._created_policies = 0

        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _format: str, *_args: Any) -> None:
                return

            def do_GET(self) -> None:
                owner._handle(self, "GET")

            def do_POST(self) -> None:
                owner._handle(self, "POST")

            def do_PUT(self) -> None:
                owner._handle(self, "PUT")

            def do_DELETE(self) -> None:
                owner._handle(self, "DELETE")

        self._server = _QuietHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(cert_file), str(key_file))
        self._server.socket = context.wrap_socket(
            self._server.socket, server_side=True
        )
        self.port = self._server.server_address[1]
        self.base_url = f"https://127.0.0.1:{self.port}/integration"
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def reset(
        self,
        *,
        state_override: dict[str, Any] | None = None,
        faults: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            self.state = default_controller_state()
            if state_override:
                for key, value in state_override.items():
                    self.state[key] = copy.deepcopy(value)
            self.faults = ControllerFaults(**(faults or {}))
            self.requests = []
            self._page_calls = 0
            self._write_calls = 0
            self._created_policies = 0

    def _send(
        self,
        handler: BaseHTTPRequestHandler,
        status: int,
        body: bytes,
        *,
        content_type: str = "application/json",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        handler.send_response(status)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            handler.send_header(k, v)
        handler.end_headers()
        if body:
            handler.wfile.write(body)

    def _send_json(
        self, handler: BaseHTTPRequestHandler, status: int, data: Any
    ) -> None:
        self._send(handler, status, json.dumps(data).encode("utf-8"))

    def _handle(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        parsed = urllib.parse.urlsplit(handler.path)
        path = parsed.path.removeprefix("/integration")
        query = urllib.parse.parse_qs(parsed.query)
        length = int(handler.headers.get("Content-Length", "0") or "0")
        raw_body = handler.rfile.read(length) if length > 0 else b""
        body = json.loads(raw_body.decode("utf-8")) if raw_body else None

        with self._lock:
            self.requests.append((method, path, query, copy.deepcopy(body)))
            faults = self.faults

            if faults.redirect_path and path == faults.redirect_path:
                self._send(
                    handler,
                    302,
                    b"",
                    extra_headers={"Location": "https://redirect.example.test/v1/info"},
                )
                return

            if faults.oversize_path and path == faults.oversize_path:
                payload = json.dumps({"pad": "x" * (1024 * 1024 + 64)}).encode("utf-8")
                self._send(handler, 200, payload)
                return

            if path in faults.status_by_path:
                self._send_json(
                    handler, faults.status_by_path[path], {"error": "injected"}
                )
                return

            if path in faults.raw_by_path:
                spec = faults.raw_by_path[path]
                raw_text = spec.get("body", "")
                encoded = (
                    raw_text.encode("utf-8")
                    if isinstance(raw_text, str)
                    else json.dumps(raw_text).encode("utf-8")
                )
                self._send(
                    handler,
                    int(spec.get("status", 200)),
                    encoded,
                    content_type=spec.get("content_type", "application/json"),
                )
                return

            if method == "GET":
                self._handle_get(handler, path, query, faults)
                return

            if faults.write_status is not None:
                self._send_json(handler, faults.write_status, {"error": "write fault"})
                return
            self._write_calls += 1
            if faults.fail_write_at is not None and self._write_calls == faults.fail_write_at:
                self._send_json(handler, 503, {"error": "injected write fault"})
                return

            self._handle_write(handler, method, path, body, faults)

    def _page(
        self, items: list[dict[str, Any]], query: dict[str, list[str]]
    ) -> dict[str, Any]:
        offset = int((query.get("offset") or ["0"])[0])
        limit = int((query.get("limit") or ["200"])[0])
        sliced = items[offset : offset + limit]
        return {
            "offset": offset,
            "limit": limit,
            "count": len(sliced),
            "totalCount": len(items),
            "data": copy.deepcopy(sliced),
        }

    def _handle_get(
        self,
        handler: BaseHTTPRequestHandler,
        path: str,
        query: dict[str, list[str]],
        faults: ControllerFaults,
    ) -> None:
        if path == "/v1/info":
            self._send_json(handler, 200, self.state["info"])
            return
        if path == "/v1/sites":
            self._send_json(handler, 200, self._page(self.state["sites"], query))
            return

        prefix = f"/v1/sites/{SITE_ID}"
        if path == f"{prefix}/networks":
            if "networks" in faults.missing_relations:
                self._send_json(handler, 404, {"error": "not found"})
                return
            self._send_json(handler, 200, self._page(self.state["networks"], query))
            return
        if path.startswith(f"{prefix}/networks/"):
            if "network_details" in faults.missing_relations:
                self._send_json(handler, 404, {"error": "not found"})
                return
            nid = path.rsplit("/", 1)[1]
            found = next((n for n in self.state["networks"] if n["id"] == nid), None)
            if not found:
                self._send_json(handler, 404, {"error": "not found"})
                return
            self._send_json(handler, 200, found)
            return
        if path == f"{prefix}/firewall/zones":
            if "firewall_zones" in faults.missing_relations:
                self._send_json(handler, 404, {"error": "not found"})
                return
            self._send_json(handler, 200, self._page(self.state["zones"], query))
            return
        if path == f"{prefix}/devices":
            if "devices" in faults.missing_relations:
                self._send_json(handler, 404, {"error": "not found"})
                return
            self._send_json(handler, 200, self._page(self.state["devices"], query))
            return
        if path.startswith(f"{prefix}/devices/") and path.endswith(
            "/statistics/latest"
        ):
            if "device_statistics" in faults.missing_relations:
                self._send_json(handler, 404, {"error": "not found"})
                return
            did = path.removeprefix(f"{prefix}/devices/").removesuffix(
                "/statistics/latest"
            )
            found = self.state["device_statistics"].get(did)
            if not found:
                self._send_json(handler, 404, {"error": "not found"})
                return
            self._send_json(handler, 200, found)
            return
        if path.startswith(f"{prefix}/devices/"):
            if "device_details" in faults.missing_relations:
                self._send_json(handler, 404, {"error": "not found"})
                return
            did = path.rsplit("/", 1)[1]
            found = next((d for d in self.state["devices"] if d["id"] == did), None)
            if not found:
                self._send_json(handler, 404, {"error": "not found"})
                return
            self._send_json(handler, 200, found)
            return
        if path == f"{prefix}/clients":
            self._send_json(handler, 200, self._page(self.state["clients"], query))
            return
        if path.startswith(f"{prefix}/clients/"):
            if "client_details" in faults.missing_relations:
                self._send_json(handler, 404, {"error": "not found"})
                return
            cid = path.rsplit("/", 1)[1]
            found = next((c for c in self.state["clients"] if c["id"] == cid), None)
            if not found:
                self._send_json(handler, 404, {"error": "not found"})
                return
            self._send_json(handler, 200, found)
            return
        v11_pages = {
            "acl-rules": ("acl_rules", "acl_rules"),
            "wans": ("wans", "wans"),
            "vpn/servers": ("vpn_servers", "vpn_servers"),
            "vpn/site-to-site-tunnels": ("vpn_tunnels", "site_to_site_vpn_tunnels"),
            "wifi/broadcasts": ("wifi_broadcasts", "wifi_broadcasts"),
            "dns/policies": ("dns_policies", "dns_policies"),
            "radius/profiles": ("radius_profiles", "radius_profiles"),
        }
        for suffix, (state_key, relation) in v11_pages.items():
            if path == f"{prefix}/{suffix}":
                if relation in faults.missing_relations:
                    self._send_json(handler, 404, {"error": "not found"})
                    return
                self._send_json(handler, 200, self._page(self.state[state_key], query))
                return
        if path == f"{prefix}/traffic-matching-lists":
            if "traffic_matching_lists" in faults.missing_relations:
                self._send_json(handler, 404, {"error": "not found"})
                return
            lists = list(self.state["traffic_lists"].values())
            self._send_json(handler, 200, self._page(lists, query))
            return
        if path.startswith(f"{prefix}/traffic-matching-lists/"):
            lid = path.rsplit("/", 1)[1]
            found = self.state["traffic_lists"].get(lid)
            if not found:
                self._send_json(handler, 404, {"error": "not found"})
                return
            self._send_json(handler, 200, found)
            return
        if path == f"{prefix}/firewall/policies/ordering":
            if "firewall_policy_ordering" in faults.missing_relations:
                self._send_json(handler, 404, {"error": "not found"})
                return
            self._send_json(
                handler,
                200,
                {"orderedFirewallPolicyIds": copy.deepcopy(self.state["order"])},
            )
            return
        if path == f"{prefix}/firewall/policies":
            self._page_calls += 1
            mode = faults.policy_page_mode
            if mode == "error_page":
                self._send_json(handler, 503, {"error": "upstream unavailable"})
                return
            page = self._page(self.state["policies"], query)
            if mode == "missing_total":
                page.pop("totalCount", None)
            elif mode == "changing_total":
                if self._page_calls == 1:
                    page["totalCount"] = len(self.state["policies"]) + 1
                    page["data"] = page["data"][:1]
                else:
                    page["totalCount"] = len(self.state["policies"]) + 2
            elif mode == "duplicate_id":
                dup = copy.deepcopy(self.state["policies"][0])
                page["data"] = [dup, copy.deepcopy(dup)]
                page["totalCount"] = 2
            elif mode == "unreadable":
                page["data"] = [{"broken": True}]
                page["totalCount"] = 1
            self._send_json(handler, 200, page)
            return
        if path.startswith(f"{prefix}/firewall/policies/"):
            pid = path.rsplit("/", 1)[1]
            found = next((p for p in self.state["policies"] if p["id"] == pid), None)
            if not found:
                self._send_json(handler, 404, {"error": "not found"})
                return
            self._send_json(handler, 200, found)
            return
        self._send_json(handler, 404, {"error": f"unknown path {path}"})

    def _apply_readback_defaults(
        self, policy: dict[str, Any], faults: ControllerFaults
    ) -> None:
        if faults.readback_report_flow is not None:
            policy["reportFlowEnabled"] = faults.readback_report_flow
        if faults.readback_description is not None:
            policy["description"] = faults.readback_description

    def _handle_write(
        self,
        handler: BaseHTTPRequestHandler,
        method: str,
        path: str,
        body: Any,
        faults: ControllerFaults,
    ) -> None:
        prefix = f"/v1/sites/{SITE_ID}"
        if (method, path) == ("PUT", f"{prefix}/firewall/policies/ordering"):
            if not faults.ignore_write:
                self.state["order"] = copy.deepcopy(body["orderedFirewallPolicyIds"])
            self._send_json(
                handler,
                200,
                {"orderedFirewallPolicyIds": copy.deepcopy(self.state["order"])},
            )
            return
        if (method, path) == ("POST", f"{prefix}/firewall/policies"):
            created = copy.deepcopy(body)
            new_id = (
                NEW_POLICY_ID
                if self._created_policies == 0
                else f"a2000000-0000-4000-8000-0000000000{0xff - self._created_policies:02x}"
            )
            self._created_policies += 1
            created["id"] = new_id
            created["index"] = 10010 + self._created_policies
            created["metadata"] = {"origin": "USER_DEFINED", "configurable": True}
            self._apply_readback_defaults(created, faults)
            if not faults.ignore_write:
                self.state["policies"].append(created)
                if faults.insert_at_front:
                    self.state["order"]["afterSystemDefined"].insert(0, new_id)
                else:
                    self.state["order"]["afterSystemDefined"].append(new_id)
            self._send_json(handler, 201, created)
            return
        if path.startswith(f"{prefix}/firewall/policies/"):
            pid = path.rsplit("/", 1)[1]
            idx = next(
                (i for i, p in enumerate(self.state["policies"]) if p["id"] == pid),
                None,
            )
            if idx is None:
                self._send_json(handler, 404, {"error": "not found"})
                return
            if method == "PUT":
                existing = self.state["policies"][idx]
                updated = copy.deepcopy(body)
                updated["id"] = existing["id"]
                updated["index"] = existing["index"]
                updated["metadata"] = existing["metadata"]
                self._apply_readback_defaults(updated, faults)
                if not faults.ignore_write:
                    self.state["policies"][idx] = updated
                self._send_json(handler, 200, updated)
                return
            if method == "DELETE":
                if not faults.ignore_write:
                    self.state["policies"].pop(idx)
                    for key in ("beforeSystemDefined", "afterSystemDefined"):
                        if pid in self.state["order"][key]:
                            self.state["order"][key].remove(pid)
                self._send(handler, 204, b"")
                return
        if (method, path) == ("POST", f"{prefix}/traffic-matching-lists"):
            created = {"id": NEW_LIST_ID, **copy.deepcopy(body)}
            if not faults.ignore_write:
                self.state["traffic_lists"][NEW_LIST_ID] = created
            self._send_json(handler, 201, created)
            return
        if path.startswith(f"{prefix}/traffic-matching-lists/"):
            lid = path.rsplit("/", 1)[1]
            if lid not in self.state["traffic_lists"]:
                self._send_json(handler, 404, {"error": "not found"})
                return
            if method == "PUT":
                updated = {"id": lid, **copy.deepcopy(body)}
                if not faults.ignore_write:
                    self.state["traffic_lists"][lid] = updated
                self._send_json(handler, 200, updated)
                return
            if method == "DELETE":
                if not faults.ignore_write:
                    self.state["traffic_lists"].pop(lid, None)
                self._send(handler, 204, b"")
                return
        self._send_json(handler, 404, {"error": f"unknown write {method} {path}"})


class FakeBrokerServer:
    """Stateful mTLS HTTPS fake of the privilege-broker UniFi operation family."""

    def __init__(self, cert_file: Path, key_file: Path, ca_cert: Path) -> None:
        self._lock = threading.Lock()
        self.faults = BrokerFaults()
        self.submitted: list[dict[str, Any]] = []
        self.reported: list[tuple[str, dict[str, Any]]] = []
        self.requests: list[tuple[str, str, dict[str, str], Any]] = []
        self.queue_ready: list[str] = []
        self.queue_recover: list[str] = []
        self.claims: dict[str, dict[str, Any]] = {}
        self.recoveries: dict[str, dict[str, Any]] = {}

        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _format: str, *_args: Any) -> None:
                return

            def do_GET(self) -> None:
                owner._handle(self, "GET")

            def do_POST(self) -> None:
                owner._handle(self, "POST")

        self._server = _QuietHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(cert_file), str(key_file))
        context.load_verify_locations(cafile=str(ca_cert))
        context.verify_mode = ssl.CERT_REQUIRED
        self._server.socket = context.wrap_socket(
            self._server.socket, server_side=True
        )
        self.port = self._server.server_address[1]
        self.base_url = f"https://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def reset(
        self,
        *,
        faults: dict[str, Any] | None = None,
        queue_ready: list[str] | None = None,
        queue_recover: list[str] | None = None,
        claims: dict[str, dict[str, Any]] | None = None,
        recoveries: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        with self._lock:
            self.faults = BrokerFaults(**(faults or {}))
            self.submitted = []
            self.reported = []
            self.requests = []
            self.queue_ready = list(queue_ready or [])
            self.queue_recover = list(queue_recover or [])
            self.claims = copy.deepcopy(claims or {})
            self.recoveries = copy.deepcopy(recoveries or {})

    def _send_json(
        self, handler: BaseHTTPRequestHandler, status: int, data: Any
    ) -> None:
        body = json.dumps(data).encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def _handle(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        parsed = urllib.parse.urlsplit(handler.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        length = int(handler.headers.get("Content-Length", "0") or "0")
        raw_body = handler.rfile.read(length) if length > 0 else b""
        body = json.loads(raw_body.decode("utf-8")) if raw_body else None
        headers = {k.lower(): v for k, v in handler.headers.items()}

        with self._lock:
            self.requests.append((method, path, headers, copy.deepcopy(body)))
            faults = self.faults

            if faults.oversize_response:
                self._send_json(handler, 200, {"pad": "x" * 70_000})
                return

            if (method, path) == ("POST", "/v1/unifi/requests"):
                if faults.submit_status is not None:
                    self._send_json(
                        handler, faults.submit_status, {"error": "broker fault"}
                    )
                    return
                if faults.raw_submit is not None:
                    self._send_json(handler, 200, faults.raw_submit)
                    return
                self.submitted.append(copy.deepcopy(body))
                approval_url = (
                    "https://broker.example.test/v1/unifi/requests/"
                    f"{REQUEST_1_ID}/approval"
                )
                self._send_json(
                    handler,
                    201,
                    {
                        "request_id": REQUEST_1_ID,
                        "status": "pending",
                        "approval_url": approval_url,
                    },
                )
                return

            def _caps_has_batch() -> bool:
                raw = headers.get("x-unifi-executor-capabilities", "")
                tokens = {tok.strip() for tok in raw.split(",") if tok.strip()}
                return "policy_batch" in tokens

            def _is_batch_id(rid: str, source: dict[str, dict[str, Any]], *, wrapped: bool) -> bool:
                entry = source.get(rid)
                if not isinstance(entry, dict):
                    return False
                proposal = entry.get("proposal") if wrapped else entry
                return isinstance(proposal, dict) and proposal.get("operation") == "policy_batch"

            if (method, path) == ("GET", "/v1/unifi/work"):
                if faults.work_status is not None:
                    self._send_json(
                        handler, faults.work_status, {"error": "broker fault"}
                    )
                    return
                allow_batch = _caps_has_batch()
                self._send_json(
                    handler,
                    200,
                    {
                        "request_ids": [
                            rid for rid in self.queue_ready
                            if allow_batch or not _is_batch_id(rid, self.claims, wrapped=True)
                        ],
                        "recover_ids": [
                            rid for rid in self.queue_recover
                            if allow_batch or not _is_batch_id(rid, self.recoveries, wrapped=False)
                        ],
                    },
                )
                return

            if (
                method == "GET"
                and path.startswith("/v1/unifi/requests/")
                and path.endswith("/recovery")
            ):
                rid = path.split("/")[4]
                if rid not in self.recoveries:
                    self._send_json(handler, 404, {"error": "missing recovery"})
                    return
                if _is_batch_id(rid, self.recoveries, wrapped=False) and not _caps_has_batch():
                    self._send_json(handler, 409, {"code": "CAPABILITY_MISSING", "error": "missing policy_batch capability"})
                    return
                self._send_json(handler, 200, {"proposal": self.recoveries[rid]})
                return

            if (
                method == "POST"
                and path.startswith("/v1/unifi/requests/")
                and path.endswith("/claim")
            ):
                rid = path.split("/")[4]
                if rid not in self.claims:
                    self._send_json(handler, 404, {"error": "missing claim"})
                    return
                if _is_batch_id(rid, self.claims, wrapped=True) and not _caps_has_batch():
                    self._send_json(handler, 409, {"code": "CAPABILITY_MISSING", "error": "missing policy_batch capability"})
                    return
                self._send_json(handler, 200, self.claims[rid])
                return

            if (
                method == "POST"
                and path.startswith("/v1/unifi/requests/")
                and path.endswith("/result")
            ):
                rid = path.split("/")[4]
                self.reported.append((rid, copy.deepcopy(body)))
                self._send_json(handler, 200, {"recorded": True})
                return

            if (method, path) == ("GET", "/v1/unifi/requests"):
                if faults.list_status is not None:
                    self._send_json(
                        handler, faults.list_status, {"error": "broker fault"}
                    )
                    return
                if faults.list_body is not None:
                    self._send_json(handler, 200, faults.list_body)
                    return
                items = [{
                    "request_id": REQUEST_1_ID, "operation": "create",
                    "status": "approved", "execution_state": "succeeded",
                    "created_at": "2026-12-01T00:00:00Z",
                    "expires_at": "2026-12-01T00:05:00Z",
                    "result": {
                        "state": "succeeded", "code": "UNIFI_VERIFIED",
                        "observed_policy_id": POLICY_1_ID, "observed_list_id": None,
                    },
                }]
                status_filter = (query.get("status") or [None])[0]
                if status_filter is not None:
                    items = [item for item in items if item["status"] == status_filter]
                limit_raw = (query.get("limit") or [None])[0]
                if limit_raw is not None:
                    items = items[: int(limit_raw)]
                self._send_json(handler, 200, {"requests": items})
                return

            if method == "GET" and path.startswith("/v1/unifi/requests/"):
                if faults.status_status is not None:
                    self._send_json(
                        handler, faults.status_status, {"error": "broker fault"}
                    )
                    return
                if faults.raw_status is not None:
                    self._send_json(handler, 200, faults.raw_status)
                    return
                rid = path.split("/")[4]
                if faults.status_body is not None:
                    self._send_json(handler, 200, faults.status_body)
                    return
                self._send_json(
                    handler,
                    200,
                    {
                        "request_id": rid,
                        "status": "approved",
                        "execution_state": "succeeded",
                        "result": {
                            "state": "succeeded",
                            "code": "UNIFI_VERIFIED",
                            "observed_policy_id": POLICY_1_ID,
                            "observed_list_id": None,
                        },
                    },
                )
                return

            self._send_json(
                handler, 404, {"error": f"unknown broker route {method} {path}"}
            )
