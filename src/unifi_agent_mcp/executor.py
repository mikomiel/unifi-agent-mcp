"""Apply claimed UniFi changes using the executor's own controller credential."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import signal
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_ssh_public_key
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ._runtime import parse_arguments, parse_strict_int, read_secret_env, sd_notify
from .broker import BrokerClient, canonical_json
from .firewall import (
    PROPOSAL_ADAPTER,
    FirewallController,
    PolicyProposal,
    PolicyScope,
    Proposal,
    ReorderProposal,
    TrafficListProposal,
    read_back,
)
from .network_api import (
    REQUEST_TIMEOUT_SECONDS,
    UniFiApiError,
    UniFiNetworkApi,
    api_config,
)


class _Grant(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    version: Literal["unifi-firewall-approval.v1"] = Field(alias="schema")
    request_id: str
    proposal_digest: str
    executor: str
    issued_at: int
    expires_at: int


def verify_claim(
    response: dict[str, Any],
    request_id: UUID,
    identity: str,
    key: Ed25519PublicKey,
) -> tuple[Proposal, int]:
    try:
        grant = _Grant.model_validate(response["grant"], strict=True)
        sig_text = response["signature"].encode()
        sig = base64.b64decode(
            sig_text + b"=" * (-len(sig_text) % 4), altchars=b"-_", validate=True
        )
        key.verify(sig, canonical_json(response["grant"]))
        digest = hashlib.sha256(canonical_json(response["proposal"])).hexdigest()
        if (
            grant.request_id != str(request_id)
            or grant.executor != identity
            or grant.proposal_digest != digest
            or not grant.issued_at <= int(time.time()) < grant.expires_at
            or not 0 < grant.expires_at - grant.issued_at <= 90
        ):
            raise ValueError("grant binding mismatch")
        return PROPOSAL_ADAPTER.validate_python(response["proposal"]), grant.expires_at
    except (KeyError, TypeError, AttributeError, ValueError, InvalidSignature):
        raise UniFiApiError(
            "UNIFI_GRANT_REFUSED", "the execution authorization is invalid or stale"
        ) from None


def _outcome(
    proposal: Proposal, state: str, code: str, observed: UUID | None = None
) -> dict[str, str | None]:
    """Report a result with the one observed ID that the broker accepts for it.

    A policy operation reports `observed_policy_id`, a list operation reports
    `observed_list_id`, and a reorder reports no ID.
    """
    outcome: dict[str, str | None] = {"state": state, "code": code}
    if isinstance(proposal, PolicyProposal):
        outcome["observed_policy_id"] = str(observed) if observed else None
    elif isinstance(proposal, TrafficListProposal):
        outcome["observed_list_id"] = str(observed) if observed else None
    return outcome


def _target_id(proposal: Proposal) -> UUID | None:
    """The ID of the policy or list that the proposal names, if it names one."""
    if isinstance(proposal, ReorderProposal):
        return None
    return (
        proposal.list_id
        if isinstance(proposal, TrafficListProposal)
        else proposal.policy_id
    )


def execute(
    controller: FirewallController, proposal: Proposal, expires_at: int
) -> dict[str, str | None]:
    try:
        controller.recheck(proposal)
    except UniFiApiError as error:
        return _outcome(proposal, "refused", error.code)
    except (ValueError, ValidationError):
        return _outcome(proposal, "refused", "UNIFI_RULE_UNSUPPORTED")
    if int(time.time()) >= expires_at:
        return _outcome(proposal, "refused", "UNIFI_GRANT_EXPIRED")

    observed = _target_id(proposal)
    try:
        response = controller.send(proposal)
        if proposal.operation in ("create", "traffic_list_create"):
            observed = UUID(response.get("id", ""))
    except (UniFiApiError, AttributeError, TypeError, ValueError):
        # A failed response can follow an applied write. Verify state once.
        pass
    try:
        if read_back(controller, proposal, observed):
            return _outcome(proposal, "succeeded", "UNIFI_VERIFIED", observed)
    except (UniFiApiError, ValueError):
        pass
    return _outcome(proposal, "uncertain", "UNIFI_READBACK_UNVERIFIED", observed)


def reconcile(
    controller: FirewallController, proposal: Proposal
) -> dict[str, str | None]:
    """Resolve a consumed claim through controller reads alone."""
    observed = _target_id(proposal)
    try:
        controller.scope.check_proposal(proposal)
        if read_back(controller, proposal, observed):
            return _outcome(proposal, "succeeded", "UNIFI_VERIFIED", observed)
    except (UniFiApiError, ValueError):
        pass
    return _outcome(proposal, "uncertain", "UNIFI_READBACK_UNVERIFIED", observed)


def _outcome_level(state: str) -> Literal["info", "warning", "error"]:
    if state == "succeeded":
        return "info"
    if state == "refused":
        return "warning"
    return "error"


def _emit_outcome(
    phase: Literal["execute", "reconcile"],
    request_id: UUID,
    proposal: Proposal,
    outcome: dict[str, str | None],
) -> None:
    state = str(outcome.get("state") or "")
    record: dict[str, str] = {
        "event": "unifi.executor.outcome",
        "level": _outcome_level(state),
        "phase": phase,
        "request_id": str(request_id),
        "operation": proposal.operation,
        "state": state,
        "code": str(outcome.get("code") or ""),
    }
    for field in ("observed_policy_id", "observed_list_id"):
        value = outcome.get(field)
        if isinstance(value, str) and value:
            record[field] = value
    print(json.dumps(record, separators=(",", ":"), sort_keys=True), file=sys.stderr)


def run_ready(
    broker: BrokerClient,
    controller: FirewallController,
    identity: str,
    key: Ed25519PublicKey,
) -> int:
    """Drain the broker's bounded approved queue without re-claiming a request."""
    errors = 0
    ready, recover = broker.work()
    for request_id in ready:
        try:
            claim = broker.claim(request_id)
            proposal, expires_at = verify_claim(claim, request_id, identity, key)
            outcome = execute(controller, proposal, expires_at)
            _emit_outcome("execute", request_id, proposal, outcome)
            broker.report(request_id, outcome)
        except UniFiApiError as error:
            errors += 1
            print(f"UniFi request {request_id}: {error.code}", file=sys.stderr)
    for request_id in recover:
        try:
            proposal = broker.recovery(request_id)
            outcome = reconcile(controller, proposal)
            _emit_outcome("reconcile", request_id, proposal, outcome)
            broker.report(request_id, outcome)
        except UniFiApiError as error:
            errors += 1
            print(f"UniFi request {request_id}: {error.code}", file=sys.stderr)
    return int(errors != 0)


def parse_interval(raw: str | None) -> int | None:
    """Parse an optional poll interval (1..60 seconds); None selects one-shot mode."""
    return parse_strict_int(
        raw,
        name="poll interval",
        default=None,
        minimum=1,
        maximum=60,
        unit="seconds",
    )


def serve(
    broker: BrokerClient,
    controller: FirewallController,
    identity: str,
    key: Ed25519PublicKey,
    *,
    interval: int,
    iterations: int | None = None,
    sleep: Callable[[float], None] = time.sleep,
    notify: Callable[[str], object] = sd_notify,
    stop_event: threading.Event | None = None,
    handle_signals: bool = False,
) -> None:
    """Drain the broker's approved queue every `interval` seconds with systemd notifications."""
    if isinstance(interval, bool) or not isinstance(interval, int) or not 1 <= interval <= 60:
        raise ValueError("poll interval must be an integer from 1 to 60 seconds")
    active_stop = stop_event
    previous_handlers: dict[int, Any] = {}
    if handle_signals:
        if active_stop is None:
            active_stop = threading.Event()
        previous_handlers = _install_stop_handlers(active_stop)
    try:
        notify("READY=1")
        passes = 0
        while iterations is None or passes < iterations:
            if active_stop is not None and active_stop.is_set():
                break
            passes += 1
            try:
                run_ready(broker, controller, identity, key)
            except UniFiApiError as error:
                print(error.code, file=sys.stderr)
            notify("WATCHDOG=1")
            if active_stop is not None:
                if active_stop.wait(interval):
                    break
            else:
                sleep(interval)
        notify("STOPPING=1")
    finally:
        if previous_handlers:
            _restore_signal_handlers(previous_handlers)


def _install_stop_handlers(stop_event: threading.Event) -> dict[int, Any]:
    if threading.current_thread() is not threading.main_thread():
        return {}
    previous: dict[int, Any] = {}

    def _handle(_signum: int, _frame: Any) -> None:
        stop_event.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        previous[sig] = signal.getsignal(sig)
        signal.signal(sig, _handle)
    return previous


def _restore_signal_handlers(previous: dict[int, Any]) -> None:
    for sig, handler in previous.items():
        signal.signal(sig, handler)


def main() -> int:
    """Process the approved broker queue once, or poll repeatedly in daemon mode."""
    parse_arguments(
        "unifi-firewall-executor", "Apply firewall changes that an operator approved."
    )
    try:
        identity = os.environ["UNIFI_BROKER_EXECUTOR_IDENTITY"].strip()
        if not identity:
            raise ValueError("executor identity is required")
        interval = parse_interval(
            os.environ.get("UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS")
        )
        key = load_ssh_public_key(
            Path(os.environ["UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE"]).read_bytes()
        )
        if not isinstance(key, Ed25519PublicKey):
            raise TypeError("executor requires an Ed25519 broker signing key")
        scope = PolicyScope.model_validate_json(
            Path(os.environ["UNIFI_FIREWALL_SCOPE_FILE"]).read_bytes()
        )
        broker = BrokerClient.from_env()
        certificate_path = os.environ.get("UNIFI_NETWORK_PINNED_CERT_FILE", "")
        certificate = (
            Path(certificate_path).read_text(encoding="utf-8")
            if certificate_path
            else ""
        )
        if certificate_path and not certificate.strip():
            raise ValueError("controller certificate file is empty")
        write_key = read_secret_env("UNIFI_NETWORK_WRITE_KEY", required=True)
        config = api_config(
            os.environ["UNIFI_NETWORK_URL"],
            write_key,
            certificate,
            timeout_seconds=os.environ.get(
                "UNIFI_NETWORK_TIMEOUT_SECONDS", str(REQUEST_TIMEOUT_SECONDS)
            ),
        )
        controller = FirewallController(UniFiNetworkApi(config), scope)
        if interval is None:
            return run_ready(broker, controller, identity, key)
    except UniFiApiError as error:
        print(error.code, file=sys.stderr)
        return 2
    except (KeyError, OSError, UnicodeError, TypeError, ValueError, UnsupportedAlgorithm):
        print("UNIFI_EXECUTOR_CONFIG: invalid executor configuration", file=sys.stderr)
        return 2

    serve(
        broker,
        controller,
        identity,
        key,
        interval=interval,
        stop_event=threading.Event(),
        handle_signals=True,
    )
    return 0
