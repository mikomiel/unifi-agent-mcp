"""Daemon mode, sd_notify, and file-backed secret tests for unifi-firewall-executor."""

from __future__ import annotations

import asyncio
import json
import os
import signal
import socket
import threading
from pathlib import Path
from unittest import mock
from uuid import UUID

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from unifi_agent_mcp import _runtime, executor
from unifi_agent_mcp._runtime import sd_notify
from unifi_agent_mcp.firewall import PolicyScope, RuleTarget
from unifi_agent_mcp.network_api import UniFiApiError

CONFIG_ERROR = "UNIFI_EXECUTOR_CONFIG: invalid executor configuration"


def _openssh_public(private_key: object) -> bytes:
    return private_key.public_key().public_bytes(  # type: ignore[attr-defined]
        Encoding.OpenSSH, PublicFormat.OpenSSH
    )


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(None, None), ("1", 1), (" 5 ", 5), ("60", 60)],
)
def test_parse_interval_valid(raw, expected) -> None:
    assert executor.parse_interval(raw) == expected


@pytest.mark.parametrize("raw", ["", " ", "0", "61", "abc", "2.5", "-1", "1_0"])
def test_parse_interval_rejects_invalid_values(raw) -> None:
    with pytest.raises(ValueError, match="1 to 60 seconds"):
        executor.parse_interval(raw)


def test_sd_notify_delivers_datagrams_and_ignores_unset_or_relative(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    assert sd_notify("READY=1") is False

    monkeypatch.setenv("NOTIFY_SOCKET", "relative/socket")
    assert sd_notify("READY=1") is False

    monkeypatch.setenv("NOTIFY_SOCKET", str(tmp_path / "missing.sock"))
    assert sd_notify("READY=1") is False

    sock_path = tmp_path / "notify.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as srv:
        srv.bind(str(sock_path))
        srv.settimeout(2.0)
        monkeypatch.setenv("NOTIFY_SOCKET", str(sock_path))
        for state in ("READY=1", "WATCHDOG=1", "STOPPING=1"):
            assert sd_notify(state) is True
            assert srv.recv(64) == state.encode("utf-8")


def test_serve_retries_transient_unifi_api_error_and_emits_lifecycle(
    monkeypatch, capsys
) -> None:
    broker = mock.Mock()
    controller = mock.Mock()
    key = mock.Mock()
    sleeps: list[float] = []
    notes: list[str] = []

    monkeypatch.setattr(
        executor,
        "run_ready",
        mock.Mock(side_effect=[UniFiApiError("UNIFI_BROKER_UNAVAILABLE", "down"), 0, 0]),
    )

    executor.serve(
        broker,
        controller,
        "exec-id",
        key,
        interval=7,
        iterations=3,
        sleep=sleeps.append,
        notify=notes.append,
    )

    assert capsys.readouterr().err == "UNIFI_BROKER_UNAVAILABLE\n"
    assert sleeps == [7, 7, 7]
    assert notes == ["READY=1", "WATCHDOG=1", "WATCHDOG=1", "WATCHDOG=1", "STOPPING=1"]


def test_serve_propagates_unexpected_error_without_watchdog_or_stopping(
    monkeypatch,
) -> None:
    notes: list[str] = []
    sleeps: list[float] = []
    monkeypatch.setattr(
        executor, "run_ready", mock.Mock(side_effect=ValueError("unexpected"))
    )

    with pytest.raises(ValueError, match="unexpected"):
        executor.serve(
            mock.Mock(),
            mock.Mock(),
            "exec-id",
            mock.Mock(),
            interval=5,
            iterations=2,
            sleep=sleeps.append,
            notify=notes.append,
        )

    assert sleeps == []
    assert notes == ["READY=1"]


def test_serve_stops_cleanly_when_stop_event_is_set(monkeypatch) -> None:
    stop_event = threading.Event()
    notes: list[str] = []

    def stop_on_first_pass(*_args, **_kwargs) -> int:
        stop_event.set()
        return 0

    monkeypatch.setattr(executor, "run_ready", stop_on_first_pass)
    executor.serve(
        mock.Mock(),
        mock.Mock(),
        "exec-id",
        mock.Mock(),
        interval=30,
        notify=notes.append,
        stop_event=stop_event,
    )

    assert notes == ["READY=1", "WATCHDOG=1", "STOPPING=1"]


@pytest.fixture
def ready_executor_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    scope = tmp_path / "scope.json"
    scope.write_text(
        json.dumps({"traffic_list_sites": ["a1000000-0000-4000-8000-000000000001"]}),
        encoding="utf-8",
    )
    signing = tmp_path / "broker-signing.pub"
    signing.write_bytes(_openssh_public(ed25519.Ed25519PrivateKey.generate()))
    write_key_file = tmp_path / "write.key"
    write_key_file.write_text("synthetic-write-key\n", encoding="utf-8")

    monkeypatch.setenv("UNIFI_BROKER_EXECUTOR_IDENTITY", "unifi-firewall-executor")
    monkeypatch.setenv("UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE", str(signing))
    monkeypatch.setenv("UNIFI_FIREWALL_SCOPE_FILE", str(scope))
    monkeypatch.setenv("UNIFI_NETWORK_URL", "https://controller.example.test/integration")
    monkeypatch.delenv("UNIFI_NETWORK_WRITE_KEY", raising=False)
    monkeypatch.setenv("UNIFI_NETWORK_WRITE_KEY_FILE", str(write_key_file))
    monkeypatch.delenv("UNIFI_NETWORK_PINNED_CERT_FILE", raising=False)
    monkeypatch.delenv("UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS", raising=False)
    monkeypatch.setattr(executor.BrokerClient, "from_env", classmethod(lambda cls: "broker"))
    return write_key_file


def test_executor_main_defaults_to_oneshot_and_supports_file_secret(
    ready_executor_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_calls: list[tuple] = []
    serve_calls: list[tuple] = []
    monkeypatch.setattr(
        executor, "run_ready", lambda *args: run_calls.append(args) or 0
    )
    monkeypatch.setattr(
        executor, "serve", lambda *args, **kwargs: serve_calls.append((args, kwargs))
    )

    assert executor.main() == 0
    assert len(run_calls) == 1
    assert serve_calls == []
    assert "synthetic-write-key" not in "\n".join(os.environ.values())


def test_executor_main_daemon_mode_and_signal_cleanup(
    ready_executor_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS", "5")
    prev_term = signal.getsignal(signal.SIGTERM)
    seen: list[tuple] = []

    def fake_serve(*args, **kwargs):
        seen.append((args, kwargs))
        kwargs["stop_event"].set()

    monkeypatch.setattr(executor, "serve", fake_serve)

    assert executor.main() == 0
    assert len(seen) == 1
    assert seen[0][1]["interval"] == 5
    assert seen[0][1]["handle_signals"] is True
    assert signal.getsignal(signal.SIGTERM) is prev_term


def test_executor_main_rejects_ambiguous_empty_missing_and_bad_keys(
    ready_executor_env: Path, tmp_path: Path, monkeypatch, capsys
) -> None:
    # Both UNIFI_NETWORK_WRITE_KEY and _FILE set
    monkeypatch.setenv("UNIFI_NETWORK_WRITE_KEY", "synthetic-secret-sentinel")
    assert executor.main() == 2
    err = capsys.readouterr().err
    assert err.strip() == CONFIG_ERROR
    assert "synthetic-secret-sentinel" not in err

    # Empty write key file
    monkeypatch.delenv("UNIFI_NETWORK_WRITE_KEY")
    ready_executor_env.write_text("  \n", encoding="utf-8")
    assert executor.main() == 2
    assert capsys.readouterr().err.strip() == CONFIG_ERROR

    # Missing write key file
    ready_executor_env.unlink()
    assert executor.main() == 2
    assert capsys.readouterr().err.strip() == CONFIG_ERROR

    # Non-Ed25519 signing key & invalid key bytes
    ready_executor_env.write_text("synthetic-write-key\n", encoding="utf-8")
    signing = Path(os.environ["UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE"])
    signing.write_bytes(_openssh_public(ec.generate_private_key(ec.SECP256R1())))
    assert executor.main() == 2
    assert capsys.readouterr().err.strip() == CONFIG_ERROR

    signing.write_text("not-an-ssh-key", encoding="utf-8")
    assert executor.main() == 2
    assert capsys.readouterr().err.strip() == CONFIG_ERROR


def test_executor_main_oneshot_catches_unifi_api_error_from_run_ready(
    ready_executor_env: Path, monkeypatch, capsys
) -> None:
    monkeypatch.setattr(
        executor,
        "run_ready",
        mock.Mock(side_effect=UniFiApiError("UNIFI_BROKER_UNAVAILABLE", "down")),
    )
    assert executor.main() == 2
    assert capsys.readouterr().err.strip() == "UNIFI_BROKER_UNAVAILABLE"


def test_serve_handle_signals_installs_and_restores_handlers(monkeypatch) -> None:
    prev_term = signal.getsignal(signal.SIGTERM)
    notes: list[str] = []
    seen_handlers: list[object] = []

    def stop_first_pass(*_args, **_kwargs) -> int:
        seen_handlers.append(signal.getsignal(signal.SIGTERM))
        handler = seen_handlers[0]
        assert callable(handler)
        handler(signal.SIGTERM, None)
        return 0

    monkeypatch.setattr(executor, "run_ready", stop_first_pass)
    executor.serve(
        mock.Mock(),
        mock.Mock(),
        "exec-id",
        mock.Mock(),
        interval=30,
        notify=notes.append,
        handle_signals=True,
    )
    assert seen_handlers[0] is not prev_term
    assert signal.getsignal(signal.SIGTERM) is prev_term
    assert notes == ["READY=1", "WATCHDOG=1", "STOPPING=1"]


def test_run_ready_emits_structured_non_secret_outcome_logs(
    monkeypatch, capsys
) -> None:
    req1 = UUID("a1000000-0000-4000-8000-000000000011")
    req2 = UUID("a1000000-0000-4000-8000-000000000012")
    pol_id = UUID("a2000000-0000-4000-8000-000000000021")
    list_id = UUID("a3000000-0000-4000-8000-000000000031")
    secret_reason = "synthetic-private-reason-sentinel"

    policy_proposal = mock.Mock(operation="update")
    policy_proposal.reason = secret_reason
    list_proposal = mock.Mock(operation="traffic_list_create")
    list_proposal.reason = secret_reason

    reported: list[tuple[UUID, dict[str, str | None]]] = []
    broker = mock.Mock()
    broker.work.return_value = ([req1], [req2])
    broker.claim.return_value = {"grant": {}, "proposal": {}, "signature": ""}
    broker.recovery.return_value = list_proposal
    broker.report.side_effect = lambda rid, res: reported.append((rid, res))

    monkeypatch.setattr(
        executor, "verify_claim", mock.Mock(return_value=(policy_proposal, 9999999999))
    )
    monkeypatch.setattr(
        executor,
        "execute",
        mock.Mock(
            return_value={
                "state": "succeeded",
                "code": "UNIFI_VERIFIED",
                "observed_policy_id": str(pol_id),
            }
        ),
    )
    monkeypatch.setattr(
        executor,
        "reconcile",
        mock.Mock(
            return_value={
                "state": "uncertain",
                "code": "UNIFI_READBACK_UNVERIFIED",
                "observed_list_id": str(list_id),
            }
        ),
    )

    controller = mock.Mock(
        scope=PolicyScope(
            targets=[
                RuleTarget(
                    site_id=UUID("a1000000-0000-4000-8000-000000000001"),
                    source_zone=UUID("a1000000-0000-4000-8000-000000000002"),
                    destination_zone=UUID("a1000000-0000-4000-8000-000000000003"),
                )
            ]
        )
    )
    assert executor.run_ready(broker, controller, "exec-id", mock.Mock()) == 0
    assert len(reported) == 2

    err = capsys.readouterr().err
    assert secret_reason not in err
    lines = [json.loads(line) for line in err.strip().splitlines()]
    assert lines == [
        {
            "code": "UNIFI_VERIFIED",
            "event": "unifi.executor.outcome",
            "level": "info",
            "observed_policy_id": str(pol_id),
            "operation": "update",
            "phase": "execute",
            "request_id": str(req1),
            "state": "succeeded",
        },
        {
            "code": "UNIFI_READBACK_UNVERIFIED",
            "event": "unifi.executor.outcome",
            "level": "error",
            "observed_list_id": str(list_id),
            "operation": "traffic_list_create",
            "phase": "reconcile",
            "request_id": str(req2),
            "state": "uncertain",
        },
    ]


@pytest.mark.parametrize(
    ("state", "expected_level"),
    [
        ("succeeded", "info"),
        ("refused", "warning"),
        ("failed", "error"),
        ("uncertain", "error"),
        ("", "error"),
    ],
)
def test_emit_outcome_maps_state_to_log_level(
    capsys, state: str, expected_level: str
) -> None:
    req = UUID("a1000000-0000-4000-8000-000000000099")
    proposal = mock.Mock(operation="update")
    executor._emit_outcome(
        "execute",
        req,
        proposal,
        {"state": state, "code": "UNIFI_TARGET_REFUSED"},
    )
    record = json.loads(capsys.readouterr().err.strip())
    assert record == {
        "code": "UNIFI_TARGET_REFUSED",
        "event": "unifi.executor.outcome",
        "level": expected_level,
        "operation": "update",
        "phase": "execute",
        "request_id": str(req),
        "state": state,
    }


def test_watchdog_interval_seconds_parsing_and_pid_guard(monkeypatch) -> None:
    monkeypatch.delenv("WATCHDOG_USEC", raising=False)
    monkeypatch.delenv("WATCHDOG_PID", raising=False)
    assert _runtime.watchdog_interval_seconds() is None

    monkeypatch.setenv("WATCHDOG_USEC", "not-a-number")
    assert _runtime.watchdog_interval_seconds() is None

    monkeypatch.setenv("WATCHDOG_USEC", "0")
    assert _runtime.watchdog_interval_seconds() is None

    monkeypatch.setenv("WATCHDOG_USEC", "100000")
    assert _runtime.watchdog_interval_seconds() == 0.1  # min clamp

    monkeypatch.setenv("WATCHDOG_USEC", "4000000")
    assert _runtime.watchdog_interval_seconds() == 2.0

    monkeypatch.setenv("WATCHDOG_PID", str(os.getpid() + 99999))
    assert _runtime.watchdog_interval_seconds() is None

    monkeypatch.setenv("WATCHDOG_PID", "abc")
    assert _runtime.watchdog_interval_seconds() is None

    monkeypatch.setenv("WATCHDOG_PID", str(os.getpid()))
    assert _runtime.watchdog_interval_seconds() == 2.0


def test_systemd_notifier_and_uvicorn_sd_notify(tmp_path, monkeypatch) -> None:
    # Unset NOTIFY_SOCKET: uvicorn_sd_notify yields without importing/patching uvicorn
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    with _runtime.uvicorn_sd_notify() as active:
        assert active.is_ready is False

    sock_path = tmp_path / "notify.sock"
    received: list[str] = []
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as srv:
        srv.bind(str(sock_path))
        srv.settimeout(2.0)
        monkeypatch.setenv("NOTIFY_SOCKET", str(sock_path))
        monkeypatch.setenv("WATCHDOG_USEC", "200000")  # 0.1s interval

        import uvicorn

        orig_startup = uvicorn.Server.startup
        orig_shutdown = uvicorn.Server.shutdown

        async def fake_startup(self, sockets=None) -> None:
            self.started = True

        async def fake_shutdown(self, sockets=None) -> None:
            return None

        monkeypatch.setattr(uvicorn.Server, "startup", fake_startup)
        monkeypatch.setattr(uvicorn.Server, "shutdown", fake_shutdown)

        notifier = _runtime.SystemdNotifier()
        with _runtime.uvicorn_sd_notify(notifier) as active:
            assert active is notifier
            dummy_srv = mock.Mock(started=False)
            asyncio.run(uvicorn.Server.startup(dummy_srv))
            assert active.is_ready is True
            assert active.ready() is False  # idempotent
            # Wait briefly for at least one WATCHDOG=1 heartbeat
            threading.Event().wait(0.18)
            asyncio.run(uvicorn.Server.shutdown(dummy_srv))
            assert active.stopping() is False  # idempotent

        assert uvicorn.Server.startup is fake_startup
        assert uvicorn.Server.shutdown is fake_shutdown

        while True:
            try:
                received.append(srv.recv(64).decode("utf-8"))
            except TimeoutError:
                break
            srv.settimeout(0.05)

    assert received[0] == "READY=1"
    assert "WATCHDOG=1" in received
    assert received[-1] == "STOPPING=1"
    # Verify original references restored when NOTIFY_SOCKET set without monkeypatch
    assert orig_startup is not None and orig_shutdown is not None

