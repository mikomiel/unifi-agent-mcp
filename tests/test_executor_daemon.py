"""Daemon mode, sd_notify, and file-backed secret tests for unifi-firewall-executor."""

from __future__ import annotations

import json
import os
import signal
import socket
import threading
from pathlib import Path
from unittest import mock

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from unifi_agent_mcp import executor
from unifi_agent_mcp._runtime import sd_notify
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

