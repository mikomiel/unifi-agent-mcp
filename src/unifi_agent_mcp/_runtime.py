"""Stdlib runtime helpers for CLI entrypoints and systemd integration."""

from __future__ import annotations

import argparse
import os
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from importlib.metadata import version
from pathlib import Path
from typing import Any, Self

_TRUE_VALUES = frozenset({"1", "true", "yes"})
_FALSE_VALUES = frozenset({"0", "false", "no"})
_MIN_WATCHDOG_INTERVAL_S = 0.1


def parse_arguments(prog: str, description: str) -> None:
    """Answer `--help` and `--version`; the environment holds all configuration."""
    parser = argparse.ArgumentParser(
        prog=prog,
        description=description,
        epilog="Configuration comes from the environment. "
        "See https://github.com/mikomiel/unifi-agent-mcp#readme",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {version('unifi-agent-mcp')}"
    )
    parser.parse_args()


def parse_bool_env(name: str, *, default: bool = False) -> bool:
    """Parse an optional boolean environment variable, failing closed on invalid text."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    normalized = raw.strip().lower()
    if normalized in _TRUE_VALUES:
        return True
    if normalized in _FALSE_VALUES:
        return False
    raise ValueError(f"{name} must be a boolean value")


def parse_strict_int(
    raw: str | None,
    *,
    name: str,
    default: int | None,
    minimum: int,
    maximum: int,
    unit: str = "",
) -> int | None:
    """Parse an optional strict ASCII integer in `[minimum, maximum]`."""
    if raw is None:
        return default
    text = raw.strip()
    if not (text.isascii() and text.isdigit() and minimum <= int(text) <= maximum):
        suffix = f" {unit}" if unit else ""
        raise ValueError(f"{name} must be an integer from {minimum} to {maximum}{suffix}")
    return int(text)


def parse_int_env(
    name: str,
    *,
    default: int | None,
    minimum: int,
    maximum: int,
) -> int | None:
    """Parse an optional strict ASCII integer environment variable in [minimum, maximum]."""
    return parse_strict_int(
        os.environ.get(name),
        name=name,
        default=default,
        minimum=minimum,
        maximum=maximum,
    )


def read_secret_env(name: str, *, required: bool = False) -> str:
    """Read a credential from `<name>` or `<name>_FILE`, never both at once."""
    raw = os.environ.get(name, "")
    file_path = os.environ.get(f"{name}_FILE", "").strip()
    if raw.strip() and file_path:
        raise ValueError(f"{name} and {name}_FILE cannot both be set")
    if file_path:
        value = Path(file_path).read_text(encoding="utf-8").strip()
        if not value:
            raise ValueError(f"{name}_FILE is empty")
        return value
    value = raw.strip()
    if required and not value:
        raise ValueError(f"{name} is required")
    return value


def sd_notify(state: str) -> bool:
    """Send one datagram to systemd `NOTIFY_SOCKET`; no-op returning False when unset."""
    sock_path = os.environ.get("NOTIFY_SOCKET", "")
    if not sock_path or not hasattr(socket, "AF_UNIX"):
        return False
    if not sock_path.startswith(("/", "@")):
        return False
    addr = "\0" + sock_path[1:] if sock_path.startswith("@") else sock_path
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(state.encode("utf-8"), addr)
        return True
    except (OSError, ValueError):
        return False


def watchdog_interval_seconds() -> float | None:
    """Return half of `WATCHDOG_USEC` in seconds when configured for this PID."""
    raw_pid = os.environ.get("WATCHDOG_PID", "").strip()
    if raw_pid and not (
        raw_pid.isascii() and raw_pid.isdigit() and int(raw_pid) == os.getpid()
    ):
        return None
    raw_usec = os.environ.get("WATCHDOG_USEC", "").strip()
    if not (raw_usec.isascii() and raw_usec.isdigit()):
        return None
    usec = int(raw_usec)
    return max(_MIN_WATCHDOG_INTERVAL_S, (usec / 1_000_000.0) / 2.0) if usec > 0 else None


class SystemdNotifier:
    """Idempotent systemd readiness and watchdog lifecycle manager."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._ready_sent = False
        self._stopping_sent = False

    @property
    def is_ready(self) -> bool:
        """Whether `READY=1` has been emitted."""
        return self._ready_sent

    def ready(self) -> bool:
        """Emit `READY=1` once and start watchdog heartbeats if enabled."""
        with self._lock:
            if self._ready_sent or self._stopping_sent:
                return False
            self._ready_sent = True
            sent = sd_notify("READY=1")
            interval = watchdog_interval_seconds() if sent else None
            if interval is not None:
                self._thread = threading.Thread(
                    target=self._watchdog_loop,
                    args=(interval,),
                    name="systemd-watchdog",
                    daemon=True,
                )
                self._thread.start()
            return sent

    def _watchdog_loop(self, interval: float) -> None:
        while not self._stop_event.wait(interval):
            sd_notify("WATCHDOG=1")

    def stopping(self) -> bool:
        """Stop the watchdog thread (if running) and emit `STOPPING=1` once."""
        with self._lock:
            if self._stopping_sent:
                return False
            self._stopping_sent = True
            self._stop_event.set()
            thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=1.0)
        return sd_notify("STOPPING=1")

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.stopping()


@contextmanager
def uvicorn_sd_notify(
    notifier: SystemdNotifier | None = None,
) -> Iterator[SystemdNotifier]:
    """Wrap uvicorn startup/shutdown so `READY=1` fires after socket bind."""
    active = notifier if notifier is not None else SystemdNotifier()
    if not os.environ.get("NOTIFY_SOCKET"):
        yield active
        return

    import uvicorn

    orig_startup = uvicorn.Server.startup
    orig_shutdown = uvicorn.Server.shutdown

    async def _wrapped_startup(self: Any, sockets: Any = None) -> None:
        await orig_startup(self, sockets=sockets)
        if getattr(self, "started", False):
            active.ready()

    async def _wrapped_shutdown(self: Any, sockets: Any = None) -> None:
        active.stopping()
        await orig_shutdown(self, sockets=sockets)

    uvicorn.Server.startup = _wrapped_startup  # type: ignore[method-assign]
    uvicorn.Server.shutdown = _wrapped_shutdown  # type: ignore[method-assign]
    try:
        yield active
    finally:
        uvicorn.Server.startup = orig_startup  # type: ignore[method-assign]
        uvicorn.Server.shutdown = orig_shutdown  # type: ignore[method-assign]
        if active.is_ready:
            active.stopping()
