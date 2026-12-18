"""Stdlib runtime helpers for CLI entrypoints and systemd integration."""

from __future__ import annotations

import os
import socket
from pathlib import Path

_TRUE_VALUES = frozenset({"1", "true", "yes"})
_FALSE_VALUES = frozenset({"0", "false", "no"})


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
