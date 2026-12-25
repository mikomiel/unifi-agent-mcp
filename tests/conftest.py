"""Shared fixtures."""

import pytest


@pytest.fixture(autouse=True)
def _no_command_line_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the arguments of pytest away from the entry points under test."""
    monkeypatch.setattr("sys.argv", ["entry-point"])
