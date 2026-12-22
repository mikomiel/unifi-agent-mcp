"""The installed commands answer without any configuration."""

from collections.abc import Callable
from importlib.metadata import version

import pytest

from unifi_agent_mcp import executor, server

COMMANDS = [
    ("unifi-agent-mcp", server.main),
    ("unifi-firewall-executor", executor.main),
]


@pytest.mark.parametrize(("name", "main"), COMMANDS)
def test_version_and_help_exit_with_success(
    name: str,
    main: Callable[[], int],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for option, expected in (
        ("--version", f"{name} {version('unifi-agent-mcp')}\n"),
        ("--help", f"usage: {name}"),
    ):
        monkeypatch.setattr("sys.argv", [name, option])
        with pytest.raises(SystemExit) as stopped:
            main()
        assert stopped.value.code == 0
        assert capsys.readouterr().out.startswith(expected)


@pytest.mark.parametrize(("name", "main"), COMMANDS)
def test_an_unknown_argument_is_refused(
    name: str, main: Callable[[], int], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.argv", [name, "--url=https://controller.example.test"])
    with pytest.raises(SystemExit) as stopped:
        main()
    assert stopped.value.code == 2
