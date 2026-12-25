"""The wheels of a release: what PyPI, the installer, and the release check read."""

import base64
import hashlib
import re
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
import build_wheels

PLATFORM = "manylinux_2_17_x86_64.musllinux_1_2_x86_64"
README = (
    "See [the guide](docs/deployment.md#systemd), [here](#here), "
    "[mail](mailto:ops@example.com), and [there](https://example.com/a)."
)


def made(
    out: Path,
    epoch: int = 1_800_000_000,
    binaries: dict[str, bytes] | None = None,
) -> Path:
    if binaries is None:
        binaries = {
            "unifi-agent-mcp": b"server-program",
            "unifi-firewall-executor": b"executor-program",
        }
    licenses = {"LICENSE": b"text", "third_party/go/LICENSE": b"more text"}
    return build_wheels.wheel(out, "1.2.3", PLATFORM, binaries, licenses, README, epoch)


def test_the_release_check_reads_the_name_of_every_wheel():
    # The pattern of merge-guard's release-finalize: project, version, and three tags.
    pattern = re.compile(r"([^-]+)-([^-]+)(?:-[^-]+)?(?:-[^-]+){3}\.whl")
    for platform in build_wheels.PLATFORMS.values():
        match = pattern.fullmatch(f"unifi_agent_mcp-1.2.3-py3-none-{platform}.whl")
        assert match and match[1] == "unifi_agent_mcp" and match[2] == "1.2.3"


def test_a_wheel_holds_both_binaries_licenses_and_true_hashes(tmp_path: Path):
    with zipfile.ZipFile(made(tmp_path)) as archive:
        for name in ("unifi-agent-mcp", "unifi-firewall-executor"):
            entry = archive.getinfo(f"unifi_agent_mcp-1.2.3.data/scripts/{name}")
            assert entry.external_attr >> 16 == 0o100755
        info = "unifi_agent_mcp-1.2.3.dist-info"
        assert archive.read(f"{info}/licenses/LICENSE") == b"text"
        assert archive.read(f"{info}/licenses/third_party/go/LICENSE") == b"more text"
        wheel_meta = archive.read(f"{info}/WHEEL").decode()
        assert "Root-Is-Purelib: false" in wheel_meta
        assert "Tag: py3-none-musllinux_1_2_x86_64" in wheel_meta
        names = archive.namelist()
        assert names[:-1] == sorted(names[:-1])
        assert names[-1] == f"{info}/RECORD"
        record = archive.read(f"{info}/RECORD").decode().splitlines()
        assert [line.split(",")[0] for line in record] == names
        for line in record[:-1]:
            name, digest, size = line.split(",")
            content = archive.read(name)
            expected = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=")
            assert digest == f"sha256={expected.decode()}"
            assert int(size) == len(content)


def test_one_input_gives_one_file(tmp_path: Path):
    for folder in ("first", "second"):
        (tmp_path / folder).mkdir()
    first = made(
        tmp_path / "first",
        binaries={
            "unifi-agent-mcp": b"server-program",
            "unifi-firewall-executor": b"executor-program",
        },
    )
    second = made(
        tmp_path / "second",
        binaries={
            "unifi-firewall-executor": b"executor-program",
            "unifi-agent-mcp": b"server-program",
        },
    )
    assert first.read_bytes() == second.read_bytes()


def test_links_in_the_description_lead_to_the_release(tmp_path: Path):
    with zipfile.ZipFile(made(tmp_path)) as archive:
        metadata = archive.read("unifi_agent_mcp-1.2.3.dist-info/METADATA").decode()
    assert f"{build_wheels.SOURCE}/blob/v1.2.3/docs/deployment.md#systemd)" in metadata
    assert metadata.startswith("Metadata-Version: 2.4\nName: unifi-agent-mcp\nVersion: 1.2.3\n")
    assert "[here](#here)" in metadata
    assert "[mail](mailto:ops@example.com)" in metadata
    assert "[there](https://example.com/a)" in metadata


def test_resolve_epoch_prefers_source_date_epoch(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1800000000")
    assert build_wheels.resolve_epoch() == 1_800_000_000

    monkeypatch.setenv("SOURCE_DATE_EPOCH", "not-an-integer")
    with pytest.raises(SystemExit, match="SOURCE_DATE_EPOCH"):
        build_wheels.resolve_epoch()
