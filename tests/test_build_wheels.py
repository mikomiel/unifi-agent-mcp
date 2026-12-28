"""The wheels of a release: what PyPI, the installer, and the release check read."""

import base64
import hashlib
import re
import sys
import tarfile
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
    platform: str = PLATFORM,
    binaries: dict[str, bytes] | None = None,
) -> Path:
    if binaries is None:
        binaries = {
            "unifi-agent-mcp": b"server-program",
            "unifi-firewall-executor": b"executor-program",
        }
    licenses = {"LICENSE": b"text", "third_party/go/LICENSE": b"more text"}
    return build_wheels.wheel(out, "1.2.3", platform, binaries, licenses, README, epoch)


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


def test_windows_wheels_use_win_tags_and_exe_scripts(tmp_path: Path):
    windows = {"amd64": "win_amd64", "arm64": "win_arm64"}
    for (system, arch), platform in build_wheels.PLATFORMS.items():
        with zipfile.ZipFile(made(tmp_path, platform=platform)) as archive:
            names = archive.namelist()
            tags = archive.read("unifi_agent_mcp-1.2.3.dist-info/WHEEL").decode()
        suffix = ".exe" if system == "windows" else ""
        for name in build_wheels.BINARIES:
            assert f"unifi_agent_mcp-1.2.3.data/scripts/{name}{suffix}" in names
        if system == "windows":
            assert re.findall(r"^Tag: (.+)$", tags, re.MULTILINE) == [f"py3-none-{windows.pop(arch)}"]
    assert not windows


def test_standalone_archive_layout_modes_and_reproducibility(tmp_path: Path):
    for folder in ("first", "second"):
        (tmp_path / folder).mkdir()
    bins_a = {
        "unifi-agent-mcp": b"server-program",
        "unifi-firewall-executor": b"executor-program",
    }
    bins_b = {
        "unifi-firewall-executor": b"executor-program",
        "unifi-agent-mcp": b"server-program",
    }
    lics_a = {"LICENSE": b"root-license", "third_party/go/LICENSE": b"go-license"}
    lics_b = {"third_party/go/LICENSE": b"go-license", "LICENSE": b"root-license"}

    tar_a = build_wheels.standalone_archive(
        tmp_path / "first", "1.2.3", "linux", "amd64", bins_a, lics_a, 1_800_000_000
    )
    tar_b = build_wheels.standalone_archive(
        tmp_path / "second", "1.2.3", "linux", "amd64", bins_b, lics_b, 1_800_000_000
    )
    assert tar_a.name == "unifi-agent-mcp_1.2.3_linux_amd64.tar.gz"
    assert tar_a.read_bytes() == tar_b.read_bytes()

    top = "unifi-agent-mcp_1.2.3_linux_amd64"
    with tarfile.open(tar_a, "r:gz") as archive:
        members = archive.getmembers()
        dirs = [m for m in members if m.isdir()]
        files = [m for m in members if m.isfile()]
        assert [m.name for m in dirs] == [
            top,
            f"{top}/licenses",
            f"{top}/licenses/third_party",
            f"{top}/licenses/third_party/go",
        ]
        assert [m.name for m in files] == [
            f"{top}/licenses/LICENSE",
            f"{top}/licenses/third_party/go/LICENSE",
            f"{top}/unifi-agent-mcp",
            f"{top}/unifi-firewall-executor",
        ]
        for member in members:
            assert (member.mtime, member.uid, member.gid, member.uname, member.gname) == (
                1_800_000_000,
                0,
                0,
                "",
                "",
            )
        for member in dirs:
            assert member.mode == 0o755
        for member in files:
            expected_mode = 0o755 if member.name.endswith(build_wheels.BINARIES) else 0o644
            assert member.mode == expected_mode
        assert archive.extractfile(f"{top}/unifi-agent-mcp").read() == b"server-program"
        assert archive.extractfile(f"{top}/unifi-firewall-executor").read() == b"executor-program"
        assert archive.extractfile(f"{top}/licenses/LICENSE").read() == b"root-license"
        assert archive.extractfile(f"{top}/licenses/third_party/go/LICENSE").read() == b"go-license"

    zip_a = build_wheels.standalone_archive(
        tmp_path / "first", "1.2.3", "windows", "amd64", bins_a, lics_a, 1_800_000_000
    )
    zip_b = build_wheels.standalone_archive(
        tmp_path / "second", "1.2.3", "windows", "amd64", bins_b, lics_b, 1_800_000_000
    )
    assert zip_a.name == "unifi-agent-mcp_1.2.3_windows_amd64.zip"
    assert zip_a.read_bytes() == zip_b.read_bytes()

    win_top = "unifi-agent-mcp_1.2.3_windows_amd64"
    with zipfile.ZipFile(zip_a) as archive:
        assert archive.namelist() == [
            f"{win_top}/licenses/LICENSE",
            f"{win_top}/licenses/third_party/go/LICENSE",
            f"{win_top}/unifi-agent-mcp.exe",
            f"{win_top}/unifi-firewall-executor.exe",
        ]
        for info in archive.infolist():
            assert info.create_system == 3
            expected_mode = 0o100755 if info.filename.endswith(".exe") else 0o100644
            assert info.external_attr >> 16 == expected_mode
        assert archive.read(f"{win_top}/unifi-agent-mcp.exe") == b"server-program"
        assert archive.read(f"{win_top}/unifi-firewall-executor.exe") == b"executor-program"
        assert archive.read(f"{win_top}/licenses/LICENSE") == b"root-license"


def test_release_finalize_names_and_sdist_exclusion():
    # Patterns from merge-guard actions/release-finalize/release_finalize.py.
    file_name = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*", re.ASCII)
    sdist = re.compile(r"(.+)-([^-]+)\.tar\.gz")

    def plain(name: str) -> str:
        return re.sub(r"[-_.]+", "-", name).lower()

    version = "1.2.3"
    for (goos, goarch), platform in build_wheels.PLATFORMS.items():
        wheel_name = f"{build_wheels.FILE_STEM}-{version}-py3-none-{platform}.whl"
        assert file_name.fullmatch(wheel_name)
        ext = "zip" if goos == "windows" else "tar.gz"
        archive_name = f"{build_wheels.NAME}_{version}_{goos}_{goarch}.{ext}"
        assert file_name.fullmatch(archive_name)
        match = sdist.fullmatch(archive_name)
        assert not (match and (plain(match[1]), match[2]) == (plain(build_wheels.NAME), version))


def test_resolve_epoch_prefers_source_date_epoch(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1800000000")
    assert build_wheels.resolve_epoch() == 1_800_000_000

    monkeypatch.setenv("SOURCE_DATE_EPOCH", "not-an-integer")
    with pytest.raises(SystemExit, match="SOURCE_DATE_EPOCH"):
        build_wheels.resolve_epoch()
