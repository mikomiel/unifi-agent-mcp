"""Build one wheel for each platform from the Go programs.

    python3 scripts/build_wheels.py VERSION OUTPUT_DIRECTORY

Run it in a clean checkout of the commit that carries the tag vVERSION. One commit, Go version,
Python, and SOURCE_DATE_EPOCH give the same bytes, so a second run can continue a release.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import os
import re
import subprocess
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
NAME = "unifi-agent-mcp"
FILE_STEM = "unifi_agent_mcp"
MODULE = "github.com/mikomiel/unifi-agent-mcp"
SOURCE = "https://github.com/mikomiel/unifi-agent-mcp"
SUMMARY = "MCP server for UniFi Network diagnostics and guarded firewall management"
BINARIES = ("unifi-agent-mcp", "unifi-firewall-executor")
# The licenses of the programs, of the Go standard library, and of the modules in the programs.
LICENSE_EXPRESSION = "Apache-2.0 AND BSD-3-Clause AND MIT"
LICENSE_FILES = ("LICENSE*", "COPYING*", "NOTICE*", "PATENTS*")
# The Linux programs are static, so they also run with musl. Go 1.27 needs macOS 13.
PLATFORMS = {
    ("linux", "amd64"): "manylinux_2_17_x86_64.musllinux_1_2_x86_64",
    ("linux", "arm64"): "manylinux_2_17_aarch64.musllinux_1_2_aarch64",
    ("darwin", "amd64"): "macosx_13_0_x86_64",
    ("darwin", "arm64"): "macosx_13_0_arm64",
    ("windows", "amd64"): "win_amd64",
    ("windows", "arm64"): "win_arm64",
}
VERSION = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")


def run(*command: str, env: dict[str, str] | None = None) -> str:
    done = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise SystemExit(f"{' '.join(command[:3])} failed: {done.stderr.strip()}")
    return done.stdout


def license_files(directory: Path) -> list[Path]:
    return sorted(
        {
            path
            for pattern in LICENSE_FILES
            for path in directory.glob(pattern)
            if path.is_file()
        }
    )


def resolve_epoch() -> int:
    """Return the build timestamp from SOURCE_DATE_EPOCH or the HEAD commit time."""
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if raw is not None:
        try:
            return int(raw)
        except ValueError as err:
            raise SystemExit(f"SOURCE_DATE_EPOCH must be an integer, got {raw!r}") from err
    return int(run("git", "log", "-1", "--format=%ct").strip())


def build(
    goos: str, goarch: str, version: str, out: Path
) -> tuple[dict[str, bytes], dict[str, bytes]]:
    """The programs for one platform, and the license files that go with them."""
    env = os.environ | {
        "CGO_ENABLED": "0",
        "GOTOOLCHAIN": "local",
        "GOFLAGS": "-mod=readonly -trimpath",
        "GOOS": goos,
        "GOARCH": goarch,
    }
    binaries: dict[str, bytes] = {}
    for name in BINARIES:
        program = out / f"{name}-{goos}-{goarch}"
        run(
            "go",
            "build",
            "-buildvcs=true",
            "-ldflags=-s -w",
            "-o",
            str(program),
            f"./cmd/{name}",
            env=env,
        )
        # Each program prints the version that Go recorded, read without running it.
        recorded = re.search(
            rf"^\s+mod\s+{re.escape(MODULE)}\s+(\S+)",
            run("go", "version", "-m", str(program)),
            re.MULTILINE,
        )
        if not recorded or recorded[1] != f"v{version}":
            found = recorded[1] if recorded else "no version"
            raise SystemExit(
                f"{name} records {found}, not v{version}: "
                "build a clean checkout of the tagged commit"
            )
        binaries[name] = program.read_bytes()

    goroot = Path(run("go", "env", "GOROOT").strip())
    directories = {"go": goroot}
    listed = run(
        "go",
        "list",
        "-deps",
        "-f",
        "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Dir}}{{end}}{{end}}",
        *(f"./cmd/{name}" for name in BINARIES),
        env=env,
    )
    for line in listed.splitlines():
        if not line:
            continue
        module_path, module_dir = line.split("\t", 1)
        if not module_dir:
            raise SystemExit(f"{module_path} has no local directory")
        directories[module_path] = Path(module_dir)

    licenses = {"LICENSE": (ROOT / "LICENSE").read_bytes()}
    for module, directory in sorted(directories.items()):
        found = license_files(directory)
        if not any(path.name.startswith(("LICENSE", "COPYING")) for path in found):
            raise SystemExit(f"{module} has no license file")
        for path in found:
            licenses[f"third_party/{module}/{path.name}"] = path.read_bytes()
    return binaries, licenses


def description(readme: str, version: str) -> str:
    """The README for PyPI, where a relative link would lead nowhere."""
    return re.sub(
        r"\]\((?![a-zA-Z][a-zA-Z0-9+.-]*:|#)([^)\s]+)\)",
        rf"]({SOURCE}/blob/v{version}/\1)",
        readme,
    )


def write_zip(path: Path, files: dict[str, tuple[bytes, int]], epoch: int) -> Path:
    # A zip file cannot hold a time before 1980. Callers supply entries in final order
    # (wheels must keep RECORD last).
    stamp = time.gmtime(max(epoch, 315532800))[:6]
    with zipfile.ZipFile(path, "w") as archive:
        for name, (content, mode) in files.items():
            entry = zipfile.ZipInfo(name, stamp)
            entry.create_system = 3  # Unix, so that installers and unzip read the mode.
            entry.external_attr = (0o100000 | mode) << 16
            archive.writestr(entry, content, zipfile.ZIP_DEFLATED, 9)
    return path


def standalone_archive(
    out: Path,
    version: str,
    goos: str,
    goarch: str,
    binaries: dict[str, bytes],
    licenses: dict[str, bytes],
    epoch: int,
) -> Path:
    """Build a standalone .tar.gz (POSIX) or .zip (Windows) archive without sdist naming."""
    # Underscores keep merge-guard's release-finalize from matching this as a PyPI sdist.
    top = f"{NAME}_{version}_{goos}_{goarch}"
    suffix = ".exe" if goos == "windows" else ""
    files = dict(
        sorted(
            {
                **{
                    f"{top}/{name}{suffix}": (content, 0o755)
                    for name, content in binaries.items()
                },
                **{
                    f"{top}/licenses/{name}": (content, 0o644)
                    for name, content in licenses.items()
                },
            }.items()
        )
    )
    if goos == "windows":
        return write_zip(out / f"{top}.zip", files, epoch)

    dirs: set[str] = set()
    for name in files:
        parent = PurePosixPath(name).parent
        while str(parent) != ".":
            dirs.add(str(parent))
            parent = parent.parent

    path = out / f"{top}.tar.gz"
    with (
        path.open("wb") as handle,
        gzip.GzipFile(
            filename="", mode="wb", compresslevel=9, fileobj=handle, mtime=epoch
        ) as gz,
        tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as archive,
    ):
        for dirname in sorted(dirs):
            info = tarfile.TarInfo(dirname)
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            info.mtime = epoch
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            archive.addfile(info)
        for name, (content, mode) in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = mode
            info.mtime = epoch
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            archive.addfile(info, io.BytesIO(content))
    return path


def wheel(
    out: Path,
    version: str,
    platform: str,
    binaries: dict[str, bytes],
    licenses: dict[str, bytes],
    readme: str,
    epoch: int,
) -> Path:
    info = f"{FILE_STEM}-{version}.dist-info"
    # An installer copies each script under its name, and Windows runs it only with .exe.
    suffix = ".exe" if platform.startswith("win_") else ""
    metadata = [
        "Metadata-Version: 2.4",
        f"Name: {NAME}",
        f"Version: {version}",
        f"Summary: {SUMMARY}",
        f"License-Expression: {LICENSE_EXPRESSION}",
        *(f"License-File: {name}" for name in sorted(licenses)),
        f"Project-URL: Repository, {SOURCE}",
        f"Project-URL: Changelog, {SOURCE}/blob/v{version}/CHANGELOG.md",
        "Description-Content-Type: text/markdown",
        "",
        description(readme, version),
    ]
    tags = [f"Tag: py3-none-{one}" for one in platform.split(".")]
    built_by = ["Wheel-Version: 1.0", "Generator: build_wheels.py", "Root-Is-Purelib: false"]
    files = dict(
        sorted(
            {
                **{
                    f"{FILE_STEM}-{version}.data/scripts/{name}{suffix}": (content, 0o755)
                    for name, content in binaries.items()
                },
                f"{info}/METADATA": ("\n".join(metadata).encode(), 0o644),
                f"{info}/WHEEL": ("\n".join([*built_by, *tags, ""]).encode(), 0o644),
                **{
                    f"{info}/licenses/{name}": (licenses[name], 0o644)
                    for name in sorted(licenses)
                },
            }.items()
        )
    )
    record = []
    for name, (content, _) in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()
        record.append(f"{name},sha256={digest},{len(content)}")
    record.append(f"{info}/RECORD,,")
    files[f"{info}/RECORD"] = ("\n".join([*record, ""]).encode(), 0o644)

    return write_zip(out / f"{FILE_STEM}-{version}-py3-none-{platform}.whl", files, epoch)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the wheels of one release.")
    parser.add_argument("version", help="MAJOR.MINOR.PATCH, the tag without its v")
    parser.add_argument("out", type=Path, help="the directory for the wheels")
    names = [f"{goos}/{goarch}" for goos, goarch in PLATFORMS]
    parser.add_argument("--only", choices=names, help="build this platform only, for a check")
    parser.add_argument(
        "--archives",
        type=Path,
        help="also write standalone .tar.gz/.zip archives into this directory",
    )
    options = parser.parse_args()
    if not VERSION.fullmatch(options.version):
        parser.error(f"{options.version!r} is not MAJOR.MINOR.PATCH")
    out = options.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    archives_dir = options.archives.resolve() if options.archives is not None else None
    if archives_dir is not None:
        archives_dir.mkdir(parents=True, exist_ok=True)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    epoch = resolve_epoch()
    with tempfile.TemporaryDirectory() as work:
        for (goos, goarch), platform in PLATFORMS.items():
            if options.only not in (None, f"{goos}/{goarch}"):
                continue
            binaries, licenses = build(goos, goarch, options.version, Path(work))
            print(wheel(out, options.version, platform, binaries, licenses, readme, epoch).name)
            if archives_dir is not None:
                print(
                    standalone_archive(
                        archives_dir, options.version, goos, goarch, binaries, licenses, epoch
                    ).name
                )


if __name__ == "__main__":
    main()
