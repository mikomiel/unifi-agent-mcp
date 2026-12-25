"""Measure cold-start latency and RSS of Go unifi-agent-mcp binaries on Linux.

Uses only the Python standard library and Linux ``/proc/<pid>/status``.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

try:
    from .fakes import FakeBrokerServer, FakeUniFiServer
    from .fixtures import (
        CONTROLLER_INSPECT_VALUE,
        EXECUTOR_IDENTITY,
        WRITE_KEY,
        EphemeralPKI,
        create_ephemeral_pki,
    )
except ImportError:
    from fakes import FakeBrokerServer, FakeUniFiServer
    from fixtures import (
        CONTROLLER_INSPECT_VALUE,
        EXECUTOR_IDENTITY,
        WRITE_KEY,
        EphemeralPKI,
        create_ephemeral_pki,
    )

TIMEOUT_S = 15.0


def _base_env() -> dict[str, str]:
    return {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("UNIFI_") and k != "NOTIFY_SOCKET"
    }


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _read_proc_rss_mib(pid: int) -> tuple[float, float]:
    status_path = Path(f"/proc/{pid}/status")
    text = status_path.read_text(encoding="utf-8")
    vm_rss_kb: int | None = None
    vm_hwm_kb: int | None = None
    for line in text.splitlines():
        if line.startswith("VmRSS:"):
            vm_rss_kb = int(line.split()[1])
        elif line.startswith("VmHWM:"):
            vm_hwm_kb = int(line.split()[1])
    if vm_rss_kb is None or vm_hwm_kb is None:
        raise RuntimeError(f"VmRSS/VmHWM missing from {status_path}")
    return vm_rss_kb / 1024.0, vm_hwm_kb / 1024.0


def _terminate(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)


def _drain_stream(stream: Any, sink: list[str]) -> None:
    if stream is None:
        return
    sink.extend(stream)


def _measure_version_ms(cmd: list[str], env: dict[str, str]) -> float:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [*cmd, "--version"],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=TIMEOUT_S,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        raise RuntimeError(f"{cmd} --version failed ({proc.returncode}): {proc.stderr}")
    return elapsed_ms


def _measure_stdio(
    server_cmd: list[str], unifi: FakeUniFiServer, pki: EphemeralPKI
) -> tuple[float, float, float]:
    env = _base_env()
    env["UNIFI_NETWORK_URL"] = unifi.base_url
    env["UNIFI_NETWORK_API_KEY"] = CONTROLLER_INSPECT_VALUE
    env["UNIFI_NETWORK_PINNED_CERT_FILE"] = str(pki.controller_cert)
    env["UNIFI_MCP_TRANSPORT"] = "stdio"
    stderr_lines: list[str] = []

    t0 = time.perf_counter()
    proc = subprocess.Popen(
        server_cmd,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    err_thread = threading.Thread(
        target=_drain_stream, args=(proc.stderr, stderr_lines), daemon=True
    )
    err_thread.start()

    def rpc(req_id: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
        assert proc.stdin is not None and proc.stdout is not None
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        deadline = time.monotonic() + TIMEOUT_S
        while time.monotonic() < deadline:
            line = proc.stdout.readline()
            if not line:
                raise RuntimeError(
                    f"stdio server exited early ({proc.poll()}): {''.join(stderr_lines)}"
                )
            stripped = line.strip()
            if not stripped:
                continue
            parsed = json.loads(stripped)
            if parsed.get("id") == req_id:
                if "error" in parsed:
                    raise RuntimeError(f"{method} failed: {parsed['error']}")
                return parsed
        raise RuntimeError(f"timed out waiting for {method}")

    try:
        rpc(
            1,
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "measure", "version": "1.0.0"},
            },
        )
        idle_rss, _ = _read_proc_rss_mib(proc.pid)
        assert proc.stdin is not None
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        )
        proc.stdin.flush()
        rpc(2, "tools/list", {})
        init_tools_ms = (time.perf_counter() - t0) * 1000.0

        call_resp = rpc(
            3, "tools/call", {"name": "unifi_config_map", "arguments": {}}
        )
        if call_resp.get("result", {}).get("isError"):
            raise RuntimeError(f"stdio unifi_config_map failed: {call_resp}")
        _, peak_rss = _read_proc_rss_mib(proc.pid)
        return init_tools_ms, idle_rss, peak_rss
    finally:
        _terminate(proc)


def _http_request(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, str, bytes]:
    req = urllib.request.Request(url, method=method, data=body, headers=headers or {})
    try:
        with opener.open(req, timeout=TIMEOUT_S) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read()
    except urllib.error.HTTPError as err:
        ctype = err.headers.get("Content-Type", "") if err.headers else ""
        return err.code, ctype, err.read()


def _parse_mcp_body(content_type: str, raw: bytes) -> dict[str, Any]:
    text = raw.decode("utf-8")
    if "text/event-stream" not in content_type:
        return json.loads(text)
    for line in text.splitlines():
        if line.startswith("data:"):
            payload = line[5:].strip()
            if payload:
                return json.loads(payload)
    raise RuntimeError(f"empty SSE response: {text!r}")


def _measure_http(
    server_cmd: list[str], unifi: FakeUniFiServer, pki: EphemeralPKI
) -> tuple[float, float]:
    port = _free_port()
    env = _base_env()
    env["UNIFI_NETWORK_URL"] = unifi.base_url
    env["UNIFI_NETWORK_API_KEY"] = CONTROLLER_INSPECT_VALUE
    env["UNIFI_NETWORK_PINNED_CERT_FILE"] = str(pki.controller_cert)
    env["UNIFI_MCP_TRANSPORT"] = "streamable-http"
    env["UNIFI_MCP_HOST"] = "127.0.0.1"
    env["UNIFI_MCP_PORT"] = str(port)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    stderr_lines: list[str] = []
    proc = subprocess.Popen(
        server_cmd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    err_thread = threading.Thread(
        target=_drain_stream, args=(proc.stderr, stderr_lines), daemon=True
    )
    err_thread.start()
    base_url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + TIMEOUT_S
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(
                    f"HTTP server exited early ({proc.returncode}): {''.join(stderr_lines)}"
                )
            try:
                status, _, _ = _http_request(opener, "GET", f"{base_url}/health")
                if status == 200:
                    break
            except OSError:
                time.sleep(0.02)
        else:
            raise RuntimeError("HTTP server did not become ready")

        idle_rss, _ = _read_proc_rss_mib(proc.pid)
        payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "unifi_config_map", "arguments": {}},
            }
        ).encode("utf-8")
        status, ctype, raw = _http_request(
            opener,
            "POST",
            f"{base_url}/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
            body=payload,
        )
        if status != 200:
            raise RuntimeError(f"HTTP tools/call returned {status}: {raw!r}")
        parsed = _parse_mcp_body(ctype, raw)
        if "error" in parsed or parsed.get("result", {}).get("isError"):
            raise RuntimeError(f"HTTP unifi_config_map failed: {parsed}")
        _, peak_rss = _read_proc_rss_mib(proc.pid)
        return idle_rss, peak_rss
    finally:
        _terminate(proc)


def _measure_executor(
    executor_cmd: list[str],
    unifi: FakeUniFiServer,
    broker: FakeBrokerServer,
    pki: EphemeralPKI,
) -> tuple[float, float]:
    broker.reset()
    env = _base_env()
    env["UNIFI_BROKER_EXECUTOR_IDENTITY"] = EXECUTOR_IDENTITY
    env["UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE"] = str(pki.signing_pub_ssh)
    env["UNIFI_FIREWALL_SCOPE_FILE"] = str(pki.scope_file)
    env["UNIFI_BROKER_URL"] = broker.base_url
    env["UNIFI_BROKER_CA_FILE"] = str(pki.ca_cert)
    env["UNIFI_BROKER_CLIENT_CERT_FILE"] = str(pki.client_cert)
    env["UNIFI_BROKER_CLIENT_KEY_FILE"] = str(pki.client_key)
    env["UNIFI_NETWORK_URL"] = unifi.base_url
    env["UNIFI_NETWORK_WRITE_KEY"] = WRITE_KEY
    env["UNIFI_NETWORK_PINNED_CERT_FILE"] = str(pki.controller_cert)
    env["UNIFI_FIREWALL_EXECUTOR_INTERVAL_SECONDS"] = "60"
    stderr_lines: list[str] = []
    proc = subprocess.Popen(
        executor_cmd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    err_thread = threading.Thread(
        target=_drain_stream, args=(proc.stderr, stderr_lines), daemon=True
    )
    err_thread.start()
    try:
        deadline = time.monotonic() + TIMEOUT_S
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(
                    f"executor exited early ({proc.returncode}): {''.join(stderr_lines)}"
                )
            with broker._lock:
                polled = any(
                    method == "GET" and path == "/v1/unifi/work"
                    for method, path, _, _ in broker.requests
                )
            if polled:
                break
            time.sleep(0.02)
        else:
            raise RuntimeError("executor did not poll GET /v1/unifi/work")
        time.sleep(0.05)
        return _read_proc_rss_mib(proc.pid)
    finally:
        _terminate(proc)


def _format_table(
    medians: dict[str, float],
    samples: dict[str, list[float]],
    threshold: float | None,
) -> str:
    specs = [
        ("server_version_ms", "unifi-agent-mcp --version", "ms"),
        ("executor_version_ms", "unifi-firewall-executor --version", "ms"),
        ("stdio_init_tools_ms", "stdio initialize + tools/list", "ms"),
        ("stdio_idle_rss_mib", "stdio idle RSS (after initialize)", "MiB"),
        ("stdio_peak_rss_mib", "stdio peak RSS (VmHWM, 1 call)", "MiB"),
        ("http_idle_rss_mib", "http idle RSS (after /health)", "MiB"),
        ("http_peak_rss_mib", "http peak RSS (VmHWM, 1 call)", "MiB"),
        ("executor_idle_rss_mib", "executor idle RSS (after 1st poll)", "MiB"),
        ("executor_peak_rss_mib", "executor peak RSS (VmHWM, 1st poll)", "MiB"),
    ]
    lines = [
        f"{'Metric':<38} {'Median':>9} {'Unit':<4} {'Min..Max':>17}",
        "-" * 72,
    ]
    for key, label, unit in specs:
        vals = samples[key]
        lines.append(
            f"{label:<38} {medians[key]:>9.2f} {unit:<4} "
            f"{min(vals):>7.2f}..{max(vals):<7.2f}"
        )
    if threshold is not None:
        idle_keys = ("stdio_idle_rss_mib", "http_idle_rss_mib", "executor_idle_rss_mib")
        over = [k for k in idle_keys if medians[k] > threshold]
        status = "PASS" if not over else f"FAIL ({', '.join(over)})"
        lines.append(f"\nIdle RSS threshold (<= {threshold:.2f} MiB): {status}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="measure.py",
        description="Measure cold-start latency and RSS of Go binaries on Linux.",
    )
    parser.add_argument(
        "--server-cmd", required=True, help="Command to launch unifi-agent-mcp"
    )
    parser.add_argument(
        "--executor-cmd",
        required=True,
        help="Command to launch unifi-firewall-executor",
    )
    parser.add_argument(
        "--runs", type=int, default=5, help="Number of runs per metric (default: 5)"
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument(
        "--assert-idle-rss-mib",
        type=float,
        default=None,
        help="Fail non-zero if any median idle RSS exceeds this threshold (MiB)",
    )
    args = parser.parse_args(argv)

    if args.runs < 1:
        print("--runs must be >= 1", file=sys.stderr)
        return 2
    if not Path("/proc/self/status").is_file():
        print("Linux /proc/self/status is unavailable", file=sys.stderr)
        return 2

    server_cmd = shlex.split(args.server_cmd)
    executor_cmd = shlex.split(args.executor_cmd)
    base_env = _base_env()
    samples: dict[str, list[float]] = {
        "server_version_ms": [],
        "executor_version_ms": [],
        "stdio_init_tools_ms": [],
        "stdio_idle_rss_mib": [],
        "stdio_peak_rss_mib": [],
        "http_idle_rss_mib": [],
        "http_peak_rss_mib": [],
        "executor_idle_rss_mib": [],
        "executor_peak_rss_mib": [],
    }

    with tempfile.TemporaryDirectory(prefix="unifi-measure-") as tmp:
        pki = create_ephemeral_pki(Path(tmp))
        unifi = FakeUniFiServer(pki.controller_cert, pki.controller_key)
        broker = FakeBrokerServer(pki.broker_cert, pki.broker_key, pki.ca_cert)
        unifi.start()
        broker.start()
        try:
            for _ in range(args.runs):
                unifi.reset()
                samples["server_version_ms"].append(
                    _measure_version_ms(server_cmd, base_env)
                )
                samples["executor_version_ms"].append(
                    _measure_version_ms(executor_cmd, base_env)
                )
                init_ms, stdio_idle, stdio_peak = _measure_stdio(
                    server_cmd, unifi, pki
                )
                samples["stdio_init_tools_ms"].append(init_ms)
                samples["stdio_idle_rss_mib"].append(stdio_idle)
                samples["stdio_peak_rss_mib"].append(stdio_peak)

                http_idle, http_peak = _measure_http(server_cmd, unifi, pki)
                samples["http_idle_rss_mib"].append(http_idle)
                samples["http_peak_rss_mib"].append(http_peak)

                exec_idle, exec_peak = _measure_executor(
                    executor_cmd, unifi, broker, pki
                )
                samples["executor_idle_rss_mib"].append(exec_idle)
                samples["executor_peak_rss_mib"].append(exec_peak)
        finally:
            broker.stop()
            unifi.stop()

    medians = {k: round(statistics.median(v), 3) for k, v in samples.items()}
    rounded_samples = {k: [round(x, 3) for x in v] for k, v in samples.items()}
    idle_keys = ("stdio_idle_rss_mib", "http_idle_rss_mib", "executor_idle_rss_mib")
    passed = args.assert_idle_rss_mib is None or all(
        medians[k] <= args.assert_idle_rss_mib for k in idle_keys
    )

    if args.json:
        print(
            json.dumps(
                {
                    "runs": args.runs,
                    "threshold_idle_rss_mib": args.assert_idle_rss_mib,
                    "medians": medians,
                    "samples": rounded_samples,
                    "passed": passed,
                },
                indent=2,
            )
        )
    else:
        print(_format_table(medians, rounded_samples, args.assert_idle_rss_mib))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
