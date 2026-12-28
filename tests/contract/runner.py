"""Language-neutral contract test runner for unifi-agent-mcp and its executor.

Uses only the Python standard library. Exercises target binaries strictly
through external boundaries: MCP stdio JSON-RPC, MCP streamable-http JSON-RPC,
``GET /health``, the ``unifi-firewall-executor`` CLI, a synthetic HTTPS UniFi
Integration API server, and a synthetic mTLS HTTPS ``privilege-broker`` server.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import queue
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Self

try:
    from .fakes import FakeBrokerServer, FakeUniFiServer
    from .fixtures import (
        CONTROLLER_INSPECT_VALUE,
        EXECUTOR_IDENTITY,
        READ_TOKEN,
        REQUEST_TOKEN,
        TEMPLATE_VARS,
        WRITE_KEY,
        EphemeralPKI,
        _run_openssl,
        create_ephemeral_pki,
    )
except ImportError:
    from fakes import FakeBrokerServer, FakeUniFiServer
    from fixtures import (
        CONTROLLER_INSPECT_VALUE,
        EXECUTOR_IDENTITY,
        READ_TOKEN,
        REQUEST_TOKEN,
        TEMPLATE_VARS,
        WRITE_KEY,
        EphemeralPKI,
        _run_openssl,
        create_ephemeral_pki,
    )

HERE = Path(__file__).resolve().parent
CASES_DIR = HERE / "cases"

START_TIMEOUT_S = 15.0
CALL_TIMEOUT_S = 15.0
PROCESS_TIMEOUT_S = 20.0
EXECUTOR_CAPABILITIES = "policy,reorder,traffic_list,policy_batch"


class ContractFailure(AssertionError):
    """Raised when a contract assertion fails."""


_CASE_ERRORS = (
    ContractFailure,
    OSError,
    ValueError,
    KeyError,
    TypeError,
    RuntimeError,
    subprocess.SubprocessError,
)


def _default_cmd(binary_name: str, env_name: str) -> list[str]:
    for candidate_dir in (
        Path(sys.executable).parent,
        Path(sys.executable).resolve().parent,
    ):
        sibling = candidate_dir / binary_name
        if sibling.is_file() and os.access(sibling, os.X_OK):
            return [str(sibling)]
    found = shutil.which(binary_name)
    if found:
        return [found]
    raise ContractFailure(
        f"{binary_name!r} not found on PATH; pass --server-cmd/--executor-cmd "
        f"or set {env_name}"
    )


def _resolve_cmd(cli_value: str | None, env_name: str, binary_name: str) -> list[str]:
    raw = cli_value or os.environ.get(env_name, "").strip()
    if raw:
        return shlex.split(raw)
    return _default_cmd(binary_name, env_name)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _substitute(value: Any, extra: dict[str, str] | None = None) -> Any:
    mapping = TEMPLATE_VARS if extra is None else {**TEMPLATE_VARS, **extra}
    if isinstance(value, str):
        return re.sub(
            r"\$\{([A-Za-z0-9_]+)\}",
            lambda m: mapping.get(m.group(1), m.group(0)),
            value,
        )
    if isinstance(value, list):
        return [_substitute(item, mapping) for item in value]
    if isinstance(value, dict):
        return {
            _substitute(k, mapping): _substitute(v, mapping) for k, v in value.items()
        }
    return value


def _contains_key_recursive(obj: Any, key: str) -> bool:
    if isinstance(obj, dict):
        if key in obj:
            return True
        return any(_contains_key_recursive(v, key) for v in obj.values())
    if isinstance(obj, list):
        return any(_contains_key_recursive(item, key) for item in obj)
    return False


_ABSENT = object()


def _check(want: Any, have: Any, at: str = "$") -> None:
    if isinstance(want, dict) and len(want) == 1:
        op, arg = next(iter(want.items()))
        if op == "$exact":
            if isinstance(arg, list):
                if not isinstance(have, list) or len(have) != len(arg):
                    raise ContractFailure(
                        f"{at}: expected exact list len={len(arg)}, got {have!r}"
                    )
                for idx, (w, h) in enumerate(zip(arg, have, strict=True)):
                    _check(w, h, f"{at}[{idx}]")
                return
            if isinstance(arg, dict):
                if not isinstance(have, dict) or set(have.keys()) != set(arg.keys()):
                    raise ContractFailure(
                        f"{at}: expected exact keys {sorted(arg)}, got {have!r}"
                    )
                for k, v in arg.items():
                    _check(v, have[k], f"{at}.{k}")
                return
            if have != arg or type(have) is not type(arg):
                raise ContractFailure(f"{at}: expected exact {arg!r}, got {have!r}")
            return
        if op == "$any":
            if have is _ABSENT or have is None:
                raise ContractFailure(f"{at}: expected a non-null value, got {have!r}")
            return
        if op == "$absent":
            if have is not _ABSENT:
                raise ContractFailure(f"{at}: expected key absent, got {have!r}")
            return
        if op == "$length":
            if not isinstance(have, (list, dict, str)) or len(have) != arg:
                raise ContractFailure(
                    f"{at}: expected length {arg}, got {have!r}"
                )
            return
        if op == "$contains":
            needles = arg if isinstance(arg, list) else [arg]
            text = have if isinstance(have, str) else json.dumps(have)
            for needle in needles:
                if str(needle) not in text:
                    raise ContractFailure(
                        f"{at}: expected {text!r} to contain {needle!r}"
                    )
            return
        if op == "$absent_keys_recursive":
            for forbidden in arg:
                if _contains_key_recursive(have, str(forbidden)):
                    raise ContractFailure(
                        f"{at}: forbidden key {forbidden!r} leaked in {have!r}"
                    )
            return

    if isinstance(want, dict):
        if not isinstance(have, dict):
            raise ContractFailure(f"{at}: expected object, got {have!r}")
        for k, v in want.items():
            if k == "$absent_keys_recursive":
                _check({k: v}, have, at)
                continue
            child = have.get(k, _ABSENT)
            if isinstance(v, dict) and v == {"$absent": True}:
                _check(v, child, f"{at}.{k}")
            elif child is _ABSENT:
                raise ContractFailure(f"{at}: missing key {k!r} in {list(have.keys())}")
            else:
                _check(v, child, f"{at}.{k}")
        return

    if isinstance(want, list):
        if not isinstance(have, list):
            raise ContractFailure(f"{at}: expected list, got {have!r}")
        for idx, item in enumerate(want):
            matched = False
            for candidate in have:
                try:
                    _check(item, candidate, f"{at}[{idx}]")
                    matched = True
                    break
                except ContractFailure:
                    continue
            if not matched:
                raise ContractFailure(
                    f"{at}: no element matched {item!r} in {have!r}"
                )
        return

    if have != want or type(have) is not type(want):
        raise ContractFailure(f"{at}: expected {want!r}, got {have!r}")


def _extract_mcp_payload(response: dict[str, Any]) -> tuple[bool, Any, str]:
    """Return ``(is_error, structured_or_parsed_data, text)`` from an MCP result."""
    if "error" in response:
        err = response["error"]
        msg = err.get("message", "") if isinstance(err, dict) else str(err)
        return True, err, msg
    result = response.get("result", {})
    if not isinstance(result, dict):
        return False, result, str(result)
    is_error = bool(result.get("isError", False))
    texts = [
        item.get("text", "")
        for item in result.get("content", [])
        if isinstance(item, dict) and item.get("type") == "text"
    ]
    combined = "\n".join(texts)
    if is_error:
        return True, combined, combined
    if "structuredContent" in result and result["structuredContent"] is not None:
        return False, result["structuredContent"], combined
    if combined:
        try:
            return False, json.loads(combined), combined
        except ValueError:
            return False, combined, combined
    return False, result, combined


def _parse_http_mcp_body(content_type: str, raw: bytes) -> dict[str, Any]:
    text = raw.decode("utf-8", errors="replace")
    if "text/event-stream" in content_type.lower():
        last_data = ""
        for line in text.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload:
                    last_data = payload
        if not last_data:
            raise ContractFailure(f"empty SSE MCP response: {text!r}")
        return json.loads(last_data)
    return json.loads(text)


class _StdioSession:
    """Persistent MCP stdio session for one server profile."""

    def __init__(self, cmd: list[str], env: dict[str, str]) -> None:
        self._proc = subprocess.Popen(
            cmd,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._next_id = 1
        self._stderr_lock = threading.Lock()
        self._stderr_cond = threading.Condition(self._stderr_lock)
        self._stderr_lines: list[str] = []
        self._stderr_cursor = 0
        self._stdout_queue: queue.Queue[str | None] = queue.Queue()
        self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        self._stdout_thread = threading.Thread(target=self._drain_stdout, daemon=True)
        self._stderr_thread.start()
        self._stdout_thread.start()
        try:
            self._initialize()
        except BaseException:
            self.close()
            raise

    def _drain_stderr(self) -> None:
        assert self._proc.stderr is not None
        for line in self._proc.stderr:
            with self._stderr_cond:
                self._stderr_lines.append(line)
                self._stderr_cond.notify_all()

    def startup_stderr(self, wait_for: list[str] | None = None, timeout_s: float = 0.5) -> str:
        deadline = time.monotonic() + timeout_s
        with self._stderr_cond:
            while wait_for:
                text = "".join(self._stderr_lines)
                if all(needle in text for needle in wait_for):
                    return text
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return text
                self._stderr_cond.wait(timeout=remaining)
            return "".join(self._stderr_lines)

    def drain_stderr_lines(self) -> list[str]:
        with self._stderr_lock:
            lines = self._stderr_lines[self._stderr_cursor :]
            self._stderr_cursor = len(self._stderr_lines)
            return lines

    def wait_for_json_events(
        self, event_name: str, min_count: int = 1, timeout_s: float = 0.5
    ) -> list[dict[str, Any]]:
        deadline = time.monotonic() + timeout_s
        with self._stderr_cond:
            while True:
                events: list[dict[str, Any]] = []
                for line in self._stderr_lines[self._stderr_cursor :]:
                    stripped = line.strip()
                    if not stripped.startswith("{"):
                        continue
                    try:
                        parsed = json.loads(stripped)
                    except ValueError:
                        continue
                    if isinstance(parsed, dict) and parsed.get("event") == event_name:
                        events.append(parsed)
                if len(events) >= min_count:
                    self._stderr_cursor = len(self._stderr_lines)
                    return events
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._stderr_cursor = len(self._stderr_lines)
                    return events
                self._stderr_cond.wait(timeout=remaining)

    def _drain_stdout(self) -> None:
        assert self._proc.stdout is not None
        try:
            for line in self._proc.stdout:
                self._stdout_queue.put(line)
        finally:
            self._stdout_queue.put(None)

    def _send(self, message: dict[str, Any]) -> None:
        assert self._proc.stdin is not None
        self._proc.stdin.write(json.dumps(message) + "\n")
        self._proc.stdin.flush()

    def _read_response(self, expected_id: int) -> dict[str, Any]:
        deadline = time.monotonic() + CALL_TIMEOUT_S
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                line = self._stdout_queue.get(timeout=remaining)
            except queue.Empty:
                break
            if line is None:
                with self._stderr_lock:
                    err = "".join(self._stderr_lines)
                raise ContractFailure(
                    f"stdio server exited early (code={self._proc.poll()}): {err}"
                )
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("id") == expected_id:
                return msg
        raise ContractFailure(f"timed out waiting for stdio response id={expected_id}")

    def _initialize(self) -> None:
        req_id = self._next_id
        self._next_id += 1
        self._send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "contract-runner", "version": "1.0.0"},
                },
            }
        )
        resp = self._read_response(req_id)
        if "error" in resp:
            raise ContractFailure(f"stdio initialize failed: {resp['error']}")
        self._init_result: dict[str, Any] = resp.get("result", {})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def initialize_info(self, *, token: str | None = None) -> dict[str, Any]:
        del token
        return self._init_result

    def list_prompts(self, *, token: str | None = None) -> dict[str, dict[str, Any]]:
        del token
        req_id = self._next_id
        self._next_id += 1
        self._send({"jsonrpc": "2.0", "id": req_id, "method": "prompts/list", "params": {}})
        resp = self._read_response(req_id)
        if "error" in resp:
            raise ContractFailure(f"prompts/list failed: {resp['error']}")
        return {
            p["name"]: p
            for p in resp.get("result", {}).get("prompts", [])
            if "name" in p
        }

    def get_prompt(
        self,
        name: str,
        arguments: dict[str, str] | None = None,
        *,
        token: str | None = None,
    ) -> dict[str, Any]:
        del token
        req_id = self._next_id
        self._next_id += 1
        self._send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "prompts/get",
                "params": {"name": name, "arguments": arguments or {}},
            }
        )
        return self._read_response(req_id)

    def list_tool_details(self) -> dict[str, dict[str, Any]]:
        req_id = self._next_id
        self._next_id += 1
        self._send({"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": {}})
        resp = self._read_response(req_id)
        if "error" in resp:
            raise ContractFailure(f"tools/list failed: {resp['error']}")
        return {
            t["name"]: t
            for t in resp.get("result", {}).get("tools", [])
            if "name" in t
        }

    def list_tools(self) -> list[str]:
        return sorted(self.list_tool_details())

    def call_tool(
        self, name: str, arguments: dict[str, Any], *, token: str | None = None
    ) -> tuple[int, dict[str, Any]]:
        del token
        req_id = self._next_id
        self._next_id += 1
        self._send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        return 200, self._read_response(req_id)

    def close(self) -> None:
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=2)


class _HttpSession:
    """Persistent MCP streamable-http session for one server profile."""

    def __init__(self, cmd: list[str], env: dict[str, str], port: int) -> None:
        self.port = port
        self.base_url = f"http://127.0.0.1:{port}"
        self._proc = subprocess.Popen(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._next_id = 1
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            self._wait_ready()
        except BaseException:
            self.close()
            raise

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + START_TIMEOUT_S
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                err = self._proc.stderr.read() if self._proc.stderr else ""
                raise ContractFailure(
                    f"HTTP server exited early (code={self._proc.returncode}): {err}"
                )
            try:
                status, _ = self.http_request("GET", "/health")
                if status == 200:
                    return
            except OSError:
                time.sleep(0.05)
        raise ContractFailure(f"HTTP server did not become ready on port {self.port}")

    def http_request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, tuple[str, bytes]]:
        req = urllib.request.Request(
            self.base_url + path,
            method=method,
            data=body,
            headers=headers or {},
        )
        try:
            with self._opener.open(req, timeout=CALL_TIMEOUT_S) as resp:
                return resp.status, (
                    resp.headers.get("Content-Type", ""),
                    resp.read(),
                )
        except urllib.error.HTTPError as err:
            return err.code, (
                err.headers.get("Content-Type", "") if err.headers else "",
                err.read(),
            )

    def _post_mcp(
        self, payload: dict[str, Any], *, token: str | None = None
    ) -> tuple[int, dict[str, Any]]:
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        status, (ctype, raw) = self.http_request(
            "POST",
            "/mcp",
            headers=headers,
            body=json.dumps(payload).encode("utf-8"),
        )
        if status >= 400:
            text = raw.decode("utf-8", errors="replace")
            return status, {"error": {"code": status, "message": text}}
        return status, _parse_http_mcp_body(ctype, raw)

    def initialize_info(self, *, token: str | None = None) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        status, resp = self._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "contract-runner", "version": "1.0.0"},
                },
            },
            token=token,
        )
        if status != 200 or "error" in resp:
            raise ContractFailure(f"HTTP initialize failed ({status}): {resp}")
        return resp.get("result", {})

    def list_prompts(self, *, token: str | None = None) -> dict[str, dict[str, Any]]:
        req_id = self._next_id
        self._next_id += 1
        status, resp = self._post_mcp(
            {"jsonrpc": "2.0", "id": req_id, "method": "prompts/list", "params": {}},
            token=token,
        )
        if status != 200 or "error" in resp:
            raise ContractFailure(f"HTTP prompts/list failed ({status}): {resp}")
        return {
            p["name"]: p
            for p in resp.get("result", {}).get("prompts", [])
            if "name" in p
        }

    def get_prompt(
        self,
        name: str,
        arguments: dict[str, str] | None = None,
        *,
        token: str | None = None,
    ) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        status, resp = self._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "prompts/get",
                "params": {"name": name, "arguments": arguments or {}},
            },
            token=token,
        )
        if status != 200:
            raise ContractFailure(f"HTTP prompts/get failed ({status}): {resp}")
        return resp

    def list_tool_details(self, *, token: str | None = None) -> dict[str, dict[str, Any]]:
        req_id = self._next_id
        self._next_id += 1
        status, resp = self._post_mcp(
            {"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": {}},
            token=token,
        )
        if status != 200 or "error" in resp:
            raise ContractFailure(f"HTTP tools/list failed ({status}): {resp}")
        return {
            t["name"]: t
            for t in resp.get("result", {}).get("tools", [])
            if "name" in t
        }

    def list_tools(self, *, token: str | None = None) -> list[str]:
        return sorted(self.list_tool_details(token=token))

    def call_tool(
        self, name: str, arguments: dict[str, Any], *, token: str | None = None
    ) -> tuple[int, dict[str, Any]]:
        req_id = self._next_id
        self._next_id += 1
        return self._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            token=token,
        )

    def close(self) -> None:
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=2)


def _generate_expired_cert(root: Path) -> Path:
    """Generate an expired self-signed X.509 leaf cert using portable openssl ca."""
    cert_path = root / "expired.crt"
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        ca_dir = Path(tmp)
        key_path = ca_dir / "expired.key"
        csr_path = ca_dir / "expired.csr"
        db_path = ca_dir / "index.txt"
        serial_path = ca_dir / "serial"
        newcerts_dir = ca_dir / "newcerts"
        cnf_path = ca_dir / "openssl.cnf"
        db_path.write_text("", encoding="utf-8")
        serial_path.write_text("01\n", encoding="utf-8")
        newcerts_dir.mkdir()
        cnf_path.write_text(
            "[ ca ]\n"
            "default_ca = CA_default\n"
            "[ CA_default ]\n"
            f"dir = {ca_dir}\n"
            f"database = {db_path}\n"
            f"new_certs_dir = {newcerts_dir}\n"
            f"serial = {serial_path}\n"
            "default_md = sha256\n"
            "policy = policy_any\n"
            "unique_subject = no\n"
            "[ policy_any ]\n"
            "commonName = supplied\n",
            encoding="utf-8",
        )
        _run_openssl(
            [
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                str(key_path),
                "-out",
                str(csr_path),
                "-subj",
                "/CN=expired.example.test",
            ]
        )
        _run_openssl(
            [
                "ca",
                "-batch",
                "-selfsign",
                "-notext",
                "-config",
                str(cnf_path),
                "-keyfile",
                str(key_path),
                "-in",
                str(csr_path),
                "-out",
                str(cert_path),
                "-startdate",
                "20200101000000Z",
                "-enddate",
                "20200102000000Z",
            ]
        )
    return cert_path


def _assert_single_pem_cert(path: Path) -> None:
    """Assert ``path`` contains strictly one valid X.509 CERTIFICATE PEM block."""
    if not path.is_file():
        raise ContractFailure(f"expected PEM certificate file {path} to exist")
    raw = path.read_text(encoding="utf-8")
    begins = re.findall(r"-----BEGIN ([A-Z0-9 ]+)-----", raw)
    ends = re.findall(r"-----END ([A-Z0-9 ]+)-----", raw)
    if begins != ["CERTIFICATE"] or ends != ["CERTIFICATE"]:
        raise ContractFailure(
            f"expected exactly one CERTIFICATE PEM block in {path.name}, "
            f"got begins={begins!r} ends={ends!r}"
        )
    remainder = re.sub(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        "",
        raw,
        count=1,
        flags=re.DOTALL,
    )
    if remainder.strip():
        raise ContractFailure(
            f"unexpected content outside CERTIFICATE PEM block in {path.name}"
        )
    _run_openssl(["x509", "-in", str(path), "-noout"])


class ContractRunner:
    """Orchestrates ephemeral PKI, fake servers, MCP profiles, and test execution."""

    def __init__(self, server_cmd: list[str], executor_cmd: list[str]) -> None:
        self.server_cmd = server_cmd
        self.executor_cmd = executor_cmd
        self._tmpdir = tempfile.TemporaryDirectory(prefix="unifi-contract-")
        self.pki: EphemeralPKI = create_ephemeral_pki(Path(self._tmpdir.name))
        self.expired_cert: Path = _generate_expired_cert(self.pki.root)
        self.unifi = FakeUniFiServer(self.pki.controller_cert, self.pki.controller_key)
        self.broker = FakeBrokerServer(
            self.pki.broker_cert, self.pki.broker_key, self.pki.ca_cert
        )
        self._sessions: dict[str, _StdioSession | _HttpSession] = {}

    def __enter__(self) -> Self:
        self.unifi.start()
        self.broker.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        for session in self._sessions.values():
            session.close()
        self._sessions.clear()
        self.broker.stop()
        self.unifi.stop()
        self._tmpdir.cleanup()

    def _base_env(self) -> dict[str, str]:
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("UNIFI_") and k != "NOTIFY_SOCKET"
        }
        env["PYTHONUNBUFFERED"] = "1"
        env["FASTMCP_SHOW_CLI_BANNER"] = "false"
        env["FASTMCP_LOG_LEVEL"] = "ERROR"
        return env

    def _profile_cmd(self, profile: str) -> list[str]:
        if profile == "direct-scoped-stdio":
            return [*self.server_cmd, "--unsafe-direct-writes"]
        if profile == "direct-unscoped-stdio":
            return [
                *self.server_cmd,
                "--unsafe-direct-writes",
                "--unsafe-direct-unscoped",
            ]
        return self.server_cmd

    def _profile_env(self, profile: str) -> tuple[dict[str, str], int | None]:
        env = self._base_env()
        env["UNIFI_NETWORK_URL"] = self.unifi.base_url
        env["UNIFI_NETWORK_API_KEY"] = CONTROLLER_INSPECT_VALUE
        env["UNIFI_NETWORK_PINNED_CERT_FILE"] = str(self.pki.controller_cert)
        if profile == "readonly-stdio":
            env["UNIFI_MCP_TRANSPORT"] = "stdio"
            return env, None
        if profile == "wrong-pin-stdio":
            env["UNIFI_MCP_TRANSPORT"] = "stdio"
            env["UNIFI_NETWORK_PINNED_CERT_FILE"] = str(self.pki.wrong_pin_cert)
            return env, None
        if profile == "direct-scoped-stdio":
            env["UNIFI_MCP_TRANSPORT"] = "stdio"
            env["UNIFI_MCP_UNSAFE_DIRECT_WRITES"] = "I_UNDERSTAND_THE_RISK"
            env["UNIFI_FIREWALL_SCOPE_FILE"] = str(self.pki.scope_file)
            env["UNIFI_NETWORK_WRITE_KEY"] = WRITE_KEY
            return env, None
        if profile == "direct-unscoped-stdio":
            env["UNIFI_MCP_TRANSPORT"] = "stdio"
            env["UNIFI_MCP_UNSAFE_DIRECT_WRITES"] = "I_UNDERSTAND_THE_RISK"
            env["UNIFI_NETWORK_WRITE_KEY"] = WRITE_KEY
            return env, None
        port = _free_port()
        env["UNIFI_MCP_TRANSPORT"] = "streamable-http"
        env["UNIFI_MCP_HOST"] = "127.0.0.1"
        env["UNIFI_MCP_PORT"] = str(port)
        if profile == "readonly-http":
            return env, port
        env["UNIFI_FIREWALL_SCOPE_FILE"] = str(self.pki.scope_file)
        env["UNIFI_BROKER_URL"] = self.broker.base_url
        env["UNIFI_BROKER_CA_FILE"] = str(self.pki.ca_cert)
        env["UNIFI_BROKER_CLIENT_CERT_FILE"] = str(self.pki.client_cert)
        env["UNIFI_BROKER_CLIENT_KEY_FILE"] = str(self.pki.client_key)
        if profile == "approval-bearer-http":
            env["UNIFI_MCP_READ_TOKEN_FILE"] = str(self.pki.read_token_file)
            env["UNIFI_MCP_REQUEST_TOKEN_FILE"] = str(self.pki.request_token_file)
            return env, port
        if profile == "approval-isolated-http":
            env["UNIFI_MCP_ISOLATED_APPROVAL"] = "1"
            return env, port
        raise ContractFailure(f"unknown server profile: {profile}")

    def _get_session(self, profile: str) -> _StdioSession | _HttpSession:
        session = self._sessions.get(profile)
        if session is not None:
            return session
        env, port = self._profile_env(profile)
        cmd = self._profile_cmd(profile)
        if port is None:
            session = _StdioSession(cmd, env)
        else:
            session = _HttpSession(cmd, env, port)
        self._sessions[profile] = session
        return session

    def _token_for(self, profile: str, token_kind: str | None) -> str | None:
        if profile != "approval-bearer-http":
            return None
        kind = token_kind or "request"
        if kind == "request":
            return REQUEST_TOKEN
        if kind == "read":
            return READ_TOKEN
        if kind == "none":
            return None
        raise ContractFailure(f"unknown token kind: {kind}")

    def _run_mcp_tool(self, case: dict[str, Any]) -> None:
        profile = case["profile"]
        self.unifi.reset(
            state_override=case.get("controller_state"),
            faults=case.get("controller_faults"),
        )
        self.broker.reset(faults=case.get("broker_faults"))
        session = self._get_session(profile)
        token = self._token_for(profile, case.get("token"))

        if "expect_startup_stderr_contains" in case:
            if not isinstance(session, _StdioSession):
                raise ContractFailure(
                    "expect_startup_stderr_contains requires a stdio profile"
                )
            needles = case["expect_startup_stderr_contains"]
            startup_err = session.startup_stderr(wait_for=needles)
            for needle in needles:
                if needle not in startup_err:
                    raise ContractFailure(
                        f"expected startup stderr to contain {needle!r}, "
                        f"got {startup_err!r}"
                    )

        if (
            "expect_tools" in case
            or "expect_tool_annotations" in case
            or "expect_tool_titles_non_empty" in case
            or "expect_tool_schemas" in case
            or "expect_instructions_contains" in case
            or "expect_prompts" in case
            or "prompt" in case
        ):
            if (
                "expect_tools" in case
                or "expect_tool_annotations" in case
                or "expect_tool_titles_non_empty" in case
                or "expect_tool_schemas" in case
            ):
                if isinstance(session, _HttpSession):
                    details = session.list_tool_details(token=token)
                else:
                    details = session.list_tool_details()
                if "expect_tools" in case:
                    _check(case["expect_tools"], sorted(details), "$.tools")
                if "expect_tool_annotations" in case:
                    expected = case["expect_tool_annotations"]
                    default_want = expected.get("*")
                    for name, tool in details.items():
                        want = expected.get(name, default_want)
                        if want is not None:
                            _check(
                                want,
                                tool.get("annotations"),
                                f"$.tool_annotations.{name}",
                            )
                    for name in expected:
                        if name != "*" and name not in details:
                            raise ContractFailure(
                                f"$.tool_annotations.{name}: tool not listed"
                            )
                if case.get("expect_tool_titles_non_empty"):
                    for name, tool in details.items():
                        title = tool.get("title")
                        if not isinstance(title, str) or not title.strip():
                            raise ContractFailure(
                                f"$.tools.{name}.title: expected non-empty string, got {title!r}"
                            )
                if "expect_tool_schemas" in case:
                    for name, want_schema in case["expect_tool_schemas"].items():
                        if name not in details:
                            raise ContractFailure(
                                f"$.tool_schemas.{name}: tool not listed"
                            )
                        _check(
                            want_schema,
                            details[name].get("inputSchema"),
                            f"$.tool_schemas.{name}",
                        )
            if "expect_instructions_contains" in case:
                init_info = session.initialize_info(token=token)
                instructions = init_info.get("instructions", "")
                for needle in case["expect_instructions_contains"]:
                    if needle not in instructions:
                        raise ContractFailure(
                            f"expected instructions to contain {needle!r}, got {instructions!r}"
                        )
            if "expect_prompts" in case:
                prompts = session.list_prompts(token=token)
                _check(case["expect_prompts"], sorted(prompts), "$.prompts")
                for pname, pinfo in prompts.items():
                    if not isinstance(pinfo.get("title"), str) or not pinfo["title"].strip():
                        raise ContractFailure(f"$.prompts.{pname}.title: expected non-empty string")
            if "prompt" in case:
                resp = session.get_prompt(
                    case["prompt"],
                    case.get("prompt_args"),
                    token=token,
                )
                if "error" in resp:
                    raise ContractFailure(f"prompts/get failed: {resp['error']}")
                messages = resp.get("result", {}).get("messages", [])
                joined = "\n".join(
                    m.get("content", {}).get("text", "")
                    for m in messages
                    if isinstance(m.get("content"), dict)
                )
                for needle in case.get("expect_prompt_contains", []):
                    if needle not in joined:
                        raise ContractFailure(
                            f"expected prompt {case['prompt']} text to contain {needle!r}, got {joined!r}"
                        )
            return

        if "expect_direct_outcomes" in case:
            if not isinstance(session, _StdioSession):
                raise ContractFailure(
                    "expect_direct_outcomes requires a stdio profile"
                )
            session.drain_stderr_lines()

        http_status, response = session.call_tool(
            case["tool"], case.get("args", {}), token=token
        )
        if "expect_http_status" in case:
            if http_status != case["expect_http_status"]:
                raise ContractFailure(
                    f"expected HTTP {case['expect_http_status']}, got {http_status}: {response}"
                )
            if (
                "broker_submitted_count" in case
                and len(self.broker.submitted) != case["broker_submitted_count"]
            ):
                raise ContractFailure(
                    f"expected {case['broker_submitted_count']} broker submits, "
                    f"got {len(self.broker.submitted)}"
                )
            return

        is_error, data, text = _extract_mcp_payload(response)
        if "error_contains" in case:
            if not is_error:
                raise ContractFailure(
                    f"expected tool error containing {case['error_contains']}, "
                    f"but succeeded with {data!r}"
                )
            for needle in case["error_contains"]:
                if needle not in text:
                    raise ContractFailure(
                        f"expected error text to contain {needle!r}, got {text!r}"
                    )
        else:
            if is_error:
                raise ContractFailure(f"unexpected tool error: {text}")
            if "expect" in case:
                _check(case["expect"], data, "$")

        if (
            "broker_submitted_count" in case
            and len(self.broker.submitted) != case["broker_submitted_count"]
        ):
            raise ContractFailure(
                f"expected {case['broker_submitted_count']} broker submits, "
                f"got {len(self.broker.submitted)}"
            )
        if "expect_broker_submitted" in case:
            if not self.broker.submitted:
                raise ContractFailure("expected a proposal submitted to the broker")
            _check(
                case["expect_broker_submitted"],
                self.broker.submitted[-1],
                "$.broker_submitted",
            )
        if "expect_direct_outcomes" in case:
            assert isinstance(session, _StdioSession)
            spec = case["expect_direct_outcomes"]
            if isinstance(spec, list):
                min_count = len(spec)
            elif isinstance(spec, dict) and isinstance(spec.get("$exact"), list):
                min_count = len(spec["$exact"])
            elif isinstance(spec, dict) and isinstance(spec.get("$length"), int):
                min_count = spec["$length"]
            else:
                min_count = 1
            events = session.wait_for_json_events(
                "unifi.direct.outcome", min_count=min_count, timeout_s=0.5
            )
            _check(spec, events, "$.direct_outcomes")
        if "expect_controller_writes" in case:
            writes = [
                [method, path]
                for method, path, _q, _b in self.unifi.requests
                if method != "GET"
            ]
            _check(case["expect_controller_writes"], writes, "$.controller_writes")

    def _run_http_health(self, case: dict[str, Any]) -> None:
        session = self._get_session(case["profile"])
        if not isinstance(session, _HttpSession):
            raise ContractFailure("http_health requires an HTTP profile")
        status, (_ctype, raw) = session.http_request("GET", "/health")
        if status != 200:
            raise ContractFailure(f"GET /health returned {status}: {raw!r}")
        _check(case["expect"], json.loads(raw.decode("utf-8")), "$.health")
        if "expect_post_status" in case:
            post_status, _ = session.http_request("POST", "/health")
            if post_status != case["expect_post_status"]:
                raise ContractFailure(
                    f"POST /health returned {post_status}, "
                    f"expected {case['expect_post_status']}"
                )

    def _run_executor(self, case: dict[str, Any]) -> None:
        unifi = FakeUniFiServer(self.pki.controller_cert, self.pki.controller_key)
        broker = FakeBrokerServer(
            self.pki.broker_cert, self.pki.broker_key, self.pki.ca_cert
        )
        unifi.start()
        broker.start()
        try:
            unifi.reset(
                state_override=case.get("controller_state"),
                faults=case.get("controller_faults"),
            )
            now = int(time.time())
            claims: dict[str, dict[str, Any]] = {}
            for spec in case.get("claims", []):
                rid = spec["request_id"]
                claims[rid] = self.pki.build_claim(
                    request_id=rid,
                    proposal=spec["proposal"],
                    executor_identity=spec.get(
                        "executor_identity", EXECUTOR_IDENTITY
                    ),
                    issued_at=now + int(spec.get("issued_at_offset", -1)),
                    expires_at=now + int(spec.get("expires_at_offset", 60)),
                    schema=spec.get("schema", "unifi-firewall-approval.v1"),
                    digest_override=spec.get("digest_override"),
                    wrong_key=bool(spec.get("wrong_key", False)),
                    corrupt_signature=bool(spec.get("corrupt_signature", False)),
                )
            recoveries = {
                spec["request_id"]: spec["proposal"]
                for spec in case.get("recoveries", [])
            }
            broker.reset(
                faults=case.get("broker_faults"),
                queue_ready=list(claims.keys()),
                queue_recover=list(recoveries.keys()),
                claims=claims,
                recoveries=recoveries,
            )

            env = self._base_env()
            env["UNIFI_BROKER_EXECUTOR_IDENTITY"] = EXECUTOR_IDENTITY
            env["UNIFI_BROKER_SIGNING_PUBLIC_KEY_FILE"] = str(self.pki.signing_pub_ssh)
            env["UNIFI_FIREWALL_SCOPE_FILE"] = str(self.pki.scope_file)
            env["UNIFI_BROKER_URL"] = broker.base_url
            env["UNIFI_BROKER_CA_FILE"] = str(self.pki.ca_cert)
            env["UNIFI_BROKER_CLIENT_CERT_FILE"] = str(self.pki.client_cert)
            env["UNIFI_BROKER_CLIENT_KEY_FILE"] = str(self.pki.client_key)
            env["UNIFI_NETWORK_URL"] = unifi.base_url
            env["UNIFI_NETWORK_WRITE_KEY"] = WRITE_KEY
            env["UNIFI_NETWORK_PINNED_CERT_FILE"] = str(self.pki.controller_cert)

            proc = subprocess.run(
                self.executor_cmd,
                env=env,
                capture_output=True,
                text=True,
                timeout=PROCESS_TIMEOUT_S,
                check=False,
            )

            expected_rc = case.get("expect_exit_code", 0)
            if proc.returncode != expected_rc:
                raise ContractFailure(
                    f"executor exit={proc.returncode}, expected {expected_rc}; "
                    f"stderr={proc.stderr!r}"
                )
            for needle in case.get("stderr_contains", []):
                if needle not in proc.stderr:
                    raise ContractFailure(
                        f"expected stderr to contain {needle!r}, got {proc.stderr!r}"
                    )
            for forbidden in case.get("stderr_excludes", []):
                if forbidden in proc.stderr:
                    raise ContractFailure(
                        f"stderr leaked forbidden string {forbidden!r}"
                    )

            if "expect_outcomes" in case:
                events: list[dict[str, Any]] = []
                for line in proc.stderr.splitlines():
                    line = line.strip()
                    if not line.startswith("{"):
                        continue
                    parsed = json.loads(line)
                    if parsed.get("event") == "unifi.executor.outcome":
                        events.append(parsed)
                _check(case["expect_outcomes"], events, "$.stderr_outcomes")

            if "expect_executor_errors" in case:
                errors: list[dict[str, Any]] = []
                for line in proc.stderr.splitlines():
                    line = line.strip()
                    if not line.startswith("{"):
                        continue
                    parsed = json.loads(line)
                    if parsed.get("event") == "unifi.executor.error":
                        errors.append(parsed)
                _check(case["expect_executor_errors"], errors, "$.stderr_errors")

            if "expect_reported" in case:
                actual = [
                    {"request_id": rid, "outcome": outcome}
                    for rid, outcome in broker.reported
                ]
                _check(case["expect_reported"], actual, "$.broker_reported")

            if case.get("check_capability_header"):
                cap_paths = [
                    (method, path, headers.get("x-unifi-executor-capabilities"))
                    for method, path, headers, _ in broker.requests
                    if path == "/v1/unifi/work" or path.endswith(("/claim", "/recovery"))
                ]
                if not cap_paths:
                    raise ContractFailure("no capability-bearing broker calls recorded")
                for method, path, cap in cap_paths:
                    if cap != EXECUTOR_CAPABILITIES:
                        raise ContractFailure(
                            f"{method} {path} sent capability header {cap!r}, "
                            f"expected {EXECUTOR_CAPABILITIES!r}"
                        )

            if "expect_controller_writes" in case:
                writes = [
                    [method, path]
                    for method, path, _q, _b in unifi.requests
                    if method != "GET"
                ]
                _check(case["expect_controller_writes"], writes, "$.controller_writes")
        finally:
            broker.stop()
            unifi.stop()

    def _file_map(
        self,
        *,
        case_dir: Path | None = None,
        controller_url: str | None = None,
        broker_url: str | None = None,
    ) -> dict[str, str]:
        mapping = {
            "SCOPE_FILE": str(self.pki.scope_file),
            "EMPTY_FILE": str(self.pki.empty_file),
            "MISSING_FILE": str(self.pki.root / "does-not-exist.key"),
            "READ_TOKEN_FILE": str(self.pki.read_token_file),
            "REQUEST_TOKEN_FILE": str(self.pki.request_token_file),
            "API_KEY_FILE": str(self.pki.inspect_value_file),
            "WRITE_KEY_FILE": str(self.pki.write_key_file),
            "SIGNING_PUB_FILE": str(self.pki.signing_pub_ssh),
            "CONTROLLER_CERT": str(self.pki.controller_cert),
            "EXPIRED_CERT": str(self.expired_cert),
            "CA_CERT": str(self.pki.ca_cert),
            "CLIENT_CERT": str(self.pki.client_cert),
            "CLIENT_KEY": str(self.pki.client_key),
            "API_KEY": CONTROLLER_INSPECT_VALUE,
            "READ_TOKEN": READ_TOKEN,
            "REQUEST_TOKEN": REQUEST_TOKEN,
            "WRITE_KEY": WRITE_KEY,
        }
        if case_dir is not None:
            mapping["CASE_DIR"] = str(case_dir)
        if controller_url is not None:
            mapping["CONTROLLER_URL"] = controller_url
        if broker_url is not None:
            mapping["BROKER_URL"] = broker_url
        return mapping

    def _run_subprocess_step(
        self,
        base_env: dict[str, str],
        target: str | None,
        spec: dict[str, Any],
        file_map: dict[str, str],
        *,
        default_exit_code: int,
    ) -> None:
        env = dict(base_env)
        raw_env = _substitute(spec.get("env", {}), file_map)
        for k, v in raw_env.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = str(v)

        unchanged_paths = [
            Path(p)
            for p in _substitute(spec.get("expect_files_unchanged", []), file_map)
        ]
        snapshots: dict[Path, bytes] = {}
        for path in unchanged_paths:
            if not path.is_file():
                raise ContractFailure(
                    f"expected existing file before step for unchanged check: {path}"
                )
            snapshots[path] = path.read_bytes()

        cmd = self.executor_cmd if target == "executor" else self.server_cmd
        args_cli = _substitute(spec.get("args_cli", []), file_map)
        stdin_kwargs: dict[str, Any] = (
            {"input": ""}
            if spec.get("stdin_pipe")
            else {"stdin": subprocess.DEVNULL}
        )
        proc = subprocess.run(
            [*cmd, *args_cli],
            env=env,
            capture_output=True,
            text=True,
            timeout=PROCESS_TIMEOUT_S,
            check=False,
            **stdin_kwargs,
        )
        expected_rc = spec.get("expect_exit_code", default_exit_code)
        if proc.returncode != expected_rc:
            raise ContractFailure(
                f"expected exit {expected_rc}, got {proc.returncode}; "
                f"stdout={proc.stdout!r}; stderr={proc.stderr!r}"
            )
        for needle in _substitute(spec.get("stdout_contains", []), file_map):
            if needle not in proc.stdout:
                raise ContractFailure(
                    f"expected stdout to contain {needle!r}, got {proc.stdout!r}"
                )
        for needle in _substitute(spec.get("stderr_contains", []), file_map):
            if needle not in proc.stderr:
                raise ContractFailure(
                    f"expected stderr to contain {needle!r}, got {proc.stderr!r}"
                )
        for forbidden in _substitute(spec.get("stderr_excludes", []), file_map):
            if forbidden in proc.stderr:
                raise ContractFailure(
                    f"stderr leaked forbidden string {forbidden!r}"
                )
        if "expect_stdout_json" in spec:
            try:
                parsed = json.loads(proc.stdout)
            except ValueError as exc:
                raise ContractFailure(
                    f"expected pure JSON stdout, got {proc.stdout!r}: {exc}"
                ) from exc
            _check(
                _substitute(spec["expect_stdout_json"], file_map),
                parsed,
                "$.stdout_json",
            )
        if "expect_pem_cert_file" in spec:
            cert_path = Path(_substitute(spec["expect_pem_cert_file"], file_map))
            _assert_single_pem_cert(cert_path)
        for raw_path, want in spec.get("expect_files_json", {}).items():
            file_path = Path(_substitute(raw_path, file_map))
            if not file_path.is_file():
                raise ContractFailure(f"expected JSON file {file_path} to exist")
            try:
                parsed = json.loads(file_path.read_text(encoding="utf-8"))
            except ValueError as exc:
                raise ContractFailure(
                    f"expected valid JSON in {file_path.name}: {exc}"
                ) from exc
            _check(
                _substitute(want, file_map),
                parsed,
                f"$.files[{file_path.name}]",
            )
        for path, before in snapshots.items():
            if not path.is_file():
                raise ContractFailure(f"expected file {path} to remain after step")
            if path.read_bytes() != before:
                raise ContractFailure(
                    f"expected file {path.name} bytes to remain unchanged"
                )

    def _run_startup_refusal(self, case: dict[str, Any]) -> None:
        self._run_subprocess_step(
            self._base_env(),
            case.get("target"),
            case,
            self._file_map(),
            default_exit_code=2,
        )

    def _run_cli(self, case: dict[str, Any]) -> None:
        unifi: FakeUniFiServer | None = None
        broker: FakeBrokerServer | None = None
        try:
            if case.get("use_unifi"):
                unifi = FakeUniFiServer(
                    self.pki.controller_cert, self.pki.controller_key
                )
                unifi.start()
                unifi.reset(
                    state_override=case.get("controller_state"),
                    faults=case.get("controller_faults"),
                )
            if case.get("use_broker"):
                broker = FakeBrokerServer(
                    self.pki.broker_cert, self.pki.broker_key, self.pki.ca_cert
                )
                broker.start()
                broker.reset(faults=case.get("broker_faults"))

            with tempfile.TemporaryDirectory(dir=self.pki.root) as case_tmp:
                file_map = self._file_map(
                    case_dir=Path(case_tmp),
                    controller_url=unifi.base_url if unifi is not None else None,
                    broker_url=broker.base_url if broker is not None else None,
                )
                base_env = self._base_env()
                if "steps" in case:
                    shared_env = _substitute(case.get("env", {}), file_map)
                    for k, v in shared_env.items():
                        if v is None:
                            base_env.pop(k, None)
                        else:
                            base_env[k] = str(v)
                    for step in case["steps"]:
                        self._run_subprocess_step(
                            base_env,
                            step.get("target", case.get("target")),
                            step,
                            file_map,
                            default_exit_code=0,
                        )
                else:
                    self._run_subprocess_step(
                        base_env,
                        case.get("target"),
                        case,
                        file_map,
                        default_exit_code=0,
                    )
        finally:
            if broker is not None:
                broker.stop()
            if unifi is not None:
                unifi.stop()

    def _prestart_profiles(self, profiles: list[str]) -> None:
        missing = [p for p in dict.fromkeys(profiles) if p not in self._sessions]
        if not missing:
            return

        def _start_one(profile: str) -> tuple[str, _StdioSession | _HttpSession]:
            env, port = self._profile_env(profile)
            cmd = self._profile_cmd(profile)
            if port is None:
                return profile, _StdioSession(cmd, env)
            return profile, _HttpSession(cmd, env, port)

        started: dict[str, _StdioSession | _HttpSession] = {}
        first_error: Exception | None = None
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(missing)) as pool:
            futures = [pool.submit(_start_one, profile) for profile in missing]
            for future in concurrent.futures.as_completed(futures):
                try:
                    profile, session = future.result()
                    started[profile] = session
                except _CASE_ERRORS as exc:
                    if first_error is None:
                        first_error = exc
        if first_error is not None:
            for session in started.values():
                session.close()
            raise first_error
        self._sessions.update(started)

    def run_cases(self, cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
        indexed_results: dict[int, dict[str, Any]] = {}
        mcp_cases: list[tuple[int, dict[str, Any]]] = []
        isolated_cases: list[tuple[int, dict[str, Any]]] = []
        for idx, case in enumerate(cases):
            if case["kind"] in ("startup_refusal", "executor", "cli"):
                isolated_cases.append((idx, case))
            else:
                mcp_cases.append((idx, case))

        def _exec_isolated(
            item: tuple[int, dict[str, Any]],
        ) -> tuple[int, dict[str, Any]]:
            idx, case = item
            t0 = time.monotonic()
            try:
                if case["kind"] == "executor":
                    self._run_executor(case)
                elif case["kind"] == "startup_refusal":
                    self._run_startup_refusal(case)
                elif case["kind"] == "cli":
                    self._run_cli(case)
                else:
                    raise ContractFailure(f"unknown case kind: {case['kind']}")
                return idx, {
                    "id": case["id"],
                    "status": "PASS",
                    "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                }
            except _CASE_ERRORS as exc:
                return idx, {
                    "id": case["id"],
                    "status": "FAIL",
                    "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                    "error": str(exc),
                }

        workers = min(24, max(4, os.cpu_count() or 4))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            isolated_futures = [
                pool.submit(_exec_isolated, item) for item in isolated_cases
            ]

            needed_profiles = [
                c["profile"] for _, c in mcp_cases if "profile" in c
            ]
            self._prestart_profiles(needed_profiles)

            for idx, case in sorted(
                mcp_cases, key=lambda item: item[1].get("profile", "")
            ):
                t0 = time.monotonic()
                try:
                    if case["kind"] == "mcp_tool":
                        self._run_mcp_tool(case)
                    elif case["kind"] == "http_health":
                        self._run_http_health(case)
                    else:
                        raise ContractFailure(f"unknown case kind: {case['kind']}")
                    indexed_results[idx] = {
                        "id": case["id"],
                        "status": "PASS",
                        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                    }
                except _CASE_ERRORS as exc:
                    indexed_results[idx] = {
                        "id": case["id"],
                        "status": "FAIL",
                        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                        "error": str(exc),
                    }

            for session in self._sessions.values():
                session.close()
            self._sessions.clear()

            for future in concurrent.futures.as_completed(isolated_futures):
                idx, res = future.result()
                indexed_results[idx] = res

        return [indexed_results[i] for i in range(len(cases))]


def load_cases(pattern: str | None = None) -> list[dict[str, Any]]:
    """Load and template-substitute all JSON cases under ``tests/contract/cases``."""
    compiled = re.compile(pattern) if pattern else None
    loaded: list[dict[str, Any]] = []
    for path in sorted(CASES_DIR.glob("*.json")):
        payload = json.loads(path.read_text(encoding="utf-8"))
        for raw in payload.get("cases", []):
            case = _substitute(raw)
            if compiled and not compiled.search(case["id"]):
                continue
            loaded.append(case)
    return loaded


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="runner.py",
        description="Run language-neutral contract tests against unifi-agent-mcp.",
    )
    parser.add_argument(
        "--server-cmd",
        help="Command to launch unifi-agent-mcp (env: UNIFI_CONTRACT_SERVER_CMD)",
    )
    parser.add_argument(
        "--executor-cmd",
        help="Command to launch unifi-firewall-executor (env: UNIFI_CONTRACT_EXECUTOR_CMD)",
    )
    parser.add_argument("--only", help="Regex filter matched against case IDs")
    parser.add_argument("--list", action="store_true", help="List cases and exit")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)

    cases = load_cases(args.only)
    if args.list:
        for case in cases:
            print(f"{case['id']} ({case['kind']})")
        return 0
    if not cases:
        print("no contract cases matched", file=sys.stderr)
        return 2

    server_cmd = _resolve_cmd(
        args.server_cmd,
        "UNIFI_CONTRACT_SERVER_CMD",
        "unifi-agent-mcp",
    )
    executor_cmd = _resolve_cmd(
        args.executor_cmd,
        "UNIFI_CONTRACT_EXECUTOR_CMD",
        "unifi-firewall-executor",
    )

    started = time.monotonic()
    with ContractRunner(server_cmd, executor_cmd) as runner:
        results = runner.run_cases(cases)
    elapsed = time.monotonic() - started
    passed = sum(1 for r in results if r["status"] == "PASS")
    failed = len(results) - passed

    if args.json:
        print(
            json.dumps(
                {
                    "passed": passed,
                    "failed": failed,
                    "total": len(results),
                    "elapsed_s": round(elapsed, 3),
                    "results": results,
                },
                indent=2,
            )
        )
    else:
        for res in results:
            suffix = f" - {res['error']}" if res["status"] == "FAIL" else ""
            print(
                f"{res['status']} {res['id']} ({res['elapsed_ms']:.0f}ms){suffix}"
            )
        print(
            f"\nContract suite: {passed}/{len(results)} passed, "
            f"{failed} failed in {elapsed:.2f}s"
        )
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
