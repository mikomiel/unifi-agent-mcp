"""Pytest bridge for the language-neutral contract suite."""

from __future__ import annotations

import json
import ssl
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from . import fakes, fixtures, runner

CONTRACT_DIR = Path(__file__).resolve().parent


def test_contract_cases_are_unique_and_well_formed() -> None:
    cases = runner.load_cases()
    assert len(cases) >= 40
    ids = [case["id"] for case in cases]
    assert len(ids) == len(set(ids))
    allowed_kinds = {"mcp_tool", "http_health", "executor", "startup_refusal", "cli"}
    for case in cases:
        assert case["kind"] in allowed_kinds


def test_structural_matchers() -> None:
    runner._check({"a": 1, "b": {"$any": True}}, {"a": 1, "b": "ok", "c": 2})
    runner._check({"$absent_keys_recursive": ["secret"]}, {"a": [{"b": 1}]})
    runner._check({"items": {"$length": 2}}, {"items": [1, 2]})
    runner._check({"msg": {"$contains": ["ONE", "TWO"]}}, {"msg": "ONE and TWO"})
    runner._check({"missing": {"$absent": True}}, {"present": 1})
    with pytest.raises(runner.ContractFailure):
        runner._check({"$absent_keys_recursive": ["secret"]}, {"a": {"secret": "leak"}})
    with pytest.raises(runner.ContractFailure):
        runner._check({"$exact": {"a": 1}}, {"a": 1, "b": 2})


def test_contract_json_files_contain_no_private_key_markers() -> None:
    for path in sorted((CONTRACT_DIR / "cases").glob("*.json")):
        raw = path.read_text(encoding="utf-8")
        json.loads(raw)
        assert "PRIVATE KEY" not in raw


def test_fake_broker_gates_policy_batch_capability() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        pki = fixtures.create_ephemeral_pki(Path(tmp))
        broker = fakes.FakeBrokerServer(pki.broker_cert, pki.broker_key, pki.ca_cert)
        proposal = {"operation": "policy_batch"}
        broker.reset(
            queue_ready=[fixtures.REQUEST_1_ID],
            queue_recover=[fixtures.REQUEST_2_ID],
            claims={fixtures.REQUEST_1_ID: {"proposal": proposal}},
            recoveries={fixtures.REQUEST_2_ID: proposal},
        )
        ctx = ssl.create_default_context(cafile=str(pki.ca_cert))
        ctx.load_cert_chain(str(pki.client_cert), str(pki.client_key))
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ctx),
        )
        broker.start()
        try:
            def _fetch(method: str, path: str, caps: str) -> tuple[int, dict[str, object]]:
                req = urllib.request.Request(
                    broker.base_url + path,
                    method=method,
                    headers={"X-UniFi-Executor-Capabilities": caps},
                )
                try:
                    with opener.open(req, timeout=5) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as err:
                    return err.code, {}

            status, work_old = _fetch("GET", "/v1/unifi/work", "policy,reorder,traffic_list")
            assert status == 200
            assert work_old == {"request_ids": [], "recover_ids": []}
            status, _ = _fetch("POST", f"/v1/unifi/requests/{fixtures.REQUEST_1_ID}/claim", "policy,reorder,traffic_list")
            assert status == 409
            status, _ = _fetch("GET", f"/v1/unifi/requests/{fixtures.REQUEST_2_ID}/recovery", "policy,reorder,traffic_list")
            assert status == 409

            status, work_new = _fetch("GET", "/v1/unifi/work", runner.EXECUTOR_CAPABILITIES)
            assert status == 200
            assert work_new == {
                "request_ids": [fixtures.REQUEST_1_ID],
                "recover_ids": [fixtures.REQUEST_2_ID],
            }
            status, _ = _fetch("POST", f"/v1/unifi/requests/{fixtures.REQUEST_1_ID}/claim", runner.EXECUTOR_CAPABILITIES)
            assert status == 200
            status, _ = _fetch("GET", f"/v1/unifi/requests/{fixtures.REQUEST_2_ID}/recovery", runner.EXECUTOR_CAPABILITIES)
            assert status == 200
        finally:
            broker.stop()
