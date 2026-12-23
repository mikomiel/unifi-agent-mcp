"""Pytest bridge for the language-neutral contract suite."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

CONTRACT_DIR = Path(__file__).resolve().parent
if str(CONTRACT_DIR) not in sys.path:
    sys.path.insert(0, str(CONTRACT_DIR))

import runner


def test_contract_cases_are_unique_and_well_formed() -> None:
    cases = runner.load_cases()
    assert len(cases) >= 40
    ids = [case["id"] for case in cases]
    assert len(ids) == len(set(ids))
    allowed_kinds = {"mcp_tool", "http_health", "executor", "startup_refusal"}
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


def test_contract_suite_passes_against_python_v051() -> None:
    server_cmd = runner._resolve_cmd(
        None,
        "UNIFI_CONTRACT_SERVER_CMD",
        "unifi-agent-mcp",
        "unifi_agent_mcp.server",
    )
    executor_cmd = runner._resolve_cmd(
        None,
        "UNIFI_CONTRACT_EXECUTOR_CMD",
        "unifi-firewall-executor",
        "unifi_agent_mcp.executor",
    )
    cases = runner.load_cases()
    with runner.ContractRunner(server_cmd, executor_cmd) as suite:
        results = suite.run_cases(cases)
    failures = [r for r in results if r["status"] != "PASS"]
    assert not failures, json.dumps(failures, indent=2)
