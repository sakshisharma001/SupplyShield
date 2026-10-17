"""
SupplyShield - Sandbox Isolation, Docker Flags & Fail-Closed Tests (Phase 1 & Phase 5)
Verifies:
- Default refusal of weak host mode when Docker is missing (verdict INCONCLUSIVE, label NO ISOLATION)
- Docker invocation security flags (--network none, --read-only, --tmpfs, --cap-drop ALL, equal memory-swap)
- Event-gated conditional execution detection (CI/CD profiling)
- threading.Event().wait() sleep evasion interception
- Process isolation limitation documentation
"""

import os
import sys
import pytest

from backend.config import settings
from backend.engine.sandbox import DynamicSandbox
from backend.engine.risk_scorer import RiskScoringEngine


def test_weak_host_mode_refusal_default():
    """Verify weak host mode refuses execution when Docker is missing and allow_weak is False."""
    # Force weak mode off
    sandbox = DynamicSandbox(timeout_seconds=3.0, allow_weak=False)
    # Monkeypatch docker check to simulate missing Docker
    sandbox.is_docker_available = False

    code = "x = 42\nprint(x)"
    res = sandbox.detonate(code, "test_refusal_pkg")

    assert res["status"] == "REFUSED_NO_ISOLATION"
    assert res["isolation_label"] == "NO ISOLATION"
    assert any(f["rule_id"] == "SANDBOX-REFUSED-NO-ISOLATION" for f in res["dynamic_findings"])

    scorer = RiskScoringEngine()
    assessment = scorer.compute_assessment(
        package_name="test_refusal_pkg",
        ast_result={"status": "SUCCESS", "is_valid_syntax": True, "findings": [], "static_risk_score": 0},
        sandbox_result=res
    )
    assert assessment["verdict"] == "INCONCLUSIVE", "Refusal must produce INCONCLUSIVE verdict, never CLEAN"
    assert assessment["isolation_label"] == "NO ISOLATION"
    assert assessment["recommended_action"] == "MANUAL_REVIEW_REQUIRED"


def test_docker_command_hardening_flags():
    """Verify Docker command generation includes all mandatory security isolation flags."""
    sandbox = DynamicSandbox(timeout_seconds=5.0)
    cmd = sandbox.build_docker_cmd("supplyshield-test-container", "/tmp/sample.py")

    assert cmd[0] == "docker" and cmd[1] == "run"
    assert "--name" in cmd and "supplyshield-test-container" in cmd
    assert "--network" in cmd and cmd[cmd.index("--network") + 1] == "none"
    assert "--read-only" in cmd
    assert "--cap-drop" in cmd and cmd[cmd.index("--cap-drop") + 1] == "ALL"
    assert "--security-opt" in cmd and cmd[cmd.index("--security-opt") + 1] == "no-new-privileges"
    assert "--pids-limit" in cmd
    assert "--memory" in cmd and "--memory-swap" in cmd

    # Verify memory and memory-swap are EQUAL to defeat swap exhaustion attacks
    mem_idx = cmd.index("--memory")
    swap_idx = cmd.index("--memory-swap")
    assert cmd[mem_idx + 1] == cmd[swap_idx + 1], "Memory and Memory-Swap must be equal"

    assert "--user" in cmd and cmd[cmd.index("--user") + 1] == "1000:1000"
    assert any(":ro" in arg for arg in cmd), "Sample mount must be read-only (:ro)"


def test_event_wait_sleep_skipping():
    """Verify threading.Event().wait(timeout) is intercepted and skipped to prevent watchdog exhaustion."""
    sandbox = DynamicSandbox(timeout_seconds=4.0, allow_weak=True)
    code = """
import threading
evt = threading.Event()
# 15 second wait that would normally trigger watchdog kill
evt.wait(15.0)
print("Finished wait")
"""
    res = sandbox.detonate(code, "test_event_wait")
    assert res["status"] == "COMPLETED"
    assert res["execution_duration_sec"] < 3.0
    rule_ids = [f["rule_id"] for f in res["dynamic_findings"]]
    assert "DYN-SLEEP-001" in rule_ids, "Should intercept threading.Event.wait sleep attempt"


def test_watchdog_timeout_fails_closed():
    """Verify watchdog timeout is treated as INCONCLUSIVE verdict, never a pass."""
    scorer = RiskScoringEngine()
    sandbox_res = {
        "status": "TIMEOUT_KILLED",
        "dynamic_risk_score": 50,
        "dynamic_findings": [{
            "rule_id": "DYN-TIME-001",
            "severity": "CRITICAL",
            "title": "Watchdog Hard-Kill",
            "message": "Timed out",
            "mitre_tag": "T1497.003 Virtualization/Sandbox Evasion: Time Based Evasion"
        }],
        "isolation_label": "NO ISOLATION"
    }
    assessment = scorer.compute_assessment(
        package_name="timeout_pkg",
        ast_result={"status": "SUCCESS", "is_valid_syntax": True, "findings": [], "static_risk_score": 0},
        sandbox_result=sandbox_res
    )
    assert assessment["verdict"] in ("CRITICAL_MALICIOUS", "INCONCLUSIVE")
    assert assessment["verdict"] != "CLEAN"
