"""Tests for synthetic evaluation precision/recall math and mocked Gemini explanations."""

import json
import os
import sys
from unittest.mock import patch

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from eval.run_eval import compute_metrics
from backend.engine.report_generator import generate_html_report, generate_json_report
from backend.services.ai_explain import explain_finding


def test_precision_recall_calculation():
    """Verify TP, FP, FN, TN, precision, and recall computation on mixed records."""
    sample_rows = [
        {"actual": "suspicious", "predicted": "suspicious"},  # TP
        {"actual": "suspicious", "predicted": "suspicious"},  # TP
        {"actual": "suspicious", "predicted": "suspicious"},  # TP
        {"actual": "suspicious", "predicted": "benign"},      # FN
        {"actual": "benign", "predicted": "suspicious"},      # FP
        {"actual": "benign", "predicted": "benign"},          # TN
    ]
    metrics = compute_metrics(sample_rows)
    assert metrics["tp"] == 3
    assert metrics["fn"] == 1
    assert metrics["fp"] == 1
    assert metrics["tn"] == 1
    assert metrics["precision"] == 0.75
    assert metrics["recall"] == 0.75


def test_explain_finding_off_by_default(monkeypatch):
    """When GEMINI_API_KEY is unset, explain_finding returns None without network calls."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    assert explain_finding("os.system('id')") is None


def test_explain_finding_mocked_and_report_line(monkeypatch):
    """Mock Gemini HTTP call: checks <=500 char snippet limit and report 'AI explanation' line."""
    monkeypatch.setenv("GEMINI_API_KEY", "dummy-ci-key")
    captured_payload = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps({
                "candidates": [{
                    "content": {
                        "parts": [{
                            "text": (
                                "This snippet runs an OS shell command directly during install. "
                                "Packages usually should not execute arbitrary shell commands."
                            )
                        }]
                    }
                }]
            }).encode("utf-8")

    def fake_urlopen(req, timeout=5):
        captured_payload["body"] = json.loads(req.data.decode("utf-8"))
        return FakeResponse()

    long_snippet = "os.system('echo hi') # " + ("x" * 700)
    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        explanation = explain_finding(long_snippet)

        assert explanation is not None
        assert "shell command" in explanation
        sent_text = captured_payload["body"]["contents"][0]["parts"][0]["text"]
        # Ensure we sent only the truncated <=500 char snippet, not the full 700+ char string
        assert "x" * 501 not in sent_text

        scan_record = {
            "scan_id": 77,
            "package_name": "demo_pkg.py",
            "composite_risk_score": 40,
            "verdict": "SUSPICIOUS",
            "slsa_security_level": "SLSA-Level-1",
            "findings": [{
                "rule_id": "SEC-SYS-002",
                "severity": "HIGH",
                "message": "Shell execution detected",
                "snippet": "os.system('echo hi')",
                "mitre_tag": "T1059",
            }],
        }
        json_rep = generate_json_report(scan_record)
        assert "ai_explanation" in json_rep["findings"][0]

        html_rep = generate_html_report(scan_record)
        assert "AI explanation:" in html_rep
        assert "Packages usually should not execute arbitrary shell commands." in html_rep


def test_explain_finding_handles_api_failure(monkeypatch):
    """Network or API failure returns None cleanly without breaking reports."""
    monkeypatch.setenv("GEMINI_API_KEY", "dummy-ci-key")
    with patch("urllib.request.urlopen", side_effect=OSError("network down")):
        assert explain_finding("exec(data)") is None
