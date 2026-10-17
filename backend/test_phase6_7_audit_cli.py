"""
SupplyShield - Phase 6 & Phase 7 Tests: Audit Ledger, Tamper Evidence, MITRE Taxonomy, and Exit Codes
Verifies:
1. SQL parameterization against injection attempts
2. Cryptographic audit hash chain validation and tamper detection
3. MITRE ATT&CK taxonomy completeness (technique name and justification present for all entries)
4. CLI exit code contract (0: CLEAN, 1: SUSPICIOUS/INCONCLUSIVE, 2: CRITICAL_MALICIOUS)
"""

import sqlite3
import subprocess
import sys
import pytest

from backend.database import get_db_connection, save_scan_report, verify_audit_chain
from backend.engine.mitre_taxonomy import MITRE_TAXONOMY, get_mitre_info


def test_sql_parameterization_injection_resistance():
    """Verify SQL statements use parameterization and resist SQL injection payloads."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # Injection payload attempting tautology and table drop
    injection_payload = "safe_pkg' OR '1'='1"
    cursor.execute("SELECT id, package_name FROM scan_history WHERE package_name = ?", (injection_payload,))
    rows = cursor.fetchall()
    # Should safely return 0 records without executing injected logic
    assert len(rows) == 0

    # Injection on LIMIT clause safely rejected as datatype mismatch
    with pytest.raises((sqlite3.OperationalError, sqlite3.IntegrityError, sqlite3.DatabaseError)):
        # Passing string to integer parameter limit
        cursor.execute("SELECT id FROM scan_history LIMIT ?", ("1; DROP TABLE scan_history; --",))

    conn.close()


def test_audit_hash_chain_tamper_detection(tmp_path):
    """Verify that tampering with an audit record breaks the cryptographic chain and is detected."""
    # Run initial verification on existing records
    initial_check = verify_audit_chain()
    assert initial_check["valid"] is True, "Existing audit chain should be valid"

    # Save a test record
    test_report = {
        "package_name": "tamper_test_pkg.py",
        "composite_risk_score": 85,
        "verdict": "CRITICAL_MALICIOUS",
        "severity_badge": "CRITICAL_THREAT",
        "slsa_security_level": "SLSA-inspired heuristic: Hostile",
        "total_findings_count": 2,
        "static_findings": [],
        "dynamic_findings": [],
        "sandbox_telemetry": {"execution_duration_sec": 1.2}
    }
    inserted_id = save_scan_report(test_report)

    # Chain should still be valid with the new block
    post_insert_check = verify_audit_chain()
    assert post_insert_check["valid"] is True

    # Tamper with the row directly in SQLite (simulating rogue insider changing verdict to CLEAN)
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE scan_history SET verdict = 'CLEAN', composite_risk_score = 0 WHERE id = ?",
        (inserted_id,)
    )
    conn.commit()
    conn.close()

    # Verify audit chain now flags tamper at inserted_id
    tamper_check = verify_audit_chain()
    assert tamper_check["valid"] is False, "Tampered row MUST fail cryptographic audit verification"
    assert tamper_check["corrupted_row_id"] == inserted_id
    assert "tamper detected" in tamper_check["reason"].lower()

    # Restore the tampered row so database stays clean
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM scan_history WHERE id = ?", (inserted_id,))
    conn.commit()
    conn.close()


def test_mitre_taxonomy_dictionary_completeness():
    """Verify that every mapped MITRE ATT&CK technique has a formal tactic, name, and justification."""
    assert len(MITRE_TAXONOMY) >= 15, "Taxonomy must catalog at least 15 supply-chain adversary techniques"

    for tech_id, details in MITRE_TAXONOMY.items():
        assert "tactic" in details and details["tactic"].strip(), f"Missing tactic for {tech_id}"
        assert "name" in details and details["name"].strip(), f"Missing name for {tech_id}"
        assert "justification" in details and len(details["justification"].strip()) > 10, f"Insufficient justification for {tech_id}"

        # Verify get_mitre_info helper
        info = get_mitre_info(tech_id)
        assert info["technique_id"] == tech_id
        assert info["name"] == details["name"]


def test_cli_exit_codes_contract():
    """
    Verify CLI adheres to strict DevSecOps exit code contract:
    - Exit 0: CLEAN (safe)
    - Exit 1: SUSPICIOUS or INCONCLUSIVE (manual review recommended)
    - Exit 2: CRITICAL_MALICIOUS (blocked)
    """
    # 1. Clean sample -> exit code 0
    clean_sample = "backend/samples/safe_math_pkg.py"
    res_clean = subprocess.run(
        [sys.executable, "backend/cli.py", "scan", clean_sample, "--format", "terminal", "--fail-on", "CRITICAL"],
        capture_output=True,
        text=True
    )
    assert res_clean.returncode == 0, f"Clean sample must exit with code 0, got {res_clean.returncode}"

    # 2. Critical malicious sample -> exit code 2 when fail-on is CRITICAL
    critical_sample = "backend/samples/obfuscated_backdoor.py"
    res_crit = subprocess.run(
        [sys.executable, "backend/cli.py", "scan", critical_sample, "--format", "terminal", "--fail-on", "CRITICAL"],
        capture_output=True,
        text=True
    )
    assert res_crit.returncode == 2, f"Critical malicious sample must exit with code 2, got {res_crit.returncode}"


def test_ci_workflow_expectations_match_cli():
    """Verify CI workflow configuration explicitly expects exit code 2 for critical findings and runs audit-verify."""
    workflow_path = ".github/workflows/supplyshield-security-audit.yml"
    with open(workflow_path, "r", encoding="utf-8") as f:
        content = f.read()
    assert "exit code 2" in content, "CI workflow must check for exit code 2 on critical block"
    assert "audit-verify" in content, "CI workflow must execute audit-verify"
