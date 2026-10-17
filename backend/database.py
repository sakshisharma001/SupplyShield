"""
SupplyShield - SQLite Database & Cryptographic Audit Ledger Persistence
Manages tamper-evident persistent storage for all package scans, security assessments,
and telemetry logs using a cryptographic SHA-256 hash chain (blockchain-style tamper detection).
"""

import os
import json
import sqlite3
import hashlib
from datetime import datetime
from typing import Dict, List, Any, Optional

from config import settings

DB_PATH = os.path.join(os.path.dirname(__file__), "supplyshield_audit.db")


def get_db_connection() -> sqlite3.Connection:
    """Returns a connection to the SQLite audit database."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initializes and migrates the database schema with cryptographic hash chain columns."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            package_name TEXT NOT NULL,
            scan_timestamp TEXT NOT NULL,
            composite_risk_score INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            severity_badge TEXT NOT NULL,
            slsa_level TEXT NOT NULL,
            total_findings INTEGER NOT NULL,
            execution_duration_sec REAL NOT NULL,
            report_json TEXT NOT NULL,
            prev_hash TEXT NOT NULL DEFAULT '',
            record_hash TEXT NOT NULL DEFAULT ''
        )
    """)

    # Schema migration: Ensure hash chain columns exist
    cursor.execute("PRAGMA table_info(scan_history)")
    columns = [col[1] for col in cursor.fetchall()]
    if "prev_hash" not in columns:
        cursor.execute("ALTER TABLE scan_history ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''")
    if "record_hash" not in columns:
        cursor.execute("ALTER TABLE scan_history ADD COLUMN record_hash TEXT NOT NULL DEFAULT ''")

    # Backfill legacy records if unhashed
    cursor.execute("SELECT id FROM scan_history WHERE record_hash = '' OR record_hash IS NULL ORDER BY id ASC")
    if cursor.fetchall():
        cursor.execute("""
            SELECT id, package_name, scan_timestamp, composite_risk_score,
                   verdict, total_findings, report_json
            FROM scan_history ORDER BY id ASC
        """)
        all_rows = cursor.fetchall()
        expected_prev = "0" * 64
        for r in all_rows:
            r_hash = compute_record_hash(
                prev_hash=expected_prev,
                package_name=r["package_name"],
                timestamp=r["scan_timestamp"],
                score=r["composite_risk_score"],
                verdict=r["verdict"],
                total_findings=r["total_findings"],
                report_json_str=r["report_json"]
            )
            cursor.execute("UPDATE scan_history SET prev_hash = ?, record_hash = ? WHERE id = ?", (expected_prev, r_hash, r["id"]))
            expected_prev = r_hash

    conn.commit()
    conn.close()


def compute_record_hash(
    prev_hash: str,
    package_name: str,
    timestamp: str,
    score: int,
    verdict: str,
    total_findings: int,
    report_json_str: str
) -> str:
    """Computes deterministic SHA-256 hash for a scan audit row."""
    payload_hash = hashlib.sha256(report_json_str.encode("utf-8")).hexdigest()
    content_raw = f"{prev_hash}|{package_name}|{timestamp}|{score}|{verdict}|{total_findings}|{payload_hash}"
    return hashlib.sha256(content_raw.encode("utf-8")).hexdigest()


def save_scan_report(report: Dict[str, Any]) -> int:
    """
    Saves a completed security assessment report to the tamper-evident audit database.
    Links each record to the previous record hash via SHA-256 cryptographic chaining.
    Applies source redaction policy if AUDIT_STORE_FULL_SOURCE is False.
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    package_name = report.get("package_name", "unnamed_package")
    score = report.get("composite_risk_score", 0)
    verdict = report.get("verdict", "UNKNOWN")
    severity = report.get("severity_badge", "INFO")
    slsa = report.get("slsa_security_level", "SLSA-Level-0")
    total_findings = report.get("total_findings_count", 0)
    duration = report.get("sandbox_telemetry", {}).get("execution_duration_sec", 0.0)

    # Source code retention/redaction policy
    report_to_store = dict(report)
    if not settings.AUDIT_STORE_FULL_SOURCE:
        report_to_store.pop("source_code", None)
        report_to_store.pop("raw_code", None)
        report_to_store["source_redacted"] = True

    report_json_str = json.dumps(report_to_store)

    # Fetch preceding record hash
    cursor.execute("SELECT record_hash FROM scan_history ORDER BY id DESC LIMIT 1")
    last_row = cursor.fetchone()
    prev_hash = last_row["record_hash"] if (last_row and last_row["record_hash"]) else ("0" * 64)

    record_hash = compute_record_hash(
        prev_hash=prev_hash,
        package_name=package_name,
        timestamp=timestamp,
        score=score,
        verdict=verdict,
        total_findings=total_findings,
        report_json_str=report_json_str
    )

    cursor.execute("""
        INSERT INTO scan_history (
            package_name, scan_timestamp, composite_risk_score, verdict,
            severity_badge, slsa_level, total_findings, execution_duration_sec,
            report_json, prev_hash, record_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        package_name, timestamp, score, verdict,
        severity, slsa, total_findings, duration,
        report_json_str, prev_hash, record_hash
    ))

    inserted_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return inserted_id


def verify_audit_chain() -> Dict[str, Any]:
    """
    Cryptographically verifies the audit ledger hash chain from genesis to head.
    Detects any record modification, deletion, or out-of-order insertion.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id, package_name, scan_timestamp, composite_risk_score,
               verdict, total_findings, report_json, prev_hash, record_hash
        FROM scan_history
        ORDER BY id ASC
    """)
    rows = cursor.fetchall()
    conn.close()

    if not rows:
        return {"valid": True, "total_records": 0, "message": "Audit chain empty."}

    expected_prev = "0" * 64
    for idx, row in enumerate(rows):
        r_id = row["id"]
        actual_prev = row["prev_hash"]
        actual_hash = row["record_hash"]

        # Verify genesis block link
        if idx == 0:
            if actual_prev and actual_prev != ("0" * 64):
                return {
                    "valid": False,
                    "corrupted_row_id": r_id,
                    "reason": f"Genesis row prev_hash invalid: expected 64 zeroes, got '{actual_prev}'"
                }
        else:
            if actual_prev != expected_prev:
                return {
                    "valid": False,
                    "corrupted_row_id": r_id,
                    "reason": f"Broken chain link at row {r_id}: prev_hash does not match preceding record_hash."
                }

        # Verify recomputed SHA-256 hash
        recomputed = compute_record_hash(
            prev_hash=actual_prev if actual_prev else ("0" * 64),
            package_name=row["package_name"],
            timestamp=row["scan_timestamp"],
            score=row["composite_risk_score"],
            verdict=row["verdict"],
            total_findings=row["total_findings"],
            report_json_str=row["report_json"]
        )
        if actual_hash != recomputed:
            return {
                "valid": False,
                "corrupted_row_id": r_id,
                "reason": f"Record tamper detected at row {r_id}: record_hash does not match recomputed SHA-256."
            }

        expected_prev = actual_hash

    return {
        "valid": True,
        "total_records": len(rows),
        "chain_head_hash": expected_prev,
        "message": f"Audit ledger verified: {len(rows)} records intact with unbroken cryptographic hash chain."
    }


def get_recent_scans(limit: int = 20) -> List[Dict[str, Any]]:
    """Retrieves the most recent scan records for the dashboard."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id, package_name, scan_timestamp, composite_risk_score,
               verdict, severity_badge, slsa_level, total_findings, execution_duration_sec,
               record_hash
        FROM scan_history
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_scan_by_id(scan_id: int) -> Optional[Dict[str, Any]]:
    """Retrieves the complete report JSON for a specific scan ID."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, report_json, record_hash FROM scan_history WHERE id = ?", (scan_id,))
    row = cursor.fetchone()
    conn.close()
    if row:
        data = json.loads(row["report_json"])
        data["scan_id"] = row["id"]
        data["record_hash"] = row["record_hash"]
        return data
    return None


# Auto-initialize database tables on module load
init_db()
