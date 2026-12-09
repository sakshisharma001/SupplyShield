"""
SupplyShield - Multi-Vector Risk Engine & MITRE ATT&CK Classifier
Combines Static AST findings and Dynamic Sandbox telemetry to compute:
- Composite Weighted Risk Score (0 to 100)
- Threat Verdict (CLEAN, SUSPICIOUS, CRITICAL_MALICIOUS, INCONCLUSIVE)
- Standard MITRE ATT&CK TTP taxonomy classifications
- Executive remediation advice & SLSA-inspired supply-chain heuristic
"""

from typing import Dict, List, Any
from config import settings
try:
    from backend.engine.mitre_taxonomy import get_mitre_info
except ModuleNotFoundError:
    from engine.mitre_taxonomy import get_mitre_info


class RiskScoringEngine:
    """
    Evaluates multi-stage evidence across AST and Sandbox engines to compute
    statistically robust security scores with correlation boosts and fail-closed safety.
    """

    def compute_assessment(
        self,
        package_name: str,
        ast_result: Dict[str, Any],
        sandbox_result: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Synthesizes AST and Dynamic results into a single unified security assessment.
        Adheres to Ground Rule 3: FAIL CLOSED.
        On any error, timeout, crash, parse failure, or missing isolation, the verdict
        must NEVER be CLEAN.
        """
        static_score = ast_result.get("static_risk_score", 0)
        dynamic_score = sandbox_result.get("dynamic_risk_score", 0)
        
        static_findings = list(ast_result.get("findings", []))
        dynamic_findings = list(sandbox_result.get("dynamic_findings", []))
        
        ast_status = ast_result.get("status", "SUCCESS")
        sandbox_status = sandbox_result.get("status", "COMPLETED")
        isolation_label = sandbox_result.get("isolation_label", "")

        # ── 1. FAIL-CLOSED FAULT & ISOLATION EVALUATION ──────────────────────
        is_ast_fault = ast_status in (
            "SYNTAX_ERROR", "RECURSION_ERROR", "MEMORY_ERROR",
            "AST_NODE_LIMIT_EXCEEDED", "PAYLOAD_TOO_LARGE", "DECODE_ERROR",
            "TIMEOUT", "ERROR", "INCONCLUSIVE_ERROR"
        ) or not ast_result.get("is_valid_syntax", True)

        is_sandbox_fault = sandbox_status in (
            "REFUSED_NO_ISOLATION", "TIMEOUT_KILLED", "EXECUTION_ERROR", "ERROR"
        )

        has_isolation_refusal = any(
            f.get("rule_id") == "SANDBOX-REFUSED-NO-ISOLATION" for f in dynamic_findings
        ) or sandbox_status == "REFUSED_NO_ISOLATION"

        has_watchdog_timeout = (
            sandbox_status == "TIMEOUT_KILLED" or
            any(f.get("rule_id") in ("DYN-TIME-001", "SANDBOX-TIMEOUT-KILLED") for f in dynamic_findings)
        )

        # ── 2. BASE WEIGHTED SCORE & SEVERITY FLOORS ─────────────────────────
        base_score = max(static_score, dynamic_score) * 0.75 + min(static_score, dynamic_score) * 0.25
        
        has_critical = any(f.get("severity") == "CRITICAL" for f in static_findings + dynamic_findings)
        has_high = any(f.get("severity") == "HIGH" for f in static_findings + dynamic_findings)
        
        if has_critical:
            base_score = max(base_score, 70.0)
        elif has_high:
            base_score = max(base_score, 40.0)
        
        # Enforce fail-closed floor on analysis errors or timeouts
        if is_ast_fault or is_sandbox_fault or has_watchdog_timeout:
            base_score = max(base_score, 50.0)

        # ── 3. CORRELATION MULTIPLIER (MULTI-STAGE EXPLOIT CHAINS) ───────────
        correlation_flags = []
        correlation_bonus = 0
        
        has_static_obfuscation = any(
            f.get("rule_id") in ["SEC-OBF-004", "SEC-DYN-001", "SEC-BIDI-000"] for f in static_findings
        )
        has_dynamic_canary = any(
            f.get("rule_id") in ["DYN-CANARY-001", "DYN-CANARY-002", "DYN-CANARY-003"] for f in dynamic_findings
        )
        has_dynamic_network = any(f.get("rule_id") == "DYN-NET-002" for f in dynamic_findings)
        
        if has_static_obfuscation and has_dynamic_canary:
            correlation_bonus += 35
            correlation_flags.append("CONFIRMED_MULTI_STAGE_CREDENTIAL_HARVESTER")
            
        if has_static_obfuscation and (has_watchdog_timeout or has_dynamic_network):
            correlation_bonus += 30
            correlation_flags.append("CONFIRMED_OBFUSCATED_REVERSE_SHELL")

        final_composite_score = min(int(round(base_score + correlation_bonus)), 100)
        
        # ── 4. THREAT VERDICT DETERMINATION (FAIL-CLOSED) ────────────────────
        # Rule: Any error, timeout, crash, parse failure, or missing isolation MUST NEVER be CLEAN.
        if has_critical or final_composite_score > settings.RISK_THRESHOLD_SUSPICIOUS:
            verdict = "CRITICAL_MALICIOUS"
            severity_badge = "CRITICAL_THREAT"
            action = "BLOCK_AND_ISOLATE"
            summary_message = "CRITICAL SECURITY BREACH: Confirmed malicious supply-chain vectors (Credential theft, obfuscated execution, or reverse shell)."
        elif is_ast_fault or is_sandbox_fault or has_watchdog_timeout or has_isolation_refusal:
            verdict = "INCONCLUSIVE"
            severity_badge = "INCONCLUSIVE_VERDICT"
            action = "MANUAL_REVIEW_REQUIRED"
            reasons = []
            if has_isolation_refusal:
                reasons.append("Docker container isolation unavailable and weak host mode not permitted")
            if has_watchdog_timeout:
                reasons.append("Sandbox execution timed out (hard watchdog kill dispatched)")
            if is_ast_fault:
                reasons.append(f"Static AST inspection encountered error ({ast_status})")
            if sandbox_status == "EXECUTION_ERROR":
                reasons.append("Dynamic sandbox encountered execution error")
            reason_str = "; ".join(reasons) if reasons else "Analysis incomplete due to environment or parse failure"
            summary_message = f"INCONCLUSIVE ANALYSIS (FAIL-CLOSED): {reason_str}. Verdict treated as at least SUSPICIOUS per security policy."
        elif final_composite_score > settings.RISK_THRESHOLD_SAFE:
            verdict = "SUSPICIOUS"
            severity_badge = "MEDIUM_RISK"
            action = "MANUAL_REVIEW_RECOMMENDED"
            summary_message = "Package contains suspicious patterns (e.g. dynamic imports or complex encoding). Manual audit advised before production deployment."
        else:
            # ONLY reached when both AST and Sandbox passed cleanly with no faults, timeouts, or missing isolation
            verdict = "CLEAN"
            severity_badge = "LOW_RISK"
            action = "ALLOW_INSTALLATION"
            summary_message = "No known indicators found (not a guarantee). Manual audit still recommended for sensitive environments."

        # ── 5. AGGREGATE MITRE ATT&CK TTPS ──────────────────────────────────
        mitre_tactics = self._aggregate_mitre_ttps(static_findings + dynamic_findings)
        
        # ── 6. SLSA SUPPLY CHAIN ASSURANCE HEURISTIC ────────────────────────
        slsa_level = self._compute_slsa_level(final_composite_score, static_findings, dynamic_findings, verdict)

        # ── 7. HONEST ISOLATION WARNING ─────────────────────────────────────
        if isolation_label == "NO ISOLATION":
            summary_message += " [WARNING: Executed in WEAK_HOST_SUBPROCESS mode without container isolation. Results labelled NO ISOLATION.]"

        return {
            "package_name": package_name,
            "verdict": verdict,
            "severity_badge": severity_badge,
            "recommended_action": action,
            "composite_risk_score": final_composite_score,
            "isolation_label": isolation_label or ("CONTAINER_ISOLATED" if sandbox_result.get("isolation_mode") == "DOCKER_CONTAINER" else "NO ISOLATION"),
            "score_breakdown": {
                "static_ast_score": static_score,
                "dynamic_sandbox_score": dynamic_score,
                "correlation_bonus": correlation_bonus,
                "correlation_flags": correlation_flags
            },
            "summary": summary_message,
            "mitre_attack_matrix": mitre_tactics,
            "slsa_security_level": slsa_level,
            "total_findings_count": len(static_findings) + len(dynamic_findings),
            "static_findings": static_findings,
            "dynamic_findings": dynamic_findings,
            "sandbox_telemetry": {
                "status": sandbox_result.get("status"),
                "execution_duration_sec": sandbox_result.get("execution_duration_sec", 0),
                "stdout": sandbox_result.get("stdout", ""),
                "stderr": sandbox_result.get("stderr", "")
            }
        }

    def _aggregate_mitre_ttps(self, all_findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Aggregates MITRE ATT&CK techniques with formal names, tactics, and justifications."""
        seen_techniques = set()
        ttps = []
        
        for f in all_findings:
            mitre_tag = f.get("mitre_tag", "")
            if not mitre_tag:
                continue
                
            tech_id = mitre_tag.split()[0].strip()
            if tech_id not in seen_techniques:
                seen_techniques.add(tech_id)
                meta = get_mitre_info(tech_id)
                ttps.append({
                    "technique_id": tech_id,
                    "tactic": meta["tactic"],
                    "technique_name": meta["name"],
                    "severity": f.get("severity", "MEDIUM"),
                    "justification": f.get("mitre_justification") or meta["justification"]
                })
        return ttps

    def _compute_slsa_level(
        self,
        score: int,
        static_findings: list,
        dynamic_findings: list,
        verdict: str
    ) -> str:
        """Computes Software Supply Chain (SLSA-inspired heuristic, not an official attestation)."""
        if verdict == "INCONCLUSIVE":
            return "SLSA-inspired heuristic (not an official attestation): SLSA-Level-0 (Inconclusive Verification)"
        if score == 0:
            return "SLSA-inspired heuristic (not an official attestation): SLSA-Level-4 (Fully Verified & Hardened)"
        elif score < 30:
            return "SLSA-inspired heuristic (not an official attestation): SLSA-Level-3 (Moderate Confidence)"
        elif score < 70:
            return "SLSA-inspired heuristic (not an official attestation): SLSA-Level-1 (Elevated Third-Party Risk)"
        return "SLSA-inspired heuristic (not an official attestation): SLSA-Level-0 (Hostile Dependency Indicator)"


# Global Risk Engine Instance
risk_engine = RiskScoringEngine()

