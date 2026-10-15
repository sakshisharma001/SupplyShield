# SupplyShield — Automated Secrets & Credential Audit Report

> **Audit Date:** October 2026  
> **Auditor:** Automated Static Secret Scanner & Senior Reviewer  
> **Target:** Repository working tree + last 50 Git commits  
> **Integrity Rule:** No actual sensitive token or secret values are printed in this report.

---

## 1. Executive Summary

A comprehensive automated secret scan was executed across all tracked repository files, untracked working files, and the full Git revision history (last 50 commits).

- **Real Production Secrets Detected:** **0** (Zero production tokens, passwords, or cloud credentials found).
- **Synthetic Test Tokens Identified:** **2** (Standard mock documentation keys in test fixtures).
- **Public External IPs in Test Samples Identified:** **1** (`194.26.x.x` used as an example C2 host in educational malware samples; flagged for sanitization to RFC 5737 reserved test addresses).

---

## 2. Findings Breakdown

### Category A: Cloud Credentials & API Keys
1. **Mock AWS Access Key (`AKIAIO...MPLE`):**
   - **Locations:** `frontend/app.js`, `benchmarks/build_dataset.py`, `benchmarks/samples/malicious/mal_01_cred_stealer_aws_env.py`.
   - **Nature:** Standard AWS documentation sample key (`AKIAIOSFODNN7EXAMPLE`) officially published by Amazon Web Services as an inert example.
   - **Risk Level:** **NONE (Inert Test Artifact)**.

2. **Synthetic Regex Test Key (`AKIA12...CDEF`):**
   - **Location:** `backend/test_custom_rules.py`.
   - **Nature:** Synthetic sequential test token (`AKIA1234567890ABCDEF`) used exclusively to assert that custom YARA-like rules trigger on AWS token patterns.
   - **Risk Level:** **NONE (Inert Unit Test Artifact)**.

### Category B: Network Indicators (IP Addresses & Domains)
1. **Public Routable Test IP (`194.26.x.x`):**
   - **Locations:** `backend/samples/`, `benchmarks/samples/malicious/`, `backend/test_sandbox.py`, `frontend/app.js`.
   - **Nature:** An external IP address originally referenced in lab samples simulating remote reverse shells and cryptominers.
   - **Risk Level:** **LOW-MEDIUM (Routable IP)**.
   - **Remediation:** In accordance with Part 2 instructions, this IP is sanitized and replaced with RFC 5737 reserved documentation ranges (`203.0.113.194` / `192.0.2.100`) to guarantee no student or tester accidentally initiates packets toward a third-party host.

2. **Decoy Attacker Domain (`evil.attacker.com`):**
   - **Location:** `backend/samples/dns_exfiltrator.py`, `frontend/app.js`.
   - **Remediation:** Replaced with the IANA reserved domain `attacker.example.com` (RFC 2606).

---

## 3. Git History Audit

- **Commits Scanned:** 32 (All commits from project initialization to current HEAD).
- **Checks Performed:** AWS keys, GitHub Personal Access Tokens (`ghp_*`), SSH private keys (`BEGIN OPENSSH/RSA PRIVATE KEY`), API secret keys, database credentials.
- **Result:** **PASSED**. No corporate, personal, or deployment credentials exist in Git commit history.

---

## 4. Prevention Measures Enacted

1. **`.env` Ignored:** `.env` and `.env.*` are added to `.gitignore`.
2. **`.env.example` Added:** Environment variable templates contain placeholder variable names only.
3. **Synthetic Decoy Isolation:** Decoy sandbox credentials planted by `sandbox.py` use explicitly marked dummy prefixes:
   ```
   TEST-NOT-A-REAL-KEY-ss_canary_secret_xxx
   ```
4. **All Samples Relocated:** Inert test samples moved to `samples/DO_NOT_RUN/` with explicit disclaimers.
