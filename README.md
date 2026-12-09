<p align="center">
  <h1 align="center">🛡️ SupplyShield</h1>
  <p align="center">
    <strong>Software Supply-Chain Security Scanner & Detonation Engine</strong>
  </p>
  <p align="center">
    <em>Pre-install malicious package detection through compiler AST analysis, isolated detonation, PEP 578 audit hooks, synthetic canaries, and MITRE ATT&CK mapping.</em>
  </p>
</p>

<p align="center">
  <a href="https://github.com/sakshisharma001/SupplyShield/actions/workflows/supplyshield-security-audit.yml">
    <img src="https://github.com/sakshisharma001/SupplyShield/actions/workflows/supplyshield-security-audit.yml/badge.svg" alt="CI Security Audit" />
  </a>
  <img src="https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.10+" />
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-green.svg?style=flat-square" alt="MIT License" />
  </a>
  <img src="https://img.shields.io/badge/FastAPI-0.100+-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Gemini%20API-Optional%20Explainer-4285F4?style=flat-square&logo=googlegemini&logoColor=white" alt="Gemini API (Optional)" />
</p>

<p align="center">
  <strong>Tech Stack:</strong> Python 3.12 &bull; FastAPI &bull; Compiler AST &bull; Docker / PEP 578 Sandbox &bull; SQLite &bull; WebSockets &bull; Vanilla JS &amp; CSS (<code>theme.css</code>) &bull; Gemini API (optional snippet explainer)
</p>

---

## 📑 Core Documentation & Deliverables

- 📋 **[REPORT_SECURITY_FIXES.md](REPORT_SECURITY_FIXES.md)** — Canonical post-hardening security audit & verification deliverable.
- 🔬 **[SECURITY_REVIEW.md](SECURITY_REVIEW.md)** — Pre-fix vulnerability reproduction evidence across 21 security vectors.
- 📊 **[benchmarks/RESULTS.md](benchmarks/RESULTS.md)** — Empirical benchmark report (`72 labeled synthetic samples`: `50` synthetic benign + `22` self-written malicious, plus `9 DataDog` files + Bandit/Semgrep comparison).
- 🧪 **[benchmarks/REAL_PYPI_RESULTS.md](benchmarks/REAL_PYPI_RESULTS.md)** — Real-world false-positive study across 50 top PyPI sdists (1,086 files).
- 🛡️ **[THREAT_MODEL.md](THREAT_MODEL.md)** — Formal threat model: assets, attack surfaces, adversaries, and security boundaries.
- ⚠️ **[LIMITATIONS.md](LIMITATIONS.md)** — Honest documentation of sandbox boundaries, known bypasses, and design constraints.
- 🎓 **[MOCK_VIVA.md](MOCK_VIVA.md)** & **[VIVA_PREP.md](VIVA_PREP.md)** — Viva defense & technical interview Q&A guides.
- 🔍 **[AUDIT.md](AUDIT.md)** — Initial pre-hardening vulnerability audit (archived in context of [REPORT.md](REPORT.md)).

---

## What is SupplyShield?

**SupplyShield** is a software supply-chain security scanner that audits third-party Python packages and npm manifests **before** installation on developer machines or CI/CD runners.

It combines three detection layers plus an optional AI explanation helper:

| Layer | Engine / Technology | Key Threat Vectors Detected |
|---|---|---|
| **Layer 1: Static AST** | Compiler AST Visitor + Alias Deobfuscation | Trojan Source (CVE-2021-42574), Base64/Hex/zlib/rot13/XOR unpackers, homoglyphs, combosquatting, `.pth` hooks, dangerous subprocesses |
| **Layer 2: Dynamic Detonation** | Docker Container Sandbox (`--network none`) or Opt-In Host Mode (PEP 578) | Runtime socket/DNS attempts, credential file reading, time-bomb sleep delays, canary tripwires (fails closed `INCONCLUSIVE` if Docker unavailable unless `SUPPLYSHIELD_ALLOW_WEAK_MODE=1`) |
| **Layer 3: Policy & Scorer** | Composite Risk Scorer + MITRE ATT&CK Mapping | Multi-stage exploit correlation, SLSA-inspired heuristic tier (not an official attestation), enterprise custom rules |
| **Layer 4: Optional AI Helper** | Gemini API (`backend/services/ai_explain.py`) | Optional 2-sentence plain-English explanation of flagged snippets (`<= 500` chars) in CLI (`backend/cli.py`) & JSON/HTML reports (`report_generator.py`); off by default unless `GEMINI_API_KEY` is set |

Every finding is mapped to the **[MITRE ATT&CK](backend/engine/mitre_taxonomy.py)** taxonomy and scored on a **0–100 composite risk scale**, returning `CLEAN` (`No known indicators found (not a guarantee)`), `SUSPICIOUS`, `INCONCLUSIVE`, or `CRITICAL_MALICIOUS`.

---

## 📊 Real Empirical Benchmark Results

All metrics below are generated automatically by `python benchmarks/evaluate.py`, `python benchmarks/evaluate_real_pypi.py`, and `python eval/run_eval.py`. **No fabricated or estimated metrics.**

### 1. Tuned Synthetic Corpus (72 Labeled Synthetic Samples: 50 Benign + 22 Malicious)
Evaluated in `WEAK_HOST_SUBPROCESS` mode (`SUPPLYSHIELD_ALLOW_WEAK_MODE=1`); Docker mode was not measured on this Windows host:

| Metric | Empirical Value | Wilson 95% CI | Notes |
| :--- | :---: | :---: | :--- |
| **Recall (Sensitivity)** | **100.00%** (`22/22`) | **[85.13%, 100.00%]** | `22` detected by security rules (`0` timeout-only) |
| **Precision** | **100.00%** (`22/22`) | **[85.13%, 100.00%]** | `TP / (TP + FP)` |
| **F1-Score** | **1.0000** | — | Harmonic mean of Precision & Recall |
| **False Positive Rate (FPR)** | **0.00%** (`0/50`) | **[0.00%, 7.13%]** | Across 50 synthetic stdlib benign modules |
| **AST Latency (Small `<1KB` / Medium `1–5KB` / Large `>5KB`)** | **p50 = `3.95 ms` / `28.92 ms` / `2595.75 ms`** | — | Multi-second ~150KB obfuscated ASTs guarded by `3.0s` timeout |
| **Full Pipeline Latency (Weak Mode)** | **p50 = `337.63 ms`** (`p95 = 440.86 ms`) | — | Docker mode latency: *Not measured (no Docker on host)* |

### 2. Real-World Validation & Honest False-Positive / Recall Disclosure
- **Real In-The-Wild Malware (`benchmarks/samples/datadog_real/`, 9 files across 5 PyPI packages from DataDog dataset, scanned statically as inert text):**
  - **File-Level Recall:** **3 / 9 (33.3%)** | **Package-Level Recall:** **3 / 5 (60.0%)** (`1337test`, `EZBEAMER`, `PaypalOtpBypass` flagged; `0wneg` PoC file-touch and `Roblox.-com` metadata-only `install_requires` missed cleanly as score `0` — full per-file error analysis in [benchmarks/RESULTS.md](benchmarks/RESULTS.md)).
- **Real-World Top-50 PyPI Packages (`benchmarks/evaluate_real_pypi.py`, 1,086 `.py`/`.pth` files from real sdists):**
  - **False Positive Rate:** **76.0% (38 / 50 packages flagged)**, Wilson 95% CI **`[62.59%, 85.70%]`** (see [benchmarks/REAL_PYPI_RESULTS.md](benchmarks/REAL_PYPI_RESULTS.md)). Real production libraries legitimately use `exec`/`__import__` (`six`, `numpy`, `wrapt`), `subprocess.run` in build/test suites (`packaging`, `multidict`), and high-entropy tables (`idna`, `charset-normalizer`), which current context-unaware static rules flag. Reducing production FPR via `tests/` scoping and allowlisted build idioms is documented as v2 work.

*Full Bandit 1.9.4 and Semgrep 1.181.0 comparative matrices are generated in [benchmarks/RESULTS.md](benchmarks/RESULTS.md).*

---

## Key Features & Security Hardening

### 1. Compiler-Level AST Static Engine
- **Alias Resolution:** Resolves imports with aliases (`import subprocess as sp; sp.Popen(...)` or `from os import system as s; s(...)`).
- **Constant Folding:** Collapses string concatenation (`"sys" + "tem"`) and dynamic dispatch (`getattr(os, "system")`).
- **Context-Aware Subprocess Scoring:** Evaluates argument literals (`subprocess.run(["git", "status"])` scored LOW; `shell=True` or dynamic string scored HIGH).
- **Recursive AST Decoding:** Unpacks up to 3 nested layers of Base64/zlib encoded Python source.
- **Trojan Source & Homoglyphs:** Detects bidirectional unicode overrides (`SEC-BIDI-000`, CVE-2021-42574) and Cyrillic/Greek homoglyphs (`SEC-HOMOGLYPH-001`).

### 2. Dual-Mode Detonation Sandbox
- **Mode A: Docker Sandbox (Production Mode)**
  - Runs in `python:3.12-slim` as non-root user UID 1000:1000.
  - `--network none`: zero outbound network interface access.
  - `--read-only` root filesystem; only temporary `tmpfs` at `/tmp` (`noexec`, `nosuid`, size 64MB).
  - `--cap-drop ALL`, `--security-opt no-new-privileges`, `--pids-limit 50`, `--memory 128m`, `--cpus 0.5`.
- **Mode B: Guarded Host Subprocess (Explicit Opt-In Fallback Mode)**
  - **Refused by default (fail-closed `INCONCLUSIVE`)** when Docker is unavailable; active ONLY when `SUPPLYSHIELD_ALLOW_WEAK_MODE=1` is set and stamps all outputs `NO ISOLATION`.
  - CPython PEP 578 runtime audit hooks (`sys.addaudithook`) logging `open`, `socket.connect`, `socket.getaddrinfo`, `subprocess.Popen`, `os.system`, `ctypes.dlopen`.
  - Dynamic **sleep-skipping harness** capping `time.sleep` at 0.05s to bypass logic bombs.
  - Process tree termination via `taskkill /F /T` (Windows) and `os.killpg` (Unix) on 10s watchdog timeout.
  - Synthetic Canary Tripwires planted at `~/.ssh/id_rsa`, `~/.aws/credentials`, and `.env`.

### 3. API & Report Security
- **Stored XSS Elimination:** Universal `html.escape()` sanitization in generated HTML reports and frontend DOM rendering.
- **Input Bounds:** Rejects raw code payloads exceeding 200,000 characters with HTTP 413.
- **Path Traversal Protection:** All filenames sanitized with `os.path.basename()`.
- **API Key Authentication:** Supports `X-API-Key` and `Authorization: Bearer <key>` when `SUPPLYSHIELD_API_KEY` is configured.

---

## 🏛️ System Architecture

```
                                  ┌─────────────────────────────┐
                                  │      Client / CI Runner     │
                                  └──────────────┬──────────────┘
                                                 │ HTTP / WebSocket / CLI
                                                 ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────┐
│                              SupplyShield Security Gateway                                  │
│             FastAPI + RequestAuditMiddleware + RateLimitMiddleware (30 req/min)             │
├───────────────────────────────┬───────────────────────────────┬─────────────────────────────┤
│         REST Endpoints        │        WebSocket Stream       │        SOC Dashboard        │
│       /api/scan/{code,pkg}    │        /ws/telemetry          │         /dashboard          │
└───────────────┬───────────────┴───────────────┬───────────────┴───────────────┬─────────────┘
                │                               │                               │
                ▼                               ▼                               ▼
     ┌──────────────────────┐        ┌──────────────────────┐        ┌──────────────────────┐
     │  Stage 1: AST Engine │───────▶│ Stage 2: Ephemeral   │───────▶│ Stage 3: Composite   │
     │                      │        │      Detonation      │        │      Risk Scorer     │
     │ • Alias Tracking     │        │                      │        │                      │
     │ • Constant Folding   │        │ • Docker Isolation   │        │ • MITRE ATT&CK Map   │
     │ • Recursive B64 Dec  │        │   OR Host Subprocess │        │ • SLSA Tier (0-4)    │
     │ • Trojan Source Bidi │        │ • PEP 578 Audit Hook │        │ • Severity Floors    │
     │ • Shannon Entropy    │        │ • Canary Tripwires   │        │ • Correlation Bonus  │
     │ • Context Subprocess │        │ • Sleep-Skipping     │        │                      │
     └──────────────────────┘        └──────────────────────┘        └──────────┬───────────┘
                                                                                │
                                                                 ┌──────────────┴──────────────┐
                                                                 ▼                             ▼
                                                      ┌─────────────────────┐       ┌─────────────────────┐
                                                      │ SQLite Audit Ledger │       │ Report Generator    │
                                                      │ (Persistence DB)    │       │ (HTML / JSON Exec)  │
                                                      └─────────────────────┘       └─────────────────────┘
```

---

## 🚀 Quick Start Guide

### Prerequisites
- Python 3.10+ (Python 3.12 recommended)
- Git
- (Optional) Docker for full container isolation

### 1. Installation
```bash
# Clone the repository
git clone https://github.com/sakshisharma001/SupplyShield.git
cd SupplyShield

# Install dependencies
pip install -r requirements.txt
pip install pytest httpx
```

### 2. Run the Full Test Suite (100% Pass)
```bash
# Backend pytest suite (113 tests) + Frontend unit tests (12 tests)
python -m pytest backend/ -v
node tests_frontend/frontend.test.js
```

### 3. Run the Benchmark Evaluation
```bash
# Generate the 72-sample dataset and run empirical evaluation
python benchmarks/build_dataset.py
python benchmarks/evaluate.py
# Check benchmarks/RESULTS.md for generated output!
```

### 3B. Synthetic Evaluation & Optional AI Explanation (`eval/`)
Run the lightweight 20-sample synthetic check (10 benign + 10 synthetic suspicious patterns; no real malware):
```bash
python eval/run_eval.py
```

Real measured results from `eval/results.csv` (`WEAK_HOST_SUBPROCESS` mode when Docker is unavailable):

| Samples | TP | FP | FN | TN | Precision | Recall |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 20 | 10 | 0 | 0 | 10 | 100.00% | 100.00% |

Optional plain-English finding explanations are **off by default**. To enable them, set `GEMINI_API_KEY` in your environment (see `.env.example`); only the flagged snippet (max 500 characters) is sent, and reports include a separate `AI explanation:` line when available.

**Limitations:**
- `eval/` uses a small 20-sample synthetic dataset covering common patterns (`exec`/`eval`, `os.system`, `subprocess`, network/canary access) and does not represent real-world package complexity.
- AI explanations can be inaccurate or miss context and should only supplement deterministic findings, never replace manual code review.

### 4. Start the Application & SOC Dashboard
```bash
cd backend
python main.py
```
Open **http://127.0.0.1:8000/dashboard** in your browser.

### 5. Run a CLI Security Scan
```bash
# Scan a safe math utility (passes with exit code 0)
python backend/cli.py scan samples/DO_NOT_RUN/safe_math_pkg.py --fail-on CRITICAL

# Scan an obfuscated backdoor (blocks with exit code 2 for CRITICAL)
python backend/cli.py scan samples/DO_NOT_RUN/obfuscated_backdoor.py --fail-on CRITICAL
```

---

## 📁 Project Structure

```
SupplyShield/
├── .github/          # CI/CD security audit workflows, issue templates, and PR template
├── backend/          # FastAPI REST gateway, AST static engine, dynamic sandbox, and risk scorer
├── benchmarks/       # Empirical evaluation across 72 labeled synthetic samples + DataDog/PyPI studies
├── docs/             # Usability testing protocol, presentation pitch scripts, and screenshots
├── eval/             # Lightweight 20-sample synthetic dataset and precision/recall runner
├── frontend/         # SOC dashboard and beginner-friendly user interface
├── samples/          # Sanitized, inert educational test fixtures (DO_NOT_RUN)
├── scripts/          # Operational utilities for repo setup, demo reset, and offline health check
└── tests_frontend/   # Standalone Node.js unit tests for the dashboard UI
```

---

## 🧩 Design Decisions

1. **Module split (`backend/api/`, `backend/engine/`, `backend/services/`, `backend/database.py`):**
   - `backend/api/routes_scan.py` and `backend/api/websocket_feed.py` handle HTTP/WebSocket routes alongside security middleware in `backend/main.py`.
   - Detection code lives in `backend/engine/` (`ast_analyzer.py`, `sandbox.py`, `risk_scorer.py`), optional Gemini explanations live in `backend/services/ai_explain.py`, and SQLite hash-chained persistence lives in `backend/database.py` so engines can be tested without starting FastAPI.
2. **Fail-closed sandbox (`backend/engine/sandbox.py`, `backend/engine/risk_scorer.py`):**
   - If Docker is missing and `SUPPLYSHIELD_ALLOW_WEAK_MODE` is not set, `DynamicSandbox.detonate()` refuses host execution (`REFUSED_NO_ISOLATION`).
   - `RiskScoringEngine.compute_assessment()` applies a minimum score floor of `50` and returns `INCONCLUSIVE` so unisolated environments never report `CLEAN`.
3. **Separate 3-stage pipeline (`backend/api/routes_scan.py`):**
   - `execute_security_pipeline()` runs AST checks (`backend/engine/ast_analyzer.py`), sandbox detonation (`backend/engine/sandbox.py`), and risk scoring (`backend/engine/risk_scorer.py`) sequentially.
   - Static AST catches unexecuted conditional branches (like hostname or date checks), dynamic hooks record runtime file/network/sleep actions, and scoring correlates multi-stage behavior.
4. **Environment-variable config (`backend/config.py`, `backend/services/ai_explain.py`):**
   - `Settings` loads runtime flags from `os.environ` (`SUPPLYSHIELD_ALLOW_WEAK_MODE`, `SUPPLYSHIELD_API_KEY`, `SUPPLYSHIELD_SANDBOX_TIMEOUT`, `SUPPLYSHIELD_RATE_LIMIT`, `SUPPLYSHIELD_AUDIT_STORE_FULL_SOURCE`) with safe defaults; `GEMINI_API_KEY` stays optional in `backend/services/ai_explain.py` (returns `None` when unset or on error).
5. **Known trade-offs & limitations (`LIMITATIONS.md`, `backend/main.py`, `backend/engine/ast_analyzer.py`, `benchmarks/REAL_PYPI_RESULTS.md`):**
   - Opt-in host fallback has no OS container boundary (native C/`ctypes` calls can bypass Python hooks), busy-wait spinloops hit the `10.0s` watchdog timeout (`INCONCLUSIVE`), AST decoding stops at depth `3` (`50,000` nodes / `3.0s` budget), `RateLimitMiddleware` is single-process in-memory (`10,000` IP cap), and top-50 real PyPI sdists hit a `76.0%` false-positive rate.

---

## 📸 Screenshots & SOC Dashboard

### 1. Critical Threat Detonation (Malicious Credential Stealer & Reverse Shell)
The animated risk gauge displays score `95/100` (`CRITICAL_MALICIOUS`), triggering a plain English warning banner, MITRE technique tags (`T1552.001`, `T1059.006`), and concrete action guidance.
![Critical Malicious Result](docs/screenshots/critical_result.png)

### 2. Clean Verified Package (Safe Math Utility)
Passed AST structural checks and container sandbox detonation with risk score `0/100` (`CLEAN`), SLSA-inspired heuristic tier, and zero false alerts.
![Clean Package Result](docs/screenshots/clean_result.png)

### 3. Persistent SQLite Audit Ledger & History Inspection
Inspects historical package scans, risk scores, SLSA levels, and generated audit reports with fast search and verdict filtering.
![History View](docs/screenshots/history_view.png)

---

## 💼 Placement & Resume Bullet Options (Empirically Measured)

*Every metric below is backed by committed scripts in `benchmarks/` and `eval/`, reproducible via `python benchmarks/evaluate.py` and `python eval/run_eval.py`:*

- **Option 1 (Security Engineering & Malware Analysis):**  
  *"Built a Python supply-chain malware scanner (AST compiler visitor + PEP 578 audit hooks + Docker isolation), achieving 100.00% recall (95% CI: [85.13%, 100.00%]) and 100.00% precision on 72 labeled synthetic samples, 3/5 package detections on inert DataDog PyPI malware samples, and an empirical 76% FPR study across top-50 real PyPI sdists."*

- **Option 2 (Full-Stack & Systems Performance):**  
  *"Engineered a FastAPI + WebSocket + SQLite security scanner with SHA-256 hash-chained audit logs, fail-closed `INCONCLUSIVE` handling, and CSRF/Origin/TrustedHost defenses; verified with 113 pytest backend tests and 12 Node.js frontend tests (small-file AST p50 = 3.95 ms)."*

- **Option 3 (DevSecOps & CI/CD Security):**  
  *"Built a CI/CD supply-chain CLI gate mapping findings to MITRE ATT&CK with standardized 0/1/2 exit codes, optional Gemini API snippet explanation (`<=500` chars via `backend/services/ai_explain.py`), and HTML-escaped compliance reporting."*

---

## 📜 License

This project is licensed under the **MIT License**.
