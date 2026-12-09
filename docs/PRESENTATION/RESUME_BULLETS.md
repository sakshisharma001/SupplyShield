# Resume Bullets (ATS-Optimized & Empirically Verified)

> **Ground Rule Notice:** All metrics in these bullets match `benchmarks/RESULTS.md` (`72 labeled synthetic samples`: `50` synthetic benign + `22` self-written malicious -> `100.00%` precision/recall, Wilson 95% CI `[85.13%, 100.00%]`, small-file AST p50 = `3.95 ms`, weak-mode pipeline p50 = `337.63 ms`), DataDog (`3/5` packages), Top-50 PyPI (`76.0%` FPR), and the automated test suite (`113` pytest + `12` frontend Node tests).

---

## Variant 1: Software Development Engineer (SDE / Backend Focused)

- **Engineered an asynchronous malware detection service** in Python and FastAPI, developing an AST static engine that parses syntax trees, folds constant strings, and tracks alias imports (`3.95 ms` small-file median latency).
- **Designed an ephemeral execution sandbox** utilizing fail-closed Docker checks (`INCONCLUSIVE` when unavailable), opt-in host subprocess audit hooks (PEP 578), synthetic canary files, and sleep-skipping (`DYN-SLEEP-001`), plus optional **Gemini API** snippet explanations (`backend/services/ai_explain.py`, off by default, bounded to `500` chars).
- **Architected a real-time dashboard** using vanilla HTML/CSS (`theme.css`) and JavaScript + WebSockets for stage-by-stage streaming, persisting SHA-256 hash-chained audit records to SQLite (`113` pytest tests + `12` frontend Node tests passing).

*Keywords:* Python, FastAPI, Abstract Syntax Tree (AST), WebSocket, SQLite, Asynchronous Programming, Subprocess Isolation, RESTful APIs, pytest.

---

## Variant 2: Cybersecurity & Application Security (AppSec / Security Analyst Focused)

- **Developed a supply-chain malware detection pipeline** mapping AST static indicators and dynamic sandbox events to verified MITRE ATT&CK techniques (T1059, T1027, T1552.001, T1497.003), achieving **100.00% precision & recall** (95% CI: `[85.13%, 100.00%]`) across **72 labeled synthetic samples** and **3/5 package detections** on inert DataDog malware files.
- **Implemented dynamic evasion tripwires** and sleep-skipping harnesses that intercept artificial delay loops (`time.sleep`) and trigger process-tree SIGKILL upon unauthorized canary token access.
- **Built an automated SLSA-inspired heuristic assessor and report engine** generating JSON artifacts and HTML compliance reports escaped via `html.escape()` with optional **Gemini API** snippet summaries (`GEMINI_API_KEY`).

*Keywords:* Application Security, Malware Analysis, MITRE ATT&CK, Sandbox Detonation, PEP 578 Audit Hooks, Trojan Source (CVE-2021-42574), SLSA Provenance, Threat Modeling.

---

## Variant 3: DevSecOps & Cloud Engineering Focused

- **Built a zero-friction CLI security gate** in Python integrated into GitHub Actions CI/CD workflows, automatedly analyzing pull request dependencies and blocking builds containing critical supply-chain malware with non-zero exit codes.
- **Containerized multi-stage detonation environments** using Docker (`--network none`, `--cap-drop ALL`, read-only rootfs) to safely execute untrusted open-source dependencies without host compromise.
- **Established a reproducible evaluation harness** comparing SupplyShield against Bandit and Semgrep across **72 labeled synthetic samples** (`0.00%` synthetic FPR) plus an empirical **Top-50 real PyPI sdist** benchmark (`76.0%` FPR across 1,086 files), documenting false-positive causes honestly.

*Keywords:* DevSecOps, Docker, GitHub Actions, CI/CD Security, Pipeline Automation, Container Hardening, Linux Signals, Benchmark Validation, Pytest.
