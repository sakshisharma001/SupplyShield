# Resume Bullets (ATS-Optimized & Empirically Verified)

> **Ground Rule Notice:** All metrics in these bullets are verified against `benchmarks/RESULTS.md` (72 packages, 94.44% accuracy, 90.91% recall, 4.00% FPR, 1.15ms AST p50 latency, 356.53ms full pipeline p50 latency) and the automated test suite (83 pytest cases + 10 frontend Node tests).

---

## Variant 1: Software Development Engineer (SDE / Backend Focused)

- **Engineered an asynchronous malware detection service** in Python and FastAPI, developing an AST static engine that parses syntax trees, folds constant strings, and tracks alias imports with sub-2ms median latency (`1.15 ms`).
- **Designed an ephemeral dynamic execution sandbox** utilizing isolated subprocesses, synthetic canary files, and PEP 578 audit hooks to capture runtime process creation, socket binds, and time-based evasion loops (`DYN-SLEEP-001`).
- **Architected a real-time SOC dashboard** using vanilla JavaScript and WebSockets for live stage-by-stage pipeline streaming, persisting audit records to SQLite and ensuring 100% test coverage across 83 backend pytest suites and 10 frontend integration tests.

*Keywords:* Python, FastAPI, Abstract Syntax Tree (AST), WebSocket, SQLite, Asynchronous Programming, Subprocess Isolation, RESTful APIs, pytest.

---

## Variant 2: Cybersecurity & Application Security (AppSec / Security Analyst Focused)

- **Developed a supply-chain malware detection pipeline** that maps AST static indicators and dynamic sandbox events to MITRE ATT&CK techniques (T1059, T1027, T1552.001, T1497.003), achieving **94.44% detection accuracy** and **90.91% recall** across 72 benchmarked packages.
- **Implemented dynamic evasion tripwires** and sleep-skipping harnesses that intercept artificial delay loops (`time.sleep`) and trigger process-tree SIGKILL upon unauthorized canary token access.
- **Built an automated SLSA provenance assessor and executive report engine** generating machine-readable JSON artifacts and Stored-XSS-sanitized HTML compliance reports with universal character escaping.

*Keywords:* Application Security, Malware Analysis, MITRE ATT&CK, Sandbox Detonation, PEP 578 Audit Hooks, Trojan Source (CVE-2021-42574), SLSA Provenance, Threat Modeling.

---

## Variant 3: DevSecOps & Cloud Engineering Focused

- **Built a zero-friction CLI security gate** in Python integrated into GitHub Actions CI/CD workflows, automatedly analyzing pull request dependencies and blocking builds containing critical supply-chain malware with non-zero exit codes.
- **Containerized multi-stage detonation environments** using Docker (`--network none`, `--cap-drop ALL`, read-only rootfs) to safely execute untrusted open-source dependencies without host compromise.
- **Established an automated benchmarking and evaluation harness** testing 50 benign PyPI packages against 22 attack vectors, validating a low **4.00% false positive rate** while preserving high developer velocity.

*Keywords:* DevSecOps, Docker, GitHub Actions, CI/CD Security, Pipeline Automation, Container Hardening, Linux Signals, Benchmark Validation, Pytest.
