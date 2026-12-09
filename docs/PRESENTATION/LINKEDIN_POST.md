# LinkedIn Post Drafts & Project Story

> **Ground Rule Notice:** Every metric cited below matches `benchmarks/RESULTS.md` and automated test runs (`113` backend pytest tests, `12` frontend Node tests).

---

## Option A: LinkedIn Post (Humble, Technical & Non-Hype)

Over the past few months, I’ve been fascinated by software supply-chain security—specifically how attackers publish malicious packages on registries like PyPI and npm with obfuscated reverse shells or install hooks that slip past traditional CVE linters.

To understand this problem from first principles, I built **SupplyShield**: an open-source, multi-stage supply-chain malware analysis pipeline built with Python, FastAPI, and Docker.

Instead of relying on regex or external commercial APIs, SupplyShield inspects untrusted code through three synchronized stages:
1. **AST Static Engine:** Parses code into Abstract Syntax Trees to track alias imports (`import os as o`), fold constant strings, and catch Trojan Source bidi overrides (CVE-2021-42574) in sub-2ms median time.
2. **Ephemeral Sandbox:** Detonates code in an isolated environment with synthetic canaries and runtime audit hooks (PEP 578), intercepting artificial sleep delays (`DYN-SLEEP-001`) and neutralizing rogue subprocesses.
3. **MITRE ATT&CK Risk Scorer:** Synthesizes indicators into an explainable 0–100 risk score with live WebSocket updates and CI/CD blocking capabilities.

📊 **Validation & Measured Numbers:**
- Evaluated against **72 labeled synthetic samples** (`50` synthetic benign modules + `22` self-written attack vectors): **100.00% Precision & Recall** (Wilson 95% CI `[85.13%, 100.00%]`), `0.00%` synthetic FPR.
- Also tested on inert DataDog malware (`3/5` packages) and Top-50 real PyPI sdists (`76.0%` FPR, documented openly in `benchmarks/REAL_PYPI_RESULTS.md`).
- Small-file AST median latency: **3.95 ms** | Full weak-mode pipeline p50: **337.63 ms** | Optional **Gemini API** snippet explanations (`backend/services/ai_explain.py`, off by default).
- Verified with **113 pytest tests** + **12 Node.js frontend tests**.

It’s an educational prototype with real limitations (e.g., host fallback doesn't replace kernel-level microVMs, and busy-wait loops hit watchdog limits), but building it taught me an immense amount about compiler design, OS-level process management, and DevSecOps engineering.

Code, benchmark dataset, and technical documentation are open on GitHub:
👉 https://github.com/sakshisharma001/SupplyShield

I would love feedback, critique, or advice from security and systems engineers!

#Python #CyberSecurity #SupplyChainSecurity #DevSecOps #OpenSource #SoftwareEngineering #FastAPI #AST #Docker

---

## Option B: "Project Story" Version (For README.md or Portfolio)

### Why I Built SupplyShield: The Engineering Journey

When I began researching modern application security, one statistic stood out: over 90% of code running in modern software stacks comes from open-source dependencies. Yet, traditional security scanners operate primarily on known vulnerabilities (CVEs) already published in National Vulnerability Databases.

Unpublished supply-chain attacks do not have CVEs when they are first uploaded to PyPI or npm. An attacker who uploads a malicious package with a base64-encoded reverse shell in `setup.py` can compromise developer machines the second they run `pip install`.

I built **SupplyShield** to explore how developer workstations and CI/CD pipelines can defend themselves proactively. I decided not to use high-level black-box wrappers, but instead to build each layer from scratch:
- I dove deep into Python's compiler internals via the `ast` module to understand how Abstract Syntax Trees represent code execution without executing it.
- I tackled the complexities of OS process management, learning how to hook system events using PEP 578 audit hooks and kill rogue process trees reliably across Windows and Linux.
- I designed an explainable, non-linear risk scoring formula that prevents false alarms on normal development utilities while strictly penalizing confirmed backdoors.
- I built a dual-mode SOC web dashboard to ensure that junior developers receive plain-language guidance while senior analysts retain full access to raw telemetry and MITRE ATT&CK mappings.

SupplyShield is an educational, benchmarked prototype that reflects my commitment to writing rigorous, well-tested systems that solve genuine security challenges.
