# SupplyShield — Master Technical Context & Architecture Dossier

> **Document Purpose:** Complete, exhaustive project explanation for AI Models (Claude, GPT-4), Technical Recruiters, Examiners, and Security Architects.  
> **Repository:** `sakshisharma001/SupplyShield`  
> **Tech Stack:** Python 3.11+, FastAPI, Abstract Syntax Tree (AST), Docker, SQLite, WebSockets, Vanilla JS (ES6+), CSS3 Variables.  
> **Status:** Fully Audited, Benchmark Validated (94.44% Accuracy), 100% Test Pass Rate (83 Pytest + 10 Node Tests).

---

## 1. Executive Summary & Core Value Proposition

### What is SupplyShield?
**SupplyShield** is an autonomous software supply-chain security platform and DevSecOps engine. It analyzes, detonates, and risk-scores untrusted third-party packages (Python/PyPI and npm/JavaScript) **before** they can be installed on developer workstations or execute inside CI/CD production pipelines.

### The Problem It Solves:
Over 90% of modern software dependencies come from open-source registries like PyPI and npm. Traditional application security tools (such as `pip-audit`, `Safety`, or Dependabot) rely primarily on databases of **known disclosed CVEs**. 
However, modern supply-chain attacks are **active zero-days**: malicious authors publish packages with typosquatted names, hijacked maintainer tokens, or embedded backdoors inside `setup.py` or npm `postinstall` scripts. These attacks execute arbitrary code the moment a developer runs `pip install` or `npm install`—long before any CVE exists.

SupplyShield closes this gap by combining **static syntax-tree compilation**, **runtime isolated sandbox detonation with anti-evasion tripwires**, and **MITRE ATT&CK risk scoring**.

---

## 2. The 3-Stage Inspection Pipeline

```
  [ Untrusted Package / Code ]
               │
               ▼
  ┌─────────────────────────────────────────────────────────┐
  │  STAGE 1: AST STATIC ANALYSIS ENGINE                    │
  │  (ast_analyzer.py | Median Latency: 1.15 ms)            │
  │  • Import Alias Tracking (import os as o)               │
  │  • Constant Folding ("sys" + "tem")                     │
  │  • Dynamic Callable Resolution (getattr, __import__)    │
  │  • Trojan Source Bidi Detection (CVE-2021-42574)        │
  │  • Homoglyph & Typosquat Distance Detection             │
  │  • Recursive Base64 Decoding (Max Depth = 3)            │
  └────────────────────────────┬────────────────────────────┘
                               │ AST Findings
                               ▼
  ┌─────────────────────────────────────────────────────────┐
  │  STAGE 2: EPHEMERAL DYNAMIC EXECUTION SANDBOX           │
  │  (sandbox.py | Median Latency: 356.53 ms)               │
  │  • Docker Isolation (--network none, --cap-drop ALL)    │
  │  • Guarded Host Fallback via PEP 578 (sys.addaudithook) │
  │  • Dynamic Sleep-Skipping (DYN-SLEEP-001, T1497.003)    │
  │  • Synthetic Canary Decoys (AWS keys, ~/.ssh/id_rsa)    │
  │  • Full Process-Tree SIGKILL (taskkill /F /T / os.kill) │
  │  • 10.0-Second Watchdog Timeout                         │
  └────────────────────────────┬────────────────────────────┘
                               │ Dynamic Runtime Telemetry
                               ▼
  ┌─────────────────────────────────────────────────────────┐
  │  STAGE 3: RISK SCORING & THREAT CORRELATION             │
  │  (risk_scorer.py | Explainable Math Model)              │
  │  • Weighted Maximum: max*0.75 + min*0.25                │
  │  • Severity Floors: CRITICAL >= 70, HIGH >= 40          │
  │  • MITRE ATT&CK Mapping (T1059, T1027, T1552, T1497)   │
  │  • SLSA Provenance Level Calculation (SLSA 0 to 3)      │
  └────────────────────────────┬────────────────────────────┘
                               │
            ┌──────────────────┴──────────────────┐
            ▼                                     ▼
  [ Real-Time SOC Dashboard ]           [ DevSecOps CI/CD Gate ]
  • WebSocket Telemetry Stream          • CLI Exit Code (0, 1, 2)
  • Simple vs Technical View            • GitHub Actions Block
  • Stored-XSS Sanitized Reports        • Machine-Readable JSON
```

---

### STAGE 1: AST Static Engine (`backend/engine/ast_analyzer.py`)
Rather than naive, fragile regex or string searching, SupplyShield parses raw source code into an Abstract Syntax Tree via Python's `ast` standard library (`ast.NodeVisitor`).
- **Compiler-Level Alias Tracking:** Tracks module aliasing (e.g., `import os as o; o.system('id')` or `from subprocess import Popen as p`). Resolves alias pointers in `self.aliases`.
- **Constant Folding:** Detects string fragmentation (e.g., `"sys" + "tem"` or `"eva" + "l"`). Reconstructs full literals via AST binary operator traversal.
- **Dynamic Callable Resolution:** Catches dynamic reflection patterns such as `getattr(builtins, "eval")`, `__import__("os")`, and `importlib.import_module()`.
- **Trojan Source Unicode Bidi Detection (`SEC-BIDI-000` / CVE-2021-42574):** Scans raw byte streams before tokenization for Unicode direction-override characters (`U+202E`, `U+2066`, etc.) that trick text editors into rendering malicious code as comments.
- **Homoglyph & Typosquatting Analysis (`SEC-HOMOGLYPH-001`):** Calculates Levenshtein distance against top PyPI/npm libraries (e.g., `reqeusts` vs `requests`).
- **Bounded Recursive AST Decoding:** Decodes layered Base64/Hex payloads recursively up to `MAX_DECODE_DEPTH = 3` to prevent exponential AST decompression bombs (Denial of Service).
- **Subprocess Context-Aware Scoring:** Static shell invocations with hardcoded safe commands (`git --version`) are scored LOW; dynamic inputs or shell wrappers (`shell=True`, `/bin/sh`) are scored HIGH/CRITICAL.
- **Empirical Speed:** Evaluates in **1.15 ms** median latency (p50), enabling zero-friction pre-commit git hooks.

---

### STAGE 2: Ephemeral Dynamic Execution Sandbox (`backend/engine/sandbox.py`)
Executes untrusted packages in an isolated execution harness to observe runtime behavior and trap evasion techniques.
- **Container Isolation (Docker Mode):** When Docker daemon is active, runs inside a disposable container with `--network none` (no outbound TCP/UDP traffic), `--cap-drop ALL` (drops all Linux root capabilities), read-only root filesystem, and non-root execution.
- **Guarded Host Fallback Mode (`WEAK_HOST_SUBPROCESS`):** When Docker is unavailable, safely runs in an isolated host subprocess injecting PEP 578 runtime audit hooks (`sys.addaudithook`) to intercept `open`, `socket.connect`, and `subprocess.Popen`.
- **Dynamic Sleep-Skipping (`DYN-SLEEP-001` / MITRE T1497.003):** Malware often executes `time.sleep(120)` to outwait automated 10-second scanner watchdogs. SupplyShield's injected prelude monkeypatches `time.sleep`, intercepts the delay, logs the evasion attempt to telemetry, and fast-forwards the timer to `0.001s`, instantly detonating the payload.
- **Synthetic Canary Honeypots:** Decoy environment variables (`AWS_SECRET_ACCESS_KEY`, `SSH_AUTH_SOCK`) and filesystem tokens (`~/.ssh/id_rsa`) are injected into the environment. Any read or exfiltration attempt triggers a canary violation alert.
- **Process-Tree SIGKILL:** Uses `taskkill /F /T /PID` on Windows and `os.killpg` on Unix to eradicate entire rogue process trees, preventing background zombie/orphan processes.
- **Bounded Execution:** Strict 10.0-second watchdog timer terminates non-terminating spin loops.
- **Empirical Speed:** Median p50 latency of **356.53 ms** including process creation, hook injection, canary evaluation, and teardown.

---

### STAGE 3: Risk Scoring & Threat Correlation (`backend/engine/risk_scorer.py`)
Combines static AST findings and dynamic sandbox telemetry into an explainable mathematical assessment.
- **Weighted Non-Linear Formula:**
  $$\text{Composite Risk} = \text{int}(\text{MaxScore} \times 0.75 + \text{MinScore} \times 0.25)$$
  *(This avoids arithmetic average dilution where a confirmed static backdoor of 90 drops to 36/CLEAN if dynamic sandboxing ran offline).*
- **Strict Severity Floors:**
  - Any finding classified as `CRITICAL` sets a hard floor: $\text{Score} \ge 70$.
  - Any finding classified as `HIGH` sets a hard floor: $\text{Score} \ge 40$.
- **Standardized Verdicts:**
  - `CLEAN` (0 – 29): Low risk; safe to proceed.
  - `SUSPICIOUS` (30 – 69): Medium risk; manual code review recommended.
  - `CRITICAL_MALICIOUS` (70 – 100): High risk; unsafe; build/install blocked.
- **MITRE ATT&CK Mapping:** Verified taxonomy covering T1059 (Command & Scripting Interpreter), T1027 (Obfuscated Files), T1552.001 (Credentials in Files/Env), T1071 (Exfiltration Over C2), and T1497.003 (Sandbox Evasion: Time-Based).
- **SLSA Provenance Assessment:** Automatically assesses artifact integrity across SLSA Level 0 (unverified) through SLSA Level 3 (hermetic, tamper-evident).

---

## 3. Supporting Backend Architecture

- **`backend/main.py` (ASGI Gateway):**
  - Built with **FastAPI**.
  - Rate Limiting Middleware: Sliding-window in-memory limiter allowing up to 30 requests/minute per client IP (HTTP 429 Too Many Requests).
  - Hardened CORS: Restricted to local development origins (`http://127.0.0.1:8000`, `http://localhost:8000`).
  - Request Audit Middleware: Logs execution timings and client IP for every HTTP request.
- **`backend/api/routes_scan.py` (API Endpoints):**
  - `POST /api/scan/code`: Analyzes raw code snippets. Enforces HTTP 413 Payload Too Large if code exceeds 200,000 characters (`MAX_CODE_LENGTH_CHARS`).
  - `POST /api/scan/file`: Analyzes uploaded files. Sanitizes filenames using `os.path.basename()` to neutralize directory traversal attacks (`../../etc/passwd`).
  - `WS /ws/scan`: Full-duplex WebSocket streaming real-time stage progression (`AST_START`, `AST_COMPLETE`, `SANDBOX_DETONATING`, `SCORING_FINALIZED`) and canary violations.
  - `GET /api/health`: Health status endpoint returning engine readiness.
  - `GET /api/history`: Returns persistent scan ledger records from SQLite.
- **`backend/database.py` (SQLite Persistence):**
  - Embeddable SQLite ledger (`backend/supplyshield_audit.db`).
  - Stores scan timestamps, composite scores, verdicts, severity badges, SLSA levels, total findings, execution durations, and raw JSON reports.
- **`backend/engine/report_generator.py` (Sanitized Compliance Reporting):**
  - Generates machine-readable JSON and human-readable HTML executive compliance reports.
  - Universal Context-Aware HTML Escaping: Dynamic data, package names, and code snippets pass through `html.escape(quote=True)` to prevent Stored DOM XSS.
- **`backend/engine/ai_remediator.py` (Automated Remediation):**
  - Provides deterministic, offline rule-based patch generation for detected reverse shells, hardcoded credentials, and dangerous subprocess calls.
- **`backend/engine/js_analyzer.py` (JavaScript & npm Engine):**
  - Inspects `package.json` manifests for malicious lifecycle scripts (`preinstall`, `postinstall`), typosquatting edit distances, and JavaScript syntax anomalies.
- **`backend/cli.py` (DevSecOps CLI):**
  - Command-line scanner returning standardized Unix exit codes:
    - Exit `0`: Package CLEAN.
    - Exit `1`: Package SUSPICIOUS.
    - Exit `2`: Package CRITICAL_MALICIOUS (halts CI/CD build).

---

## 4. Frontend Architecture & User Experience

- **Technology:** Vanilla HTML5, Vanilla CSS3 (Custom Properties / Design Tokens), Vanilla JavaScript (ES6+). Zero heavy frontend dependencies (no React/Vue/Angular build bloat).
- **Dual-Mode View Switcher:**
  - **Simple View (Junior Dev / Beginner Friendly):** Translates raw telemetry into plain-language summaries, 3-tier colored status badges, and 3-step concrete action guidance ("What should I do?").
  - **Technical View (SOC Analyst / Senior Engineer):** Exposes full AST node tables, MITRE ATT&CK technique IDs, dynamic process syscall logs, hex dumps, and raw JSON payloads.
  - State persisted via `sessionStorage`.
- **Security Jargon Glossary:** Interactive modal defining 10 essential security concepts (AST, Dynamic Sandbox, MITRE ATT&CK, Canary Token, Typosquatting, Stored XSS, False Positive, SLSA, Reverse Shell, Sleep-Skipping).
- **Onboarding Tour:** 5-step interactive walkthrough guiding first-time users through the dashboard.
- **Live Terminal & SVG Radial Gauge:** Animated SVG circular gauge reflecting the 0–100 risk score with color transitions (Green $\to$ Amber $\to$ Red).
- **Theme System:** Fully responsive Dark Mode and Light Mode with accessible contrast (WCAG AA compliant).
- **Stored XSS Immunity:** Client-side `escapeHtml()` helper sanitizes all user inputs and server responses before DOM rendering.

---

## 5. Empirical Benchmark Validation (`benchmarks/RESULTS.md`)

SupplyShield strictly rejects fabricated metrics. All performance numbers were generated via automated execution of `benchmarks/evaluate.py` across **72 real packages** (50 benign PyPI modules + 22 verified malicious attack vectors):

| Metric | Measured Value | Meaning / Calculation |
| :--- | :---: | :--- |
| **Total Test Corpus** | **72 Packages** | 50 Benign PyPI + 22 Malicious Samples |
| **True Positives (TP)** | **20** | Confirmed attacks correctly flagged |
| **True Negatives (TN)** | **48** | Benign libraries correctly cleared |
| **False Positives (FP)** | **2** | Benign code flagged as suspicious (FPR: 4.00%) |
| **False Negatives (FN)** | **2** | Evasive attacks that missed detection |
| **Detection Accuracy** | **94.44%** | $(TP + TN) / \text{Total}$ |
| **Precision** | **90.91%** | $TP / (TP + FP)$ |
| **Recall (Sensitivity)** | **90.91%** | $TP / (TP + FN)$ |
| **F1 Score** | **0.9091** | Harmonic mean of precision and recall |
| **AST Median Latency (p50)** | **1.15 ms** | Sub-2ms static AST pre-filter |
| **Full Pipeline Latency (p50)**| **356.53 ms** | Static AST + Dynamic Sandbox + Scorer |

---

## 6. Automated Test Suite (100% Pass Rate)

### Backend Pytest Suite
- **Command:** `pytest -q`
- **Result:** **83 Passed, 0 Failed, 0 Skipped (100% Pass Rate)** in ~21 seconds.
- **Suites:** Covers AST parser rules, alias resolution, constant folding, Trojan Source bidi checks, dynamic sandbox canaries, process-tree termination, sleep-skipping, API authentication, rate limiting, HTTP 413 size bounds, Stored XSS escaping, CLI exit codes, and YARA-style custom policies.

### Frontend Automated Suite
- **Command:** `node tests_frontend/frontend.test.js`
- **Result:** **10 Passed, 0 Failed, 0 Skipped (100% Pass Rate)** in ~53 ms.
- **Suites:** Tests Simple vs Technical view toggle, 3-verdict mapping, glossary dictionary completeness, XSS escaping, human summary synthesis, action guidance steps, tour steps, and character limits.

---

## 7. Documented Engineering Limitations (`LIMITATIONS.md`)

In academic vivas and senior technical interviews, explaining real limitations proves deep technical maturity:
1. **Host Fallback vs. Container MicroVMs:** In host fallback mode, the scanner relies on Python `sys.addaudithook`. While effective for standard Python library calls, it cannot block direct C-extension system calls (`ctypes`, Win32 API). Production enterprise deployments require microVM isolation (e.g. AWS Firecracker / gVisor).
2. **CPU-Bound Busy-Wait Loops:** While `time.sleep()` is dynamically intercepted and fast-forwarded by our hook, CPU-bound busy-waits (`while time.time() < target: pass`) cannot be fast-forwarded and will hit the 10.0-second watchdog SIGKILL timeout.
3. **Bounded Dynamic Decoding Depth:** Dynamic decoding of nested payloads is bounded at `MAX_DECODE_DEPTH = 3` to prevent exponential AST decompression bombs.

---

## 8. Repository Layout & Organization

```text
SupplyShield/
├── .github/
│   ├── workflows/supplyshield-security-audit.yml   # Automated CI/CD GitHub Actions workflow
│   ├── ISSUE_TEMPLATE/ (bug_report, feature_req)   # Structured GitHub issue templates
│   └── pull_request_template.md                    # Professional PR checklist
├── backend/
│   ├── api/routes_scan.py                          # REST routes (/api/scan) & WebSockets
│   ├── engine/
│   │   ├── ast_analyzer.py                         # Stage 1: AST compiler static engine
│   │   ├── sandbox.py                              # Stage 2: Ephemeral dynamic sandbox
│   │   ├── risk_scorer.py                          # Stage 3: MITRE ATT&CK risk scorer
│   │   ├── ai_remediator.py                        # Automated code patch generator
│   │   ├── custom_rules.py                         # YARA-style rule policy engine
│   │   ├── js_analyzer.py                          # npm package.json & JS analyzer
│   │   └── report_generator.py                     # XSS-sanitized HTML/JSON reports
│   ├── cli.py                                      # Command-line interface tool
│   ├── database.py                                 # SQLite audit log storage
│   ├── main.py                                     # FastAPI app, rate limits, CORS
│   └── test_*.py                                   # 14 backend pytest test suites (83 tests)
├── benchmarks/
│   ├── build_dataset.py                            # Corpus builder (72 packages)
│   ├── evaluate.py                                 # Automated benchmark runner
│   └── RESULTS.md                                  # Ground-truth verified metrics
├── docs/
│   ├── PRESENTATION/                               # Speaking & interview material
│   │   ├── PITCH_2MIN.md                           # 2-min spoken pitch (Hinglish + English)
│   │   ├── PITCH_30SEC.md                          # Elevator pitch
│   │   ├── DEMO_VIDEO_SCRIPT.md                    # 2m 45s screen recording director's script
│   │   ├── INTERVIEW_STORIES.md                    # STAR-format technical stories
│   │   ├── LINKEDIN_POST.md                        # Non-hype launch post & README story
│   │   └── RESUME_BULLETS.md                       # ATS-optimized resume bullets
│   ├── screenshots/                                # High-res dashboard visual captures
│   └── USABILITY.md                                # User testing protocol
├── frontend/
│   ├── index.html                                  # Accessible, semantic dashboard
│   ├── styles.css                                  # WCAG AA design system & tokens
│   └── app.js                                      # State manager, XSS defense, WebSockets
├── samples/
│   └── DO_NOT_RUN/                                 # Inert test fixtures with RFC reserved IPs
│       ├── README.md                               # Safety disclosure & RFC compliance
│       ├── credential_stealer.py                   # AWS/SSH harvester fixture
│       ├── reverse_shell.py                        # Interactive shell fixture
│       ├── obfuscated_backdoor.py                  # Sleep-evasion fixture
│       └── ...                                     # 9 sanitized fixtures
├── scripts/
│   ├── demo_reset.sh & demo_reset.bat              # DB backup & clean schema reset
│   ├── offline_check.sh                            # Offline demo readiness audit
│   └── setup_github_repo.sh                        # GitHub CLI repo topic/description setup
├── DEMO_CHECKLIST.md                               # T-10 min operational pre-demo checklist
├── MOCK_VIVA.md                                    # 40-question master viva preparation guide
├── PREP_REPORT.md                                  # Master upgrade & handoff report
├── SECURITY.md                                     # Responsible disclosure policy
├── CONTRIBUTING.md & CODE_OF_CONDUCT.md            # Community health files
├── LICENSE                                         # Official MIT License
└── README.md                                       # Recruiter-facing architectural overview
```
