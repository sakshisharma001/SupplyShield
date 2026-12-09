# SupplyShield — Complete Project Context for Claude / Technical Review

> **Repository:** `sakshisharma001/SupplyShield` (Branches: `main` & `upgrade`)  
> **Stack:** Python 3.12, FastAPI, AST Static Analysis, Docker / PEP 578 Sandbox, SQLite (SHA-256 hash-chained audit ledger), WebSockets, Vanilla HTML/CSS (`theme.css` + `styles.css`), Vanilla JS (`ES6+`), Node.js Test Runner, Pytest, GitHub Actions.  
> **Current Verification:** **113/113** backend `pytest` tests + **12/12** frontend `node` tests passing.

---

## 1. What SupplyShield Is
**SupplyShield** is a Python (and npm/JS manifest) supply-chain security scanner designed to check untrusted packages **before** installation. Instead of relying only on published CVE advisories, it inspects source structure (`ast`), runs untrusted Python code inside an isolated detonation sandbox with synthetic canary secrets, correlates findings into a 0–100 risk score, and explains dangers in plain English for beginners as well as technical telemetry for security engineers.

**Design Philosophy:**
- **Fail-Closed Guarantee:** On any syntax error, recursion/memory limit, AST node/time budget breach, missing Docker isolation (without explicit opt-in), sandbox crash, or watchdog timeout, the verdict is **`INCONCLUSIVE`** (treated as suspicious/non-clean, never silently `CLEAN`).
- **Honest Claims & Telemetry:** Uses `"No known indicators found (not a guarantee)"` for `CLEAN`, `"SLSA-inspired heuristic (not an official attestation)"` instead of formal SLSA claims, and explicitly stamps host-mode runs as `"NO ISOLATION"`.

---

## 2. Three-Stage Detection Pipeline (`POST /api/scan/code` & `POST /api/scan/package`)

Requests enter through `scan_raw_code` (`POST /api/scan/code`) or `scan_package_file` (`POST /api/scan/package`) in `backend/api/routes_scan.py` (mounted under `/api` in `backend/main.py`) and run `execute_security_pipeline(source_code, package_name)`:

### Stage 1: AST Static Analysis (`backend/engine/ast_analyzer.py`)
- Uses Python's `ast.NodeVisitor` rather than fragile regex matching.
- **Alias & Dynamic Resolution:** Resolves aliased imports (`import os as o`, `from subprocess import Popen as p`), `getattr()`, `__import__()`, and `importlib.import_module()`.
- **Constant Folding & Recursive Decoding:** Reconstructs split strings, `[::-1]` reversals, `"".join()`, `chr()`, `bytes([...])`, and recursively inspects Base64, Hex, zlib/gzip, ROT13, and single-byte XOR payloads up to `MAX_RECURSION_DEPTH = 3`.
- **Obfuscation & Attack Patterns:** Detects Trojan Source bidi override control characters (`SEC-BIDI-000`, CVE-2021-42574, while tolerating benign RTL text), typosquatting / combosquatting (`detect_combosquats`), `.pth` auto-exec hooks, compiled binaries inside sdists, and high Shannon entropy strings.
- **AST DoS Guards:** Caps visited AST nodes (`50,000`), total decoded bytes (`500,000`), recursion depth (`3`), and per-file AST time budget (`3.0s`) — failing closed cleanly on limit breach.

### Stage 2: Ephemeral Dynamic Detonation (`backend/engine/sandbox.py`)
- **Docker Mode (Default Production Path):** Runs untrusted code in ephemeral `python:3.12-slim` containers with `--network none`, `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,size=64m`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--pids-limit 50`, `--memory 128m` (`--memory-swap` equal), `--cpus 0.5`, non-root user, read-only sample mount, unique container name, and `finally` kill+remove cleanup.
- **Fail-Closed When Docker Is Missing:** Refuses execution by default with verdict `INCONCLUSIVE`. Host subprocess fallback (`WEAK_HOST_SUBPROCESS`) runs **only** if `SUPPLYSHIELD_ALLOW_WEAK_MODE=1` is explicitly set, and stamps every report/CLI/API/UI output with `"NO ISOLATION"`.
- **Runtime Hooks & Canaries:** Injects PEP 578 (`sys.addaudithook`) listeners (propagating into child Python processes and flagging `-I`/`-S` evasion spawns), sleep-skipping (`time.sleep`, `threading.Event.wait`, `asyncio.sleep`), environment-profile checks, per-scan unique decoy credentials (fake AWS keys / `~/.ssh/id_rsa`), and watchdog process-tree kill on timeout.

### Stage 3: Risk Scoring, MITRE Mapping & Optional AI Explanation
- **`backend/engine/risk_scorer.py`:** Computes weighted risk scores (`max * 0.75 + min * 0.25`) with severity floors (`CRITICAL >= 70`, `HIGH >= 40`, analysis/sandbox faults `>= 50` fail-closed), correlation bonuses for multi-stage exfiltration chains, and outputs verdicts: `CLEAN`, `SUSPICIOUS`, `INCONCLUSIVE`, `CRITICAL_MALICIOUS`.
- **`backend/engine/mitre_taxonomy.py`:** Verified MITRE ATT&CK dictionary mapping rules with technique names and one-line justifications.
- **`backend/services/ai_explain.py`:** Optional Gemini plain-English finding helper (`explain_finding(snippet)`), **off by default** unless `GEMINI_API_KEY` is set. Sends only short flagged code snippets (`<= 500` chars) and fails safely to `None` if unavailable or unconfigured.
- **`backend/engine/report_generator.py` & `backend/engine/ai_remediator.py`:** Generates JSON and HTML reports (strictly HTML-escaped via `html.escape`) plus deterministic offline remediation suggestions (`POST /api/scan/ai-fix`).

---

## 3. API Hardening, SQLite Audit Ledger & CLI

- **Gateway Security (`backend/main.py` & `backend/api/routes_scan.py`):**
  - `TrustedHostMiddleware` against DNS rebinding, strict CORS allowlist, bounded in-memory sliding-window `RateLimitMiddleware` (`MAX_TRACKED_IPS = 10_000`), and `asyncio.Semaphore` concurrency cap returning HTTP `503` when saturated.
  - CSRF header check requiring custom header (`X-API-Key` / `X-Requested-With` / `Authorization`) on multipart uploads.
  - Optional API key enforcement (`SUPPLYSHIELD_API_KEY`) on REST scan/history/report endpoints and `/ws/telemetry` / `/ws/scan` WebSockets (plus WebSocket `Origin` header validation).
  - Payload bounds (`200,000` chars on `/api/scan/code`, `512 KB` on `/api/scan/package`) returning HTTP `413`, and filename sanitization via `os.path.basename()`.
- **Tamper-Evident Audit Ledger (`backend/database.py`):**
  - Parameterized SQL queries only.
  - SHA-256 hash chaining (`prev_hash` + row fields -> `row_hash`), verified via `verify_audit_chain()` or `python backend/cli.py audit-verify`.
- **CLI (`backend/cli.py`):**
  - Supports `scan` (terminal / JSON / HTML outputs) and `audit-verify` with standardized CI/CD exit codes: `0` (`CLEAN`), `1` (`SUSPICIOUS` / `INCONCLUSIVE`), `2` (`CRITICAL_MALICIOUS`).
- **Additional Language Engine:** `backend/engine/javascript_analyzer.py` handles `package.json` lifecycle scripts and JS checks (`POST /api/scan/npm`).

---

## 4. Frontend Design & UX (`frontend/`)

Built with plain HTML5, CSS custom properties (`theme.css` + `styles.css`), and vanilla JavaScript (`app.js`) with zero CSS/JS frameworks and zero brand trademarks:
- **`frontend/theme.css`:** Defines typography (`-apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", Roboto, sans-serif`; `16px` body; `600` weight headings; `ui-monospace` code blocks), Light tokens (`#F5F5F7` background, `#FFFFFF` cards, `#1D1D1F` / `#6E6E73` text, `rgba(0,0,0,0.08)` borders, `#0071E3` accent), Dark tokens (`#000000` background, `#1C1C1E` cards, `#F5F5F7` / `#A1A1A6` text, `rgba(255,255,255,0.12)` borders, `#0A84FF` accent), automatic `@media (prefers-color-scheme: dark)` default with manual toggle, and WCAG AA contrast pairs with status colors (`#34C759` Safe, `#FF3B30` Suspicious, `#FF9500` Warning — always paired with text/icon labels).
- **`frontend/styles.css` & `frontend/index.html`:** Sticky translucent navigation bar (`backdrop-filter: blur(20px)`), segmented pill filters (for finding severities and scan history verdicts), rounded sticky-header findings tables without heavy borders, slide-in detail sheet (`.sheet-overlay`) with monospace `.code-snippet-block`, beginner preset examples (`Check a Safe Example`, `Test a Virus Example`, `Test Hidden Backdoor`), inline SVG empty/error illustrations, `160–220ms` ease transitions, and `@media (prefers-reduced-motion: reduce)`.
- **`frontend/app.js`:** Simple vs. Technical dual-mode toggle (`sessionStorage`), plain-English verdict sentences + step-by-step action guidance, HTML-escaping (`escapeHtml()`) on all dynamic DOM content, live WebSocket telemetry console, segmented filtering, slide-in detail sheets, optional `ai_explanation` rendering, and an interactive glossary + walkthrough tour.

---

## 5. Empirically Measured Results (No Fabricated Metrics)

1. **Tuned Synthetic Corpus (`benchmarks/evaluate.py`, `WEAK_HOST_SUBPROCESS` mode — 50 synthetic benign + 22 self-written malicious):**
   - Precision: **100.00%** (`22/22`, Wilson 95% CI `[85.13%, 100.00%]`) | Recall: **100.00%** (`22/22`) | F1: **1.0000** | FPR: **0.00%** (`0/50`)
   - AST p50 Latency: Small `<1KB` = `3.95 ms`, Medium `1–5KB` = `28.92 ms`, Large `>5KB` = `2595.75 ms` (guarded by `3.0s` AST timeout); Weak-mode full pipeline p50 = `337.63 ms` / p95 = `440.86 ms` (Docker mode latency not measured on Windows host).
2. **Real-World Validation (`README.md`, `benchmarks/RESULTS.md`, `benchmarks/REAL_PYPI_RESULTS.md`):**
   - **DataDog Inert PyPI Malware Subset (9 files / 5 packages):** File-level recall **3/9 (33.3%)**, package-level recall **3/5 (60.0%)**.
   - **Top-50 Real PyPI Sdists (1,086 `.py`/`.pth` files):** **76.0% FPR** (`38/50` packages flagged, Wilson 95% CI `[62.59%, 85.70%]`), documented honestly in `benchmarks/REAL_PYPI_RESULTS.md` and `LIMITATIONS.md`.
3. **Lightweight Student Eval (`eval/run_eval.py`, 20 synthetic samples: 10 benign + 10 suspicious):**
   - `TP=10, FP=0, FN=0, TN=10` (**Precision 100.00%**, **Recall 100.00%**).

---

## 6. Key Commands to Run Everything

```bash
# Run full backend pytest suite (113 tests)
python -m pytest backend/ -v

# Run frontend test suite (12 tests)
node tests_frontend/frontend.test.js

# Run lightweight 20-sample synthetic eval
python eval/run_eval.py

# Start FastAPI server locally (set SUPPLYSHIELD_ALLOW_WEAK_MODE=1 only on hosts without Docker)
python -m uvicorn --app-dir backend main:app --host 127.0.0.1 --port 8000
# Open dashboard: http://127.0.0.1:8000/dashboard

# Run DevSecOps CLI scan & verify SQLite audit chain
python backend/cli.py scan samples/DO_NOT_RUN/safe_math_pkg.py --fail-on CRITICAL
python backend/cli.py audit-verify
```

---

## 7. Next Planned Task (Discussed at Step 0, Pending Confirmation)
Earlier exploratory Step 0 outlined (without code changes yet): adding a root-level `pyproject.toml` + `cli.py` (`supplyshield start`, `supplyshield stop`, `supplyshield install <pkg>`, `supplyshield scan-requirements <requirements.txt>`), `.github/workflows/dependency-scan.yml`, mocked CLI pytest coverage, and README usage docs — ready to implement once approved.
