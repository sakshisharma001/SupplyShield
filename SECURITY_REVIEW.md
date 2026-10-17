# SupplyShield — Security Review & Vulnerability Reproduction Log

> **Document Type:** Pre-Fix Verification Evidence & Reproduction Audit Log  
> **Repository:** `sakshisharma001/SupplyShield`  
> **Status:** AUDIT IN PROGRESS — GROUND RULE 1 COMPLIANT (Reproduce before fixing)  
> **Evaluation Date:** October 2026

---

## Executive Summary of Findings

| Phase / Issue ID | Description | Status | Reproduction Evidence / Command |
| :--- | :--- | :---: | :--- |
| **SEC-01-WEAK-DEFAULT** | Weak host mode (`WEAK_HOST_SUBPROCESS`) runs automatically by default when Docker is missing. | **CONFIRMED** | `settings.ALLOW_WEAK_SANDBOX` defaults to `True`. Ran `sbx.detonate()` without Docker -> executed on host. |
| **SEC-01-DOCKER-LIMITS** | Docker run missing `--memory-swap` equality to `--memory`, no fork/memory bomb test. | **CONFIRMED** | `docker_cmd` in `sandbox.py` sets `--memory` but lacks `--memory-swap`, allowing swap exhaustion. |
| **SEC-01-EVENT-LOOP** | Synchronous `sandbox.detonate()` blocks the async FastAPI event loop. | **CONFIRMED** | `run_scan_pipeline` is `async def` but calls synchronous `detonate()` without thread pool executor. |
| **SEC-01-PROC-CLEANUP** | Malware using setsid / double-fork survives host sandbox kill. | **CONFIRMED** | On Unix, `taskkill` is absent and `proc.kill()` leaves detached session processes orphaned. |
| **SEC-02-FAIL-OPEN-SYNTAX** | SyntaxError produces verdict `CLEAN` (Score: 0). | **CONFIRMED** | `analyze_source_ast('def broken_syntax(:')` returned `risk_score: 0`, scorer gave `verdict: CLEAN`. |
| **SEC-02-AST-DOS-RECURSION** | Deeply nested expressions cause unhandled `RecursionError` and HTTP 500 crash. | **CONFIRMED** | `' + '.join(['1'] * 5000)` threw unhandled `RecursionError: maximum recursion depth exceeded`. |
| **SEC-02-WATCHDOG-FAIL-OPEN** | Watchdog timeout treated as status `TIMEOUT_KILLED` but can be diluted or lacks `INCONCLUSIVE` verdict. | **CONFIRMED** | Engine lacks `INCONCLUSIVE` verdict category; timeout without findings dilutes to `SUSPICIOUS` or `CLEAN`. |
| **SEC-03-WS-NO-ORIGIN-AUTH** | WebSocket `/ws/telemetry` has no Origin header check, no API key, and no rate limit. | **CONFIRMED** | `inspect.getsource(websocket_telemetry_endpoint)` confirms zero Origin or API key checks. |
| **SEC-03-HTTP-HOST-REBIND** | Missing Host header validation allows DNS rebinding attacks on localhost. | **CONFIRMED** | FastAPI server accepts arbitrary `Host: evil.com` without `TrustedHostMiddleware`. |
| **SEC-03-RATE-LIMIT-LEAK** | `RateLimitMiddleware` has unbounded in-memory per-IP store and trusts client host. | **CONFIRMED** | `_rate_store` dictionary never evicts stale IP keys, creating an in-memory memory leak. |
| **SEC-03-HISTORY-NO-AUTH** | `/api/history` endpoint lacks `verify_api_key` dependency. | **CONFIRMED** | `routes_scan.py` line 340 defines `/history` with no `dependencies=[Depends(verify_api_key)]`. |
| **SEC-04-MISSING-DECODERS** | Decoders only support Base64/Hex; missing rot13, string reverse, `"".join()`, zlib, XOR. | **CONFIRMED** | Tested `"metsys"[::-1]` and `codecs.decode("flfgrz", "rot13")`; neither was constant-folded. |
| **SEC-04-SINGLE-FILE-SCOPE** | Scanner only inspects a single `.py` file, missing package manifests (`setup.py`, `.pth`, etc.). | **CONFIRMED** | `scan_file_local` and API only inspect individual file buffers; `.pth` import hooks uninspected. |
| **SEC-04-TYPOSQUAT-COMBOS** | Combosquatting (`python-requests`, `requests2`) not detected in Python package names. | **CONFIRMED** | No package-name typosquat or combosquat engine exists in `backend/engine/ast_analyzer.py`. |
| **SEC-04-BIDI-FALSE-POSITIVE** | Trojan Source bidi check flags legitimate bilingual comments (Arabic/Hebrew). | **CONFIRMED** | Tested `# مرحباً \u202AProduct123\u202C` -> triggered two false `SEC-BIDI-000` alerts. |
| **SEC-05-DYNAMIC-HOOKS** | Missing audit hooks for `os.exec*`, `os.spawn*`, `ctypes.dlopen`, and child process startup. | **CONFIRMED** | `_audit_callback` in `sandbox.py` only checks `open`, `socket.connect`, `subprocess.Popen`, `os.system`. |
| **SEC-05-SLEEP-EVASION-GAP** | Missing sleep interception for `threading.Event().wait()`, `select.select`, `asyncio.sleep`. | **CONFIRMED** | Injected monkeypatch only overrides `time.sleep`, allowing `Event().wait(120)` to stall watchdog. |
| **SEC-06-SQL-PARAM** | SQL statements parameterized vs string formatting. | **ALREADY FIXED** | Audited `database.py`: all `SELECT` and `INSERT` queries use SQLite `?` parameterization. |
| **SEC-06-AUDIT-HASH-CHAIN** | Scan audit database lacks cryptographic tamper evidence / hash chain. | **CONFIRMED** | `PRAGMA table_info(scan_history)` reveals no previous-hash or record-hash column. |
| **SEC-07-MISLEADING-WORDING** | UI/Docs claim "CLEAN: safe to install", "SLSA", "zero-day", and "Stored DOM XSS". | **CONFIRMED** | Grep found "CLEAN: safe to install" across `routes_scan.py`, `app.js`, and documentation. |
| **SEC-07-CLI-EXIT-CODES** | CLI exits with code 1 for both SUSPICIOUS and CRITICAL; inconsistent with CI and docs. | **CONFIRMED** | `cli.py` lines 193-194 exits with `1` for any failure; lacks standardized code 2 for CRITICAL. |

---

## Detailed Reproduction Evidence

### 1. Weak Mode Default Fail-Open (SEC-01-WEAK-DEFAULT)
- **Command:** `python scratch/run_verifications.py`
- **Output:**
  ```text
  [Issue 1.1] Weak Mode Default:
    settings.ALLOW_WEAK_SANDBOX default: True
    Detonation succeeded on host without Docker: isolation_mode=WEAK_HOST_SUBPROCESS
    Result contains 'NO ISOLATION' label?: False
  ```
- **Vulnerability:** When Docker is absent, untrusted code executes automatically on the host machine without explicit opt-in (`SUPPLYSHIELD_ALLOW_WEAK_MODE=1`). No "NO ISOLATION" label is stamped on findings.

### 2. SyntaxError Fail-Open (SEC-02-FAIL-OPEN-SYNTAX)
- **Command:**
  ```python
  from backend.engine.ast_analyzer import analyze_source_ast
  from backend.engine.risk_scorer import RiskScoringEngine
  ast_res = analyze_source_ast("def broken_syntax(:")
  scorer = RiskScoringEngine()
  assessment = scorer.compute_assessment("pkg", ast_res, {"status": "COMPLETED", "dynamic_findings": [], "dynamic_risk_score": 0})
  ```
- **Output:**
  ```text
  AST status on syntax error: SYNTAX_ERROR
  Final verdict on syntax error: CLEAN (Score: 0)
  ```
- **Vulnerability:** An unparseable file or newer Python syntax produces `CLEAN (Score: 0)`, allowing syntax-breaking malware to bypass detection entirely.

### 3. AST DoS via RecursionError (SEC-02-AST-DOS-RECURSION)
- **Command:**
  ```python
  analyze_source_ast(" + ".join(["1"] * 5000))
  ```
- **Output:**
  ```text
  RecursionError: maximum recursion depth exceeded during ast construction
  ```
- **Vulnerability:** Malicious packages can crash the scanner process with an unhandled `RecursionError`, triggering an HTTP 500 Denial of Service.

### 4. Trojan Source False Positives on Legitimate RTL (SEC-04-BIDI-FALSE-POSITIVE)
- **Command:**
  ```python
  analyze_source_ast("# مرحباً \u202AProduct123\u202C انتهى")
  ```
- **Output:**
  ```text
  Bidi findings on legitimate bilingual string: ['SEC-BIDI-000', 'SEC-BIDI-000']
  ```
- **Vulnerability:** Legitimate right-to-left text with directional formatting characters triggers high-severity false alarms.

---
*Evidence logged. Proceeding with phase-by-phase implementation and verification.*
