# SupplyShield Threat Model

> **Document Version:** 1.0.0  
> **Target System:** SupplyShield Autonomous Software Supply-Chain Security Engine  
> **Audience:** Security Architects, Academic Evaluators, Senior Code Reviewers  

---

## 1. System Overview & Scope

SupplyShield analyzes third-party Python packages and source snippets prior to installation to identify software supply-chain attacks (malicious code injected via dependency confusion, typosquatting, compromised maintainer accounts, or malicious package versions).

The system accepts untrusted source code and subjects it to multi-vector static and dynamic analysis:
1. **Static Analysis (AST & Regex):** Syntactic inspection, alias deobfuscation, constant evaluation, entropy measurement, and Trojan Source character detection.
2. **Dynamic Detonation Sandbox:** Execution in an isolated environment (Docker container with strict cgroups/namespaces, or subprocess sandbox with PEP 578 audit hooks and synthetic canaries).
3. **Risk Scoring & MITRE ATT&CK Mapping:** Unified heuristic risk evaluation yielding a composite score (0–100), SLSA assurance tier, and MITRE TTP taxonomy.

---

## 2. Protected Assets

| Asset ID | Description | Impact of Compromise |
| :--- | :--- | :--- |
| **A-1: Developer Workstation** | Host operating system running SupplyShield or developer IDE. | System compromise, persistent backdoor, malware infection. |
| **A-2: Cloud & Host Credentials** | Sensitive files (`~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`, tokens). | Lateral movement, cloud resource compromise, secret exfiltration. |
| **A-3: CI/CD Build Pipeline** | GitHub Actions runner or internal build server executing automated scans. | Poisoned build artifacts, compromised release pipeline. |
| **A-4: Audit Integrity** | SQLite audit database containing scan reports and compliance logs. | Tampering with security records, hiding malicious package detections. |

---

## 3. Adversary Profile & Threat Actors

| Actor Tier | Capabilities | Motives |
| :--- | :--- | :--- |
| **Script Kiddie / Opportunist** | Public reverse shell payloads, basic base64 encoding, copy-pasted stealers. | Low-effort credential harvesting, botnet enlistment. |
| **Targeted Supply-Chain Adversary** | Dynamic callable resolution (`getattr`, `__import__`), multi-layer nested encoding, logic bomb time delays, homoglyph substitution, setup install hooks. | Stealthy exfiltration of proprietary credentials, persistent backdoors in corporate networks. |
| **Nation-State / Advanced Actor** | Kernel exploits, 0-day sandbox breakouts, ctypes-based native memory manipulation, compiler-level trojans. | High-value espionage, critical infrastructure disruption. |

---

## 4. Attack Surfaces & Entrypoints

```
[Attacker Controlled]
        │
        ▼
  +──────────────────────────────────────────────+
  │ REST API Gate: /api/scan/code, /api/scan/package │
  │ CLI Tool: supplyshield scan <pkg>            │
  +──────────────────────┬───────────────────────+
                         │
         ┌───────────────┴───────────────┐
         ▼                               ▼
  [AST Parser]                  [Detonation Sandbox]
  • Input Size Bomb              • Syscall / OS Escapes
  • ReDoS in Regex Patterns      • Canary Tampering
  • Recursion Bombs              • Watchdog Evasion (Sleep Loops)
```

1. **REST Endpoints (`/api/scan/code`, `/api/scan/package`):**
   - Untrusted file payloads up to 512KB.
   - Malicious package names containing directory traversal sequences (`../../etc/passwd`).
   - Stored XSS via malicious strings in code comments or finding titles rendered in HTML reports.
2. **Static AST Traversal:**
   - Deeply nested abstract syntax trees designed to cause stack overflow (RecursionError).
   - Massive Base64 strings triggering quadratic memory allocation during recursive decoding.
3. **Dynamic Detonation Environment:**
   - Untrusted sample execution attempting host filesystem escape, subprocess spawning, and outbound socket connections.

---

## 5. Security Boundaries & Countermeasures

### 5.1 Gateway, Transport & Localhost Security
- **DNS Rebinding Defense:** Enforced via Starlette `TrustedHostMiddleware`. Requests with forged or non-whitelisted `Host` headers are rejected with HTTP 400, defeating DNS rebinding attacks targeting local developer services.
- **Localhost CSRF & Drive-by Attack Defense:** Any multipart form submission (`/api/scan/package`) initiated from a browser context must include a custom header (`X-Requested-With: XMLHttpRequest` or `X-API-Key`). Standard HTML `<form>` POSTs generated cross-site cannot attach custom headers and are blocked with HTTP 403 Forbidden.
- **WebSocket Attack Surface Hardening:** Both `/ws/telemetry` and `/ws/scan` endpoints validate incoming `Origin` headers against `ALLOWED_WS_ORIGINS`. Cross-origin connections from unauthorized websites are severed during the HTTP handshake (HTTP 403). Authentication via API key is verified before processing scan traffic, and dedicated WebSocket rate limiting and concurrency semaphores prevent event loop saturation.
- **Rate Limiter Memory Bounding:** The gateway rate limiter bounds tracking state to `MAX_TRACKED_IPS = 10,000` entries, automatically pruning inactive IPs older than 10 minutes. Spoofed `X-Forwarded-For` client headers are strictly ignored unless `TRUSTED_PROXY=True` is enabled in configuration.
- **Concurrency & Event Loop Protection:** File detonations run in dedicated worker threads (`asyncio.to_thread`), preventing CPU-bound sandbox execution from stalling the FastAPI event loop. Concurrency is throttled by a global semaphore (`MAX_CONCURRENT_SCANS=4`); incoming requests above capacity receive HTTP 503 Service Unavailable.

### 5.2 Sandbox Isolation Boundary
- **Tier 1: Hardened Docker Sandbox (Mandatory Production Mode)**
  - Docker container running `python:3.12-slim` as non-root user (`UID 1000:1000`).
  - `--network none`: zero outbound network interface access; loopback only.
  - `--read-only` root filesystem; only `/tmp` writable as temporary `tmpfs` (`size=64m,noexec,nosuid`).
  - `--cap-drop ALL`, `--security-opt no-new-privileges`.
  - Resource isolation: `--pids-limit 50`, `--memory 128m`, `--memory-swap 128m` (equal memory and swap preventing swap exhaustion), `--cpus 0.5`.
  - Strict sample isolation: sample mounted as a single read-only file; unique container name per execution (`supplyshield_sandbox_<uuid>`).
  - Process cleanup: container termination and removal (`docker rm -f`) guaranteed inside a Python `finally:` block.
- **Tier 2: Host Subprocess Sandbox (Weak Fallback Mode)**
  - **Refusal by Default:** When Docker is absent, SupplyShield strictly refuses execution, returning verdict `INCONCLUSIVE` (fail-closed).
  - Executed ONLY if `SUPPLYSHIELD_ALLOW_WEAK_MODE=1` is explicitly configured. Every report, API response, CLI run, and UI view clearly flags output as `[NO ISOLATION (Host Mode)]`.
  - Synthetic Canaries: Generates unique cryptographically randomized nonces per scan for dummy AWS access keys (`canary_<nonce>`) and SSH keys (`id_rsa`).
  - Runtime Python Audit Hooks (PEP 578): monitors `open`, `socket.connect`, `socket.bind`, `socket.getaddrinfo`, `subprocess.Popen`, `os.system`, `os.exec*`, `ctypes.dlopen`.
  - Sleep-Skipping Harness: dynamically patches `time.sleep()`, `threading.Event().wait()`, and `select.select()` to 0.05s max.
  - Process Tree Termination: uses `taskkill /F /T /PID` (Windows) and `os.killpg` (Unix) to terminate child process trees upon timeout.

### 5.3 Audit Ledger Cryptographic Integrity
- **Tamper-Evident SHA-256 Hash Chaining:** Every audit record in `database.py` computes a cryptographic block hash: `SHA-256(prev_hash + package_name + verdict + score + findings_json + timestamp)`.
- **Integrity Verification:** The audit trail can be verified at any time via CLI (`python cli.py audit-verify`) or programmatically via `verify_audit_chain()`. Any retroactive modification, row deletion, or ledger injection breaks the hash sequence and is instantly detected.
- **SQL Injection Resistance:** 100% of SQLite database queries use parameterized placeholders (`?`). String concatenation, f-strings, and format strings are strictly forbidden in database query routines.
- **Data Redaction & Privacy:** Configurable via `AUDIT_STORE_FULL_SOURCE`. When disabled (default for production privacy), SupplyShield stores only package metadata, cryptographic hashes, and detected indicators, redacting raw proprietary source code from disk.

---

## 6. Threat Matrix: What SupplyShield Protects Against vs Cannot

| Threat Scenario | Protected? | Defense Mechanism |
| :--- | :---: | :--- |
| **Credential Harvesting (.aws, .ssh, .env)** | ✅ YES | AST `SEC-CRED-005` detects targeted paths; Sandbox canaries catch dynamic file read attempts. |
| **Reverse Shells (sh, bash, python socket, powershell)** | ✅ YES | AST `SEC-SYS-002` flags subprocess calls; Sandbox audit hook intercepts `socket.connect` & `subprocess.Popen`. |
| **Obfuscated / Multi-Layer Payloads** | ✅ YES | Recursive AST constant folding (up to depth 3) extracts inner Python payloads from base64/hex/rot13/zlib. |
| **Trojan Source (CVE-2021-42574)** | ✅ YES | Bidirectional unicode overrides (RLI, LRI, RLO) detected before AST compilation (`SEC-BIDI-000`). Legitimate RTL comments permitted without FP. |
| **Typosquatting & Combosquatting** | ✅ YES | Edit-distance checks and prefix/suffix combosquat rules (`python-requests`, `requests-utils`) against top 100 packages. |
| **Logic Bomb Time Evasion (`time.sleep`)** | ✅ YES | AST flags delays >= 30s; Sandbox sleep-skipping fast-forwards `time.sleep`, `Event().wait`, and `select.select`. |
| **DNS Rebinding & Localhost CSRF** | ✅ YES | `TrustedHostMiddleware` blocks bad Host headers; custom CSRF headers (`X-Requested-With`) block drive-by multipart POSTs. |
| **Cross-Origin WebSocket Hijacking** | ✅ YES | Origin allowlist validation on `/ws/telemetry` & `/ws/scan` handshakes; API key enforcement. |
| **Audit Ledger Tampering** | ✅ YES | SHA-256 blockchain-style hash chaining detects any modified, deleted, or inserted audit records. |
| **AST / Decompression Denial of Service** | ✅ YES | Node budget (50k nodes), byte budget (500k bytes), recursion depth guard, and fail-closed `INCONCLUSIVE` verdict on `RecursionError` or syntax faults. |
| **Native C-Extension / ctypes Bypasses in Host Mode** | ❌ NO | Host subprocess mode cannot intercept direct C syscalls or `ctypes` without kernel containerization. Default configuration refuses detonation. |
| **Busy-Wait Time Evasion (`while time.time() < t: pass`)** | ⚠️ PARTIAL | Sleep-skipping cannot fast-forward CPU-bound busy loops; the 10.0s watchdog kills the process with `TIMEOUT_KILLED` and assigns `INCONCLUSIVE` (SUSPICIOUS). |
| **Malicious Packages Without a Published Advisory** | ✅ YES | SupplyShield does not rely on CVE blacklists; it evaluates behavioral heuristics and execution telemetry in real time. |
| **Parser Syntax Faults / Malformed Code** | ✅ YES | Any `SyntaxError` or parsing exception triggers a fail-closed `INCONCLUSIVE` verdict (score 50, action `MANUAL_REVIEW_REQUIRED`), never `CLEAN`. |

