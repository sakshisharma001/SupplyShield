# SupplyShield - Demo Video Script & Shot List (2–3 Minutes)

> **Document Type:** Screen Recording Director's Script & Shot List  
> **Target Duration:** 2 minutes 45 seconds  
> **Key Scenarios Covered:** Safe Sample, Malicious Sample, Evasive Sample, Sandbox Tripwire/Block, Report Export, CI/CD Pipeline Block.

---

## 1. Pre-Recording Checklist (10 Minutes Prior)

- [ ] **Desktop & Workspace:**
  - Close Slack, Discord, WhatsApp, email, and turn on Windows "Do Not Disturb" / Focus Assist.
  - Set browser resolution to 1920x1080 (100% zoom) with bookmarks bar hidden (`Ctrl+Shift+B`).
  - Terminal font size set to 16pt (e.g. JetBrains Mono / Cascadia Code) with high contrast.
- [ ] **Service Readiness:**
  - Backend running: `python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000`
  - Dashboard verified at: `http://127.0.0.1:8000/dashboard` (status badge: "ENGINE READY", WebSocket: "CONNECTED").
  - Docker Desktop started (if demonstrating container mode; otherwise verify fallback mode banner displays cleanly).
- [ ] **Reset History:**
  - Run `scripts/demo_reset.bat` (or `scripts/demo_reset.sh`) to ensure scan ledger starts clean.
- [ ] **Fallback Video & Assets:**
  - Keep a pre-recorded `.mp4` backup and static screenshot gallery (`docs/screenshots/`) open in tabs in case of live recording glitches.

---

## 2. Shot-by-Shot Timeline & Teleprompter

### Scene 1: Introduction & Architecture (0:00 – 0:25)
* **Visual:** Browser showing `http://127.0.0.1:8000/dashboard`. Smooth hover over the 3-step beginner banner ("Step 1: Paste/Upload Code -> Step 2: Automated Pipeline -> Step 3: Clear Verdict").
* **Click Action:** Click "Simple View" to highlight beginner-friendly presentation, then toggle to "Technical View".
* **Voiceover / Spoken Script:**  
  *"Welcome! This is SupplyShield, a software supply-chain security scanner designed to detect malicious open-source packages before they install on developer systems. Modern dependency attacks evade CVE databases because they have no published advisory yet. SupplyShield solves this by combining AST static analysis, an isolated dynamic sandbox, and MITRE ATT&CK risk scoring."*

---

### Scene 2: Safe Sample Demonstration (0:25 – 0:50)
* **Visual:** Code Input Box.
* **Click Action:**
  1. Click **Preset: "Safe Package"** (loads benign math helper).
  2. Click **"Run Full Analysis"** button.
  3. Watch the WebSocket Stepper: Static AST -> Dynamic Sandbox -> Risk Scorer light up green.
* **Visual Result:** Radial gauge shows **Score: 0 / 100**, Verdict: **CLEAN (`Looks safe`)**. Message displays: *"No known indicators found (not a guarantee)."*
* **Voiceover / Spoken Script:**  
  *"Let's start with a normal, benign utility package. In a few milliseconds, the AST parser analyzes all nodes and validates imports. The sandbox confirms no untrusted system calls or canary triggers. The engine returns a CLEAN verdict with score zero."*

---

### Scene 3: Malicious Sample (Credential Stealer / Backdoor) (0:50 – 1:20)
* **Visual:** Code Input Box.
* **Click Action:**
  1. Click **Preset: "Credential Stealer"** (loads sample attempting to read AWS/SSH environment keys and exfiltrate over socket).
  2. Click **"Run Full Analysis"**.
* **Visual Result:** Radial gauge shifts red to **Score: 90 / 100**, Verdict: **CRITICAL MALICIOUS**. Live terminal displays flagged hooks (`T1552.001 - Unsecured Credentials`, `T1071 - Exfiltration Over C2`).
* **Voiceover / Spoken Script:**  
  *"Now let's submit an active credential harvester disguised as a utility. Notice how fast SupplyShield detects it. The AST engine resolves obfuscated dynamic access to environment variables, while the sandbox catches the attempted outbound socket connection. Both vectors correlate into a critical score of 90, mapped directly to MITRE ATT&CK techniques T1552 and T1071."*

---

### Scene 4: Dynamic Evasion & Sandbox Tripwire Interception (1:20 – 1:50)
* **Visual:** Code Input Box.
* **Click Action:**
  1. Click **Preset: "Obfuscated Backdoor"** (contains `time.sleep(120)` delay followed by layered Base64 `eval()`).
  2. Click **"Run Full Analysis"**.
* **Visual Result:** Live terminal shows instant execution: `[SANDBOX] DYN-SLEEP-001 intercepted sleep(120s) -> skipped to 0.001s`. Process attempts canary file access, triggering `[CANARY TRIGGER] CANARY-FILE-TRIPWIRE -> SIGKILL sent to process tree`.
* **Voiceover / Spoken Script:**  
  *"Attackers often introduce long delays like `sleep(120)` to evade automated scanners that timeout after 10 seconds. Watch how SupplyShield handles this: our sandbox hook intercepts the sleep call and fast-forwards it in under a millisecond. When the decrypted payload then attempts to touch synthetic canary tokens, our tripwire triggers an immediate process-tree kill. The evasive payload is caught and neutralized in real time."*

---

### Scene 5: Compliance Report Export & Audit Trail (1:50 – 2:15)
* **Visual:** Action Guidance and Export Buttons.
* **Click Action:**
  1. Click **"Export JSON"** (downloads structured machine-readable JSON artifact).
  2. Click **"Download HTML Report"** (opens styled executive report with zero stored XSS).
* **Visual Result:** Clean HTML report displaying executive summary, MITRE ATT&CK table, and SLSA provenance assessment.
* **Voiceover / Spoken Script:**  
  *"Every scan produces an audit-ready trail. Security engineers can export a machine-readable JSON object for SIEM integration or a human-readable HTML executive report. All dynamic snippets and user code are sanitized against Stored XSS, making it enterprise compliance ready."*

---

### Scene 6: CI/CD Enforcement & Terminal Demo (2:15 – 2:40)
* **Visual:** Terminal window running SupplyShield CLI.
* **Action:**
  1. Run command:  
     `python -m backend.cli scan samples/DO_NOT_RUN/reverse_shell.py --format terminal`
  2. Terminal displays colored verdict box: `VERDICT: CRITICAL_MALICIOUS (Score: 88)`, and exits with code `2`.
  3. Show the GitHub Actions workflow file: `.github/workflows/supplyshield-security-audit.yml`.
* **Voiceover / Spoken Script:**  
  *"Beyond the dashboard, SupplyShield functions as a zero-friction CLI tool for automated pull request checks. Here in the terminal, scanning a suspicious reverse shell returns a non-zero exit code of 2, instantly failing the GitHub Actions build before poisoned code can merge into production."*

---

### Scene 7: Conclusion & Limitations (2:40 – 2:55)
* **Visual:** Switch back to Dashboard overview showing scan history ledger.
* **Voiceover / Spoken Script:**  
  *"Across our 72-sample synthetic benchmark, SupplyShield achieves 100% precision and recall (Wilson 95% CI: 85%–100%), and also catches 3 of 5 real PyPI malware packages in our static DataDog subset. At the same time, testing 50 real top PyPI packages exposed a 76% false-positive rate due to build/test scripts—which proves why honest evaluation and fail-closed Docker isolation matter. Thank you!"*
