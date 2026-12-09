# SupplyShield - 10-Minute Pre-Demo Operational Checklist

> **Purpose:** Use this checklist T-10 minutes before walking into a viva, recruiter interview, or live presentation to ensure zero technical surprises.

---

## T-10 Minutes: System & Environment Setup
- [ ] **1. Power & Battery:** Plug laptop into AC power. Disable sleep/hibernate timeout.
- [ ] **2. Notifications & Distractions:**
  - Turn Windows Focus Assist / "Do Not Disturb" to **ON**.
  - Close WhatsApp, Slack, Discord, Telegram, Teams, and Outlook.
  - Close extraneous browser tabs and personal folders.
- [ ] **3. Terminal & Shell Preparation:**
  - Open terminal (PowerShell / Bash) with high contrast font (`JetBrains Mono` or `Consolas`, size 16pt).
  - Clear terminal buffer (`cls` or `clear`).
  - Verify working directory: `cd <repo-root>`.

---

## T-7 Minutes: Services & Docker Detonation Layer
- [ ] **4. Docker Daemon Status:**
  - Launch Docker Desktop.
  - Verify container engine: `docker ps`.
  - *(Note: If Docker is not running, SupplyShield FAILS CLOSED with verdict `INCONCLUSIVE` by default. For local demos without Docker, explicitly set `$env:SUPPLYSHIELD_ALLOW_WEAK_MODE="1"` in PowerShell before starting Uvicorn — the UI will show a red `NO ISOLATION (Host Mode)` badge, which demonstrates the fail-closed security guarantee!)*
- [ ] **5. Start Backend Server:**
  - Command (from repo root):
    ```powershell
    $env:SUPPLYSHIELD_ALLOW_WEAK_MODE="1"
    python -m uvicorn --app-dir backend main:app --host 127.0.0.1 --port 8000
    ```
  - Look for terminal confirmation:
    - `[+] SupplyShield AST static analyzer initialized.`
    - `[+] Ephemeral dynamic execution sandbox initialized.`
    - `[+] Risk scoring & ATT&CK correlation engine initialized.`
    - `[+] SQLite audit ledger initialized and ready.`

---

## T-5 Minutes: Frontend & Health Sanity Check
- [ ] **6. Open Dashboard in Browser:**
  - Navigate to: `http://127.0.0.1:8000/dashboard` (or `http://localhost:8000/dashboard`).
  - Set browser zoom to 100% and hide the bookmarks bar (`Ctrl + Shift + B`).
  - Verify the header badges:
    - **Engine Status:** `READY` (Green).
    - **WebSocket:** `CONNECTED` (Green).
- [ ] **7. Verify API Health Endpoint:**
  - Open a separate tab or run in terminal:
    ```bash
    curl http://127.0.0.1:8000/api/health
    ```
  - Confirm HTTP 200 response with `"status": "HEALTHY"`.

---

## T-3 Minutes: Warm-Up Dry Run
- [ ] **8. Run 1 Clean Dry-Run Scan:**
  - In the dashboard, click **Preset: "Safe Package"**.
  - Click **"Scan code"**.
  - Confirm: Score `0 / 100`, Verdict: `CLEAN` (`Looks safe`), stepper finishes cleanly.
- [ ] **9. Clean History Ledger for Fresh Presentation:**
  - If you ran test scans earlier, run:
    ```bash
    # Windows:
    scripts\demo_reset.bat
    # Linux/macOS:
    bash scripts/demo_reset.sh
    ```
  - Refresh browser (`Ctrl + F5`) so the scan history table is clean.

---

## T-1 Minute: Offline Fail-Safe Backups
- [ ] **10. Keep Offline Backups Ready:**
  - Have static screenshots ready in background: `docs/screenshots/` (SOC dashboard, critical finding, terminal execution).
  - Have fallback demo recording video file open in VLC/Media Player paused at 00:00.
  - If the live network drops or the server port is occupied, switch seamlessly to the video/screenshots without panic.
