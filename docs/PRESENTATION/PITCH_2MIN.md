# 2-Minute Spoken Pitch (Hinglish & English)

> **Ground Rule Notice:** Every metric cited below matches `benchmarks/RESULTS.md` (`72 labeled synthetic samples` + DataDog/Top-50 PyPI real-world studies).

---

## Part A: Spoken Hinglish Version (Natural, viva & presentation friendly)

"Namaste! Aaj kal software development mein lagbhag 90% code open-source packages (jaise PyPI aur npm) se aata hai. Problem yeh hai ki attackers packages ke andar sneaky malicious code inject kar dete hain—jaise obfuscated reverse shells, credential stealers, ya setup.py install hooks—jo standard linters aur vulnerability scanners catch nahi kar paate, kyunki unme koi known CVE number nahi hota.

Is problem ko solve karne ke liye maine develop kiya hai **SupplyShield**—ek autonomous software supply-chain security scanner jo untrusted code ko developer ke machine pe install hone se pehle analyze aur neutralize karta hai.

Mera system **3 key stages** mein kaam karta hai:
1. **Stage 1 (AST Static Engine):** Sabse pehle code ka Abstract Syntax Tree parse hota hai. Hum import aliasing resolve karte hain, constant-folded strings decode karte hain, aur Trojan Source bidi ya homoglyph characters detect karte hain.
2. **Stage 2 (Dynamic Ephemeral Sandbox):** Code ko isolated sandbox environment mein execute kiya jata hai zero network access ke saath. Agar sample time-based evasion attempt karta hai (jaise `sleep(100)`), toh hamara custom hook use fast-forward kar deta hai, aur file/socket canaries tamper detect karte hi process tree ko kill kar deti hain.
3. **Stage 3 (Risk Scoring & Telemetry):** Static aur dynamic findings ko MITRE ATT&CK techniques se map karke unified risk score (0-100) calculate hota hai, aur WebSocket ke through live dashboard pe visualize hota hai.

**Measured Result:** Maine ise **72 labeled synthetic samples** (`50` synthetic benign + `22` self-written attack vectors) pe benchmark kiya jahan precision aur recall **100.00%** raha (Wilson 95% CI `[85.13%, 100.00%]`), aur small-file AST median latency **3.95 ms** hai (`WEAK_HOST_SUBPROCESS` full pipeline p50 = **337.63 ms**). Honest validation ke liye maine real DataDog samples (`3/5` package detections) aur Top-50 real PyPI sdists (`76.0%` false-positive rate) par bhi test karke results openly document kiye hain. Plus flagged snippets ke liye optional **Gemini API** plain-English explainer (`backend/services/ai_explain.py`) bhi add kiya hai.

**Honest Limitation:** Engine abhi prototype stage mein hai. Agar Docker present nahi hota, toh yeh Python-level audit hooks ke through host fallback mode mein chalta hai jo kernel-level container jitna isolated nahi hota. Dusra, CPU-bound busy-wait loops ko fast-forward nahi kiya ja sakta aur wo 10s watchdog timeout hit karte hain.

**What I Learned:** Maine sikha ki compiler internals (AST parsing) aur OS-level isolation (signals, namespaces, process trees) ko balance karke automated DevSecOps pipeline kaise design ki jaati hai jo developers ka flow break kiye bina real threats catch kare."

---

## Part B: English Version (Formal & Recruiter Interview Ready)

"Hello! In modern software engineering, over 90% of an application's codebase is made up of third-party dependencies from registries like PyPI and npm. The critical vulnerability today isn't just known unpatched CVEs—it is active supply-chain malware: attackers publishing packages with obfuscated reverse shells, credentials stealers, or malicious `postinstall` hooks that trigger the moment a developer types `pip install`.

To tackle this, I engineered **SupplyShield**—an automated supply-chain malware analysis pipeline that inspects untrusted packages *before* they can compromise a build environment or developer workstation.

The engine executes in **three core stages**:
1. **Stage 1: AST Static Engine.** Rather than relying on naive regex or signature matching, it compiles the code into an Abstract Syntax Tree (AST), tracking import aliases, folding concatenated strings, resolving dynamic callables (`getattr`, `__import__`), and catching Trojan Source bidirectional overrides (CVE-2021-42574).
2. **Stage 2: Dynamic Ephemeral Sandbox.** The package is executed in a network-isolated environment with synthetic canaries and audit hooks (PEP 578). If malware attempts time-delay evasion via `time.sleep()`, our runtime hook intercepts and skips the delay instantly, while canary tampering triggers an immediate process-tree SIGKILL.
3. **Stage 3: MITRE ATT&CK Risk Scoring & Live Telemetry.** Static and dynamic indicators are mapped to standardized MITRE techniques, scored using a weighted non-linear model with severity floors, and streamed over WebSockets to an interactive SOC dashboard.

**One Measured Result:** Evaluated on **72 labeled synthetic samples** (`50` synthetic benign modules + `22` self-written attack vectors) in guarded host mode, SupplyShield achieved **100.00% precision and recall** (Wilson 95% CI `[85.13%, 100.00%]`), with small-file AST p50 of **3.95 ms** and full-pipeline p50 of **337.63 ms**. We also measured **3/5 package detections** on inert DataDog malware files and honestly disclosed a **76.0% false-positive rate** across Top-50 real PyPI sdists, alongside an optional **Gemini API** snippet explainer (`backend/services/ai_explain.py`).

**Honest Limitation:** This is an educational prototype, not an enterprise antivirus. When Docker daemon is unavailable, the fallback mode relies on Python `sys.addaudithook`, which cannot block raw C-extension or kernel-level escapes. Additionally, payloads with dynamic decoding beyond depth 3 are bounded to prevent AST decompression bombs.

**What I Learned:** I gained deep practical experience in compiler internals, process management and isolation boundaries, and designing low-latency security tools that integrate smoothly into CI/CD workflows."
