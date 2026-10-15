# 2-Minute Spoken Pitch (Hinglish & English)

> **Ground Rule Notice:** Every metric cited below is extracted directly from the verified benchmark in `benchmarks/RESULTS.md` (evaluated across 72 real Python packages on commit `327cab8b`).

---

## Part A: Spoken Hinglish Version (Natural, viva & presentation friendly)

"Namaste! Aaj kal software development mein lagbhag 90% code open-source packages (jaise PyPI aur npm) se aata hai. Problem yeh hai ki attackers packages ke andar sneaky malicious code inject kar dete hain—jaise obfuscated reverse shells, credential stealers, ya setup.py install hooks—jo standard linters aur vulnerability scanners catch nahi kar paate, kyunki unme koi known CVE number nahi hota.

Is problem ko solve karne ke liye maine develop kiya hai **SupplyShield**—ek autonomous software supply-chain security scanner jo untrusted code ko developer ke machine pe install hone se pehle analyze aur neutralize karta hai.

Mera system **3 key stages** mein kaam karta hai:
1. **Stage 1 (AST Static Engine):** Sabse pehle code ka Abstract Syntax Tree parse hota hai. Hum import aliasing resolve karte hain, constant-folded strings decode karte hain, aur Trojan Source bidi ya homoglyph characters detect karte hain.
2. **Stage 2 (Dynamic Ephemeral Sandbox):** Code ko isolated sandbox environment mein execute kiya jata hai zero network access ke saath. Agar sample time-based evasion attempt karta hai (jaise `sleep(100)`), toh hamara custom hook use fast-forward kar deta hai, aur file/socket canaries tamper detect karte hi process tree ko kill kar deti hain.
3. **Stage 3 (Risk Scoring & Telemetry):** Static aur dynamic findings ko MITRE ATT&CK techniques se map karke unified risk score (0-100) calculate hota hai, aur WebSocket ke through live dashboard pe visualize hota hai.

**Measured Result:** Maine ise 72 real packages pe benchmark kiya (50 PyPI clean libraries + 22 attack vectors). Engine ne achieve kiya **94.44% detection accuracy**, **90.91% recall**, aur **4.00% false positive rate**, jisme static AST median latency sirf **1.15 milliseconds** hai (Full pipeline median latency: **356.53 milliseconds**).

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

**One Measured Result:** Evaluated on a real test corpus of 72 packages (50 benign PyPI packages and 22 real-world attack vectors), SupplyShield achieved a verified **94.44% detection accuracy**, **90.91% recall**, and an **F1 score of 0.9091**, with a median AST evaluation latency of **1.15 ms** and full dynamic detonation median latency of **356.53 ms**.

**Honest Limitation:** This is an educational prototype, not an enterprise antivirus. When Docker daemon is unavailable, the fallback mode relies on Python `sys.addaudithook`, which cannot block raw C-extension or kernel-level escapes. Additionally, payloads with dynamic decoding beyond depth 3 are bounded to prevent AST decompression bombs.

**What I Learned:** I gained deep practical experience in compiler internals, process management and isolation boundaries, and designing low-latency security tools that integrate smoothly into CI/CD workflows."
