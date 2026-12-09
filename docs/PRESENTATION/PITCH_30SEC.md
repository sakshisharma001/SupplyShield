# 30-Second Elevator Pitch (Hinglish & English)

> **Ground Rule Notice:** Every metric cited is verified against `benchmarks/RESULTS.md`.

---

## Hinglish (Elevator Pitch)

"Main **SupplyShield** develop kar raha hoon—ek supply-chain malware scanner jo PyPI aur npm packages ko install hone se pehle inspect karta hai. Yeh compiler-level **AST static analysis**, **fail-closed isolated sandbox detonation** with sleep-skipping, **MITRE ATT&CK risk scoring**, aur optional **Gemini API** snippet explanation ko combine karta hai. **72 labeled synthetic samples** ke benchmark pe isne **100.00% precision aur recall** achieve kiya (small-file AST median time **3.95 ms**), saath hi real DataDog malware (`3/5` packages) aur Top-50 PyPI sdists (`76.0%` FPR) ke honest benchmarks bhi included hain. Iska goal developer pipelines ko unpublished malicious packages se protect karna hai."

---

## English (Elevator Pitch)

"I built **SupplyShield**, a supply-chain security scanner that inspects open-source packages before installation. By coupling compiler-level **AST static analysis** with a **fail-closed isolated sandbox** featuring time-evasion tripwires, **MITRE ATT&CK risk scoring**, and optional **Gemini API** snippet explanations, it catches malicious packages without published CVE advisories. Across **72 labeled synthetic samples**, it achieved **100.00% precision and recall** (`3.95 ms` small-file static p50), backed by real DataDog detections (`3/5` packages) and an honest Top-50 PyPI false-positive study."
