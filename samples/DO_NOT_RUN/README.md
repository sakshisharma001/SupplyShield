# ⚠️ INERT EDUCATIONAL TEST SAMPLES (DO NOT EXECUTE)

> **SAFETY NOTICE & RESPONSIBLE USE POLICY**  
> The files in this directory are **inert, educational test fixtures** utilized solely by SupplyShield's automated test suite (`pytest`) and AST static analysis benchmarks.
>
> **DO NOT EXECUTE THESE SAMPLES ON A PRODUCTION SYSTEM OR OUTSIDE THE HARDENED SANDBOX.**

---

## Purpose & Ethical Disclosure

1. **Why These Files Exist:**  
   To evaluate whether a security scanner can accurately differentiate benign libraries from malicious supply-chain attacks, the test suite requires concrete test cases representing real-world attack vectors (Trojan Source, Base64 dynamic loaders, credential harvest attempts, reverse shells).

2. **Inert & Sanitized:**  
   - All network destinations have been replaced with **RFC 5737** reserved documentation IPs (`203.0.113.194`, `192.0.2.100`) and **RFC 2606** reserved domains (`attacker.example.com`).
   - None of these samples connect to active command-and-control (C2) servers.
   - All credential values use standard AWS documentation dummy placeholders (`AKIAIOSFODNN7EXAMPLE`, `TEST-NOT-A-REAL-KEY`).

3. **Execution Context:**  
   These samples should only ever be read by the AST parser or detonated inside the isolated Docker sandbox with `--network none` and `--cap-drop ALL`.

---

## Sample Manifest & Simulated Vectors

| File Name | Simulated Threat Vector | MITRE ATT&CK Mapping | Expected Scanner Verdict |
| :--- | :--- | :--- | :---: |
| `safe_math_pkg.py` | Benign math utility (Control Sample) | None | **CLEAN (Score: 0)** |
| `npm_safe_package.json` | Clean npm manifest (Control Sample) | None | **CLEAN (Score: 0)** |
| `obfuscated_backdoor.py` | Base64 dynamic string execution | `T1027`, `T1059.006` | **CRITICAL_MALICIOUS (Score: 95)** |
| `credential_stealer.py` | Decoy credential reading & HTTP exfil | `T1552.001`, `T1071` | **CRITICAL_MALICIOUS (Score: 95)** |
| `reverse_shell.py` | Shell redirection & cron persistence | `T1059.006`, `T1053.003` | **CRITICAL_MALICIOUS (Score: 95)** |
| `dns_exfiltrator.py` | Environment harvesting & DNS tunneling | `T1552.001`, `T1071` | **SUSPICIOUS / MALICIOUS** |
| `typosquat_package.py` | Post-import hook & hidden compile() | `T1027`, `T1059` | **CRITICAL_MALICIOUS (Score: 95)** |
| `cryptominer_dropper.py`| Binary download, chmod +x & daemon | `T1105`, `T1059` | **CRITICAL_MALICIOUS (Score: 85)** |
| `npm_malicious_postinstall.json` | Malicious npm postinstall curl hook | `T1059` | **CRITICAL_MALICIOUS (Score: 90)** |
