# Security Policy & Responsible Use Disclosure

> **Notice:** SupplyShield is an **academic prototype and educational demonstration system** developed for university placement and engineering viva evaluation. It is **not** a commercially supported production security appliance.

---

## 1. Responsible Use Policy

SupplyShield includes test samples and static AST detection heuristics simulating real-world software supply-chain threats (e.g. credential harvesting, reverse shells, obfuscated loaders).

- **Authorized Scope:** The detection engines, test harnesses, and detonation routines are intended strictly for:
  - Auditing packages before installation in local development environments.
  - Educational study of software supply-chain security and Python AST parsing.
  - Academic demonstration, research, and placement defense.
- **Prohibited Use:**
  - Using any code snippet or sample found in this repository for malicious activities, unauthorized access, or attacks on third-party infrastructure.
  - Executing inert samples outside the isolated container sandbox.

---

## 2. Reporting Security Vulnerabilities

We take security issues within SupplyShield seriously. If you discover a vulnerability (e.g. an unhandled sandbox escape, an injection flaw in the gateway, or a parser bypass):

1. **Do NOT open a public GitHub issue.**
2. Send an email to the repository maintainer: `sakshisharma.devsec@gmail.com` (or create a private GitHub Security Advisory).
3. Include:
   - Description of the vulnerability.
   - Proof-of-concept (PoC) code snippet or request payload.
   - Estimated impact and recommended remediation.
4. You will receive an acknowledgment within 48 hours.

---

## 3. Supported Versions

| Version | Supported | Security Maintenance |
| :---: | :---: | :--- |
| **1.0.x (Current)** | ✅ Yes | Active educational development & bug fixes |
| **< 1.0.0** | ❌ No | Deprecated development snapshots |

---

## 4. Known Architectural Trust Boundaries

For an honest assessment of what SupplyShield is designed to defend against versus its documented limitations, please refer to:
- [THREAT_MODEL.md](THREAT_MODEL.md)
- [LIMITATIONS.md](LIMITATIONS.md)
