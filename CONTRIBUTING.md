# Contributing to SupplyShield

Thank you for your interest in contributing to SupplyShield! As an academic engineering project, we welcome community feedback, bug reports, and pull requests.

---

## Development Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/sakshisharma001/SupplyShield.git
   cd SupplyShield
   ```

2. **Create a virtual environment:**
   ```bash
   python -m venv .venv
   # Windows:
   .venv\Scripts\activate
   # Linux/macOS:
   source .venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   pip install pytest httpx
   ```

---

## Ground Rules for Contributions

1. **Test-Driven:** Every detection rule, API change, or sandbox modification must include automated pytest test cases under `backend/test_*.py`.
2. **Never Commit Secrets:** Do not hardcode API keys, personal credentials, or live routable IPs. Use RFC 5737 (`203.0.113.x` / `192.0.2.x`) or RFC 2606 (`example.com`) placeholders.
3. **Run the Full Test Suite:** Before opening a pull request, verify that all backend and frontend tests pass:
   ```bash
   python -m pytest backend/ -v -p no:capture
   node --test tests_frontend/frontend.test.js
   ```
4. **Conventional Commits:** Use standard commit prefixes (`feat:`, `fix:`, `test:`, `docs:`, `chore:`).

---

## Opening Issues & Pull Requests

- Use the provided issue and pull request templates.
- For security vulnerabilities, follow the reporting process outlined in [SECURITY.md](SECURITY.md).
