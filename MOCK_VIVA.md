# SupplyShield - Comprehensive Mock Viva & Technical Defense Guide

> **Document Type:** Master Examination & Placement Viva Defense Preparation  
> **Structure:** 5 Rounds &times; 8 In-Depth Questions = 40 Total Questions  
> **Format per Question:** Real Testing Objective | Model Answer (Codebase-Specific) | Common Wrong Answer | Follow-up Trap Question  
> **Bonus Sections:** Priority Line-by-Line File Breakdown | "Say This / Don't Say This" Lexicon

---

# PART A: "SAY THIS / DON'T SAY THIS" DEFENSE LEXICON

Examiners and senior security interviewers immediately notice overstated claims. Use this vocabulary to sound mature, credible, and technically grounded:

| Category | ❌ DON'T SAY THIS (Red Flags) | ✅ DO SAY THIS (Professional & Grounded) |
| :--- | :--- | :--- |
| **Detection Quality** | "Our tool has 0% false positives and is 100% foolproof." | "On our tuned 72-sample synthetic benchmark, SupplyShield scored **100% recall** (Wilson 95% CI: `[85.13%, 100.00%]`) and **0% FPR**. However, on 50 real top PyPI packages (`1,086` files), raw static rules produced a **76.0% package FPR**, which proves context-aware filtering is needed in v2." |
| **Security Maturity** | "This provides military-grade, bulletproof container isolation." | "This is an **educational prototype**; in production, Docker should be backed by microVM isolation like AWS Firecracker or gVisor to prevent kernel escapes." |
| **Static vs Dynamic** | "Static analysis catches all malware without ever running it." | "Static AST analysis runs in **3.95 ms median** for small `<1KB` files (`2595.75 ms` for ~150KB packed files, capped at `3.0s`), while the sandbox catches runtime evasion and canary access." |
| **Obfuscation** | "We can decode any level of encrypted or packed malware." | "We recursively de-obfuscate payloads up to a depth threshold of 3 (`MAX_DECODE_DEPTH = 3`) to prevent exponential AST decompression bombs." |
| **Architecture** | "It uses artificial intelligence to predict unknown attacks." | "The scoring model is a **deterministic, explainable weighted-maximum function** mapped to MITRE ATT&CK techniques, with optional rule-based remediation." |
| **Limitations** | "There are no bugs or limitations in this system." | "As documented in `LIMITATIONS.md`, CPU-bound busy-wait loops hit our 10-second watchdog, and compiled C-extensions bypass Python audit hooks." |

---

# ROUND 1: CORE BASICS (8 Questions)

### Q1.1: What is a software supply-chain attack, and how is it different from a traditional web application vulnerability?
- **What they are really testing:** Whether you understand threat models beyond OWASP Top 10 web injection (SQLi/XSS).
- **Model Short Answer:** "A traditional web vulnerability targets bugs in code written by the organization itself (like SQL injection). A supply-chain attack targets the third-party dependencies the application imports. Attackers publish packages on PyPI or npm with typosquatted names, compromised maintainer credentials, or malicious install hooks (`setup.py` / `postinstall`). When a developer or CI pipeline runs `pip install`, arbitrary code executes with full developer privileges before the application even deploys."
- **Common Wrong Answer:** "It's when a hacker attacks the supply chain of an e-commerce website to steal shipping orders."
- **Follow-up Trap:** *"If `pip-audit` and `Safety` already exist to scan packages, why do we need SupplyShield?"*  
  *(Answer: `pip-audit` checks package names against databases of known disclosed CVEs. If an attacker publishes a malicious package without a published advisory yet, it has no CVE entry. SupplyShield inspects the raw code and behavior directly.)*

### Q1.2: Why use an Abstract Syntax Tree (AST) instead of Regular Expressions (Regex) for static analysis?
- **What they are really testing:** Fundamentals of compilers and syntactic parsing.
- **Model Short Answer:** "Regex operates on unstructured text. It can be fooled by string splitting (`'o' + 's'`), whitespace, multiline breaks, comments, and variable aliasing (`o = __import__('os')`). The AST compiler parses code into structured syntax nodes (`Call`, `Import`, `Assign`). In `backend/engine/ast_analyzer.py`, we track alias mappings (`self.aliases`) and perform constant folding, allowing us to detect malicious intent regardless of formatting."
- **Common Wrong Answer:** "AST is faster than Regex because Python compiles it to machine code."
- **Follow-up Trap:** *"Can AST static analysis alone detect every payload? Why or why not?"*  
  *(Answer: No, because dynamic payloads using `base64.b64decode()` received over a network socket or decrypted at runtime cannot be statically resolved without execution.)*

### Q1.3: What is the purpose of dynamic sandboxing if we already have static AST checks?
- **What they are really testing:** Understanding defense-in-depth and dynamic analysis trade-offs.
- **Model Short Answer:** "Static analysis has low latency (median `3.95 ms` for `<1KB` files in our benchmarks), but it cannot observe runtime behavior—such as network socket connections, dynamically generated shell commands, or environment variable reads via indirect reflection. The dynamic sandbox detonates the code in an isolated container to capture actual system calls and canary file access."
- **Common Wrong Answer:** "Dynamic sandboxing is just a backup in case the static parser crashes."
- **Follow-up Trap:** *"What stops malware from realizing it is inside a sandbox and refusing to execute?"*  
  *(Answer: Malware uses anti-analysis techniques like time delays (`sleep(120)`) or checking environment variables. We counter this with dynamic sleep-skipping and synthetic environment canaries.)*

### Q1.4: How does MITRE ATT&CK apply to software supply-chain security?
- **What they are really testing:** Knowledge of standardized industry threat modeling taxonomies.
- **Model Short Answer:** "MITRE ATT&CK provides a standardized taxonomy of adversary tactics and techniques. Instead of assigning arbitrary names to suspicious code, SupplyShield categorizes findings into verified MITRE IDs—such as T1059 for Command and Scripting Interpreter, T1027 for Obfuscation, T1552.001 for Credentials in Environment, and T1497.003 for Sandbox Time Evasion. This makes alerts actionable for SOC analysts."
- **Common Wrong Answer:** "MITRE ATT&CK is an antivirus software database that cleans infected files."
- **Follow-up Trap:** *"Did you map every MITRE technique, or only specific ones?"*  
  *(Answer: Only specific techniques observed in our threat vectors. During our audit, we explicitly removed improper mappings like T1499 for subprocess timeouts.)*

### Q1.5: What is the SLSA framework and how is it calculated in your codebase?
- **What they are really testing:** Familiarity with Supply-chain Levels for Software Artifacts (SLSA).
- **Model Short Answer:** "SLSA (Supply-chain Levels for Software Artifacts) is an OpenSSF security framework. In `backend/engine/risk_scorer.py`, our `_calculate_slsa_level` function evaluates package provenance: verifying reproducible builds, pinned dependency hashes, absence of undeclared network dependencies, and lack of dynamic code execution, assigning levels from SLSA-0 (untrusted) to SLSA-3 (hermetic, tamper-evident)."
- **Common Wrong Answer:** "SLSA is a software license agreement like MIT or Apache."
- **Follow-up Trap:** *"Can SupplyShield automatically promote a package to SLSA Level 4?"*  
  *(Answer: No. SLSA 4 requires hermetic multi-party cryptographic attestation and two-person code reviews, which cannot be inferred solely from client-side package inspection.)*

### Q1.6: What is a False Positive vs. a False Negative, and which is worse in a security gate?
- **What they are really testing:** Risk balance and understanding DevSecOps friction.
- **Model Short Answer:** "A False Positive is flagging benign code as malicious; a False Negative is missing real malware. In a CI/CD gate, False Negatives allow compromises, while high False Positives cause alert fatigue. While our tuned 72-sample synthetic corpus got `0%` FPR (`[0.00%, 7.13%]` Wilson CI) and `100%` Recall (`[85.13%, 100.00%]` CI), our top-50 real PyPI scan (`benchmarks/REAL_PYPI_RESULTS.md`) revealed a **76.0% package FPR** when scanning tests and setup build hooks."
- **Common Wrong Answer:** "False positives are never acceptable, and 0% on our small test set means 0% everywhere."
- **Follow-up Trap:** *"Give a real example of a benign PyPI package that triggers a false positive in SupplyShield."*  
  *(Answer: `six` triggered `SEC-PKG-TYPOSQUAT` against `pip` (edit distance 2) and `SEC-DYN-001` on Python 2/3 import shims; `multidict/setup.py` triggered `SEC-SYS-002` for running C-extension compiler subprocesses.)*

### Q1.7: How does WebSocket communication improve your frontend over simple polling?
- **What they are really testing:** Web architectures and real-time protocol advantages.
- **Model Short Answer:** "HTTP polling requires repeated client GET requests with TCP handshakes and header overhead. With WebSockets (`/ws/scan`), a persistent full-duplex connection allows the FastAPI backend to stream pipeline stages (`AST_START`, `AST_COMPLETE`, `SANDBOX_DETONATING`, `SCORING_FINALIZED`) and live canary alerts incrementally to the dashboard as they happen."
- **Common Wrong Answer:** "WebSockets make the Python code run faster inside the sandbox."
- **Follow-up Trap:** *"What happens if the client drops connection mid-scan?"*  
  *(Answer: The backend scan finishes independently, stores results in SQLite, and closes the dead WebSocket connection cleanly via try/except `WebSocketDisconnect` without crashing.)*

### Q1.8: Why is SQLite used in this project instead of a full PostgreSQL or MySQL server?
- **What they are really testing:** Architectural pragmatism and operational complexity.
- **Model Short Answer:** "For an embeddable CLI tool and local development scanner, SQLite requires zero setup, zero external daemons, and stores all scan ledgers in a single file (`backend/supplyshield_audit.db`). It provides full ACID transactions and handles local throughput easily. If scaling to a multi-tenant enterprise cluster, we would migrate to PostgreSQL."
- **Common Wrong Answer:** "SQLite is faster and more secure than PostgreSQL for enterprise production."
- **Follow-up Trap:** *"What is the main concurrency limitation of SQLite in high-throughput workloads?"*  
  *(Answer: Database-level write locking under high concurrent write loads.)*

---

# ROUND 2: SECURITY DEPTH & EVASION (8 Questions)

### Q2.1: How does your dynamic sandbox prevent malware from using `time.sleep()` to evade detection?
- **What they are really testing:** Deep knowledge of dynamic evasion mechanics and anti-analysis counters.
- **Model Short Answer:** "In `backend/engine/sandbox.py`, we implement `DYN-SLEEP-001` (MITRE T1497.003). In the pre-execution hook injected into the isolated child process, we monkeypatch `time.sleep`. When malware invokes `time.sleep(120)` to outwait our 10s watchdog, our hook intercepts the call, logs the evasion attempt to telemetry, fast-forwards the duration to `0.001s`, and lets the execution proceed straight into the payload."
- **Common Wrong Answer:** "We disable the `time` module completely so malware cannot call it."
- **Follow-up Trap:** *"What if the malware uses a CPU-bound busy-wait loop (`while time.time() < target: pass`) instead of `time.sleep`?"*  
  *(Answer: That is an honest limitation documented in `LIMITATIONS.md`. Busy-waits cannot be fast-forwarded and will run until our 10.0-second watchdog SIGKILL terminates the process.)*

### Q2.2: What is Trojan Source (CVE-2021-42574) and how does SupplyShield catch it?
- **What they are really testing:** Knowledge of Unicode-based supply-chain attacks.
- **Model Short Answer:** "Trojan Source abuses Unicode Bidirectional (Bidi) override control characters (like `U+202E` Right-to-Left Override). In text editors, code renders as benign comments or variable assignments, but the compiler interprets it in actual logical order, converting comments into active code. In `backend/engine/ast_analyzer.py`, rule `SEC-BIDI-000` scans raw source bytes for Bidi control codepoints before AST parsing."
- **Common Wrong Answer:** "It's a Trojan horse executable file disguised as a JPEG."
- **Follow-up Trap:** *"Why must Bidi detection run on raw source text rather than the compiled AST?"*  
  *(Answer: Because the Python AST compiler strips comments and whitespace during tokenization; once compiled into AST, the Bidi characters in comments are lost.)*

### Q2.3: How does your sandbox isolate network calls during detonation?
- **What they are really testing:** Network security and container configuration flags.
- **Model Short Answer:** "In Docker mode, the container is spawned with `--network none`, completely dropping the network namespace so no external TCP/UDP packets can leave the container. In host fallback mode, we use Python PEP 578 audit hooks (`sys.addaudithook`) to intercept `socket.connect` and `socket.bind`, raising a `PermissionError` and terminating the process tree."
- **Common Wrong Answer:** "We just set the computer's firewall to block port 80."
- **Follow-up Trap:** *"What if malware in host fallback mode calls `ctypes.cdll.LoadLibrary` to invoke Winsock or libc sockets directly?"*  
  *(Answer: That is an architectural limitation of host fallback mode. Native C calls bypass Python-level audit hooks, which is why true isolation requires container namespaces.)*

### Q2.4: How do synthetic canaries work in SupplyShield?
- **What they are really testing:** Honeypot concepts and runtime tripwire detection.
- **Model Short Answer:** "Synthetic canaries are decoy resources planted inside the sandbox. We inject fake environment variables (like `AWS_SECRET_ACCESS_KEY=CANARY-TOKEN-XYZ`) and fake filesystem paths (`~/.ssh/id_rsa`). In `backend/engine/sandbox.py`, our hooks monitor access to these canaries. The moment an untrusted script attempts to read or exfiltrate them, a tripwire triggers an immediate SIGKILL."
- **Common Wrong Answer:** "Canaries are encrypted passwords that decrypt malware."
- **Follow-up Trap:** *"Why do we use fake RFC test values like `203.0.113.x` and `AKIA...EXAMPLE`?"*  
  *(Answer: RFC 5737 and RFC 2606 reserve these IPs and domains specifically for testing, guaranteeing that inert samples never accidentally target real servers or leak real credentials.)*

### Q2.5: What was the Stored DOM XSS vulnerability in the original report generator and how was it hardened?
- **What they are really testing:** Secure coding practices in report generation and web security.
- **Model Short Answer:** "The original HTML report template interpolated user-supplied package names and raw finding snippets directly into the HTML markup without escaping. If an attacker created a package with a name like `<script>alert(1)</script>`, viewing the report executed JavaScript in the analyst's browser. We hardened `backend/engine/report_generator.py` by applying `html.escape(quote=True)` to all dynamic content."
- **Common Wrong Answer:** "We used Regex to delete the word 'script' from inputs."
- **Follow-up Trap:** *"Does `html.escape()` protect against XSS if the data is inserted inside an `href` attribute?"*  
  *(Answer: In href attributes, JavaScript pseudo-protocols like `javascript:...` can still execute if not protocol-whitelisted. In our templates, values are only inserted into HTML body text and safe table cells.)*

### Q2.6: Why is killing a process tree harder on Windows than on Linux?
- **What they are really testing:** Systems programming and operating system process lifecycle models.
- **Model Short Answer:** "On Linux, child processes belong to a process group. Sending `os.killpg(os.getpgid(pid), signal.SIGKILL)` terminates the parent and all spawned descendants cleanly. On Windows, child processes do not share process groups in the same way; killing the parent with standard `proc.kill()` leaves orphan child processes running. We solved this in `sandbox.py` using `taskkill /F /T /PID` to force-kill the entire tree."
- **Common Wrong Answer:** "Windows doesn't have processes, it only uses threads."
- **Follow-up Trap:** *"What happens if `taskkill` itself hangs or fails?"*  
  *(Answer: We wrap it in a fallback `proc.kill()` and catch exceptions so the sandbox orchestrator always regains control and records the watchdog event.)*

### Q2.7: How does SupplyShield prevent ReDoS (Regular Expression Denial of Service) or AST Decompression Bombs?
- **What they are really testing:** Resource exhaustion and Denial of Service resilience.
- **Model Short Answer:** "To prevent AST recursive traversal bombs (e.g. deeply nested Base64 or AST wrappers), we enforce a strict `MAX_DECODE_DEPTH = 3` in `ast_analyzer.py`. On the HTTP API, we enforce a maximum input payload size of 200,000 characters (`MAX_CODE_LENGTH_CHARS`), rejecting oversized inputs with HTTP 413. Sandbox execution is bounded by a strict 10.0-second watchdog timeout."
- **Common Wrong Answer:** "Python memory management automatically prevents all memory bombs."
- **Follow-up Trap:** *"Why depth 3 instead of depth 10?"*  
  *(Answer: Benchmarks showed that benign packages never exceed depth 1 of dynamic evaluation, while malicious samples rarely exceed depth 2. Depth 3 provides safety margin without risking exponential processing latency.)*

### Q2.8: How does SupplyShield detect typosquatting in package manifests?
- **What they are really testing:** Supply-chain metadata heuristics and algorithmic similarity.
- **Model Short Answer:** "In `backend/engine/ast_analyzer.py` and `backend/engine/js_analyzer.py`, we calculate the Levenshtein edit distance and homoglyph confusable substitutions against top popular PyPI and npm libraries (e.g., `requests`, `urllib3`, `lodash`, `express`). A package named `reqeusts` or `lod-ash` with an edit distance of 1–2 triggers a high-severity typosquatting flag."
- **Common Wrong Answer:** "We have a hardcoded list of all known malicious packages from the internet."
- **Follow-up Trap:** *"Can legitimate packages have names close to popular ones?"*  
  *(Answer: Yes, which is why typosquatting alone assigns a suspicious score rather than an immediate critical block; it requires correlation with other findings to reach CRITICAL_MALICIOUS.)*

---

# ROUND 3: CODE WALKTHROUGH & INTERNALS (8 Questions)

### Q3.1: Walk me through the visit methods in `backend/engine/ast_analyzer.py`.
- **What they are really testing:** Ability to read and explain your own AST visitor code.
- **Model Short Answer:** "`ASTStaticEngine` inherits from Python's `ast.NodeVisitor`. We implement specialized visitor methods: `visit_Import` and `visit_ImportFrom` track module names and build alias mappings (`self.aliases['o'] = 'os'`). `visit_Call` inspects the function being called—detecting `subprocess.Popen`, `eval()`, `getattr()`, and socket calls. `visit_Assign` captures variable assignments to detect sensitive tokens and encoded payloads."
- **Common Wrong Answer:** "It uses a while loop that reads lines one by one."
- **Follow-up Trap:** *"Why must you call `self.generic_visit(node)` inside custom visit methods?"*  
  *(Answer: If you don't call `self.generic_visit(node)`, traversal stops at the current node and child subnodes will never be visited by the parser.)*

### Q3.2: How does constant folding work in `ast_analyzer.py`?
- **What they are really testing:** Understanding how expressions are evaluated statically.
- **Model Short Answer:** "Attackers often break up suspicious strings (e.g. `'sys' + 'tem'` or `'eva' + 'l'`). In `_resolve_constant_str`, when an AST node is a `BinOp` with an `Add` operator, we recursively evaluate both the left and right operands. If both are `Constant` strings, we concatenate them. This reconstructs `'system'` so subsequent checks can identify it."
- **Common Wrong Answer:** "It runs Python's built-in optimizer `python -O`."
- **Follow-up Trap:** *"Could an attacker use `[].join()` or format strings to bypass your constant folding?"*  
  *(Answer: Yes, advanced string templating is a recognized limitation. That is precisely why the dynamic sandbox exists as Stage 2—to catch the runtime call regardless of how strings were built.)*

### Q3.3: Explain the risk scoring formula in `backend/engine/risk_scorer.py`.
- **What they are really testing:** Mathematical rigor and how you prevent score dilution.
- **Model Short Answer:** "Originally, the codebase used a linear average (`0.4 * static + 0.6 * dynamic`). This was dangerous: a confirmed static backdoor (score 90) dropped to CLEAN (36) if the sandbox ran offline. We hardened it to a weighted-maximum model:  
  `score = int(max_score * 0.75 + min_score * 0.25)`  
  We also enforce severity floors: any finding flagged CRITICAL sets a hard floor of 70, and HIGH sets a floor of 40, ensuring confirmed threats are never diluted."
- **Common Wrong Answer:** "We just sum up all the numbers and divide by 100."
- **Follow-up Trap:** *"Why not simply use `score = max(static, dynamic)`?"*  
  *(Answer: Using a pure maximum ignores the reinforcing signal when both static and dynamic layers independently catch the attack. The `min * 0.25` component provides a confidence boost when both engines agree.)*

### Q3.4: How does `backend/api/routes_scan.py` handle file uploads vs raw code submissions?
- **What they are really testing:** API design, input handling, and sanitization.
- **Model Short Answer:** "It exposes two endpoints: `/api/scan/code` accepts raw code strings in a JSON body, while `/api/scan/file` accepts `UploadFile` (multipart form). In the file route, we sanitize the incoming filename using `os.path.basename()` to prevent path traversal attacks, enforce the 200,000-character payload bound, and dispatch the buffer to the analysis pipeline."
- **Common Wrong Answer:** "It saves uploaded files directly into the root directory."
- **Follow-up Trap:** *"What happens if a user uploads a binary zip or tar file?"*  
  *(Answer: Currently, the prototype parses Python source and JSON manifests. Binary archives must be unpacked before analysis or rejected with an unsupported media type error.)*

### Q3.5: How does the rate limiter middleware in `backend/main.py` work?
- **What they are really testing:** Middleware design, memory management, and anti-abuse controls.
- **Model Short Answer:** "In `backend/main.py`, we implemented `RateLimitMiddleware`, an ASGI middleware using a sliding window counter keyed by client IP (`client.host`). It allows up to 30 requests per minute. If a client exceeds this limit, it short-circuits the request with HTTP 429 Too Many Requests and a `Retry-After` header."
- **Common Wrong Answer:** "It uses Cloudflare to block traffic."
- **Follow-up Trap:** *"Where are the rate-limiting counters stored, and what happens when the server restarts?"*  
  *(Answer: In this prototype, counters are stored in an in-memory dictionary. On server restart, counters reset. In production, we would use a distributed Redis store.)*

### Q3.6: How is CORS configured in `backend/main.py`, and why was it hardened?
- **What they are really testing:** Web origin security and Cross-Origin Resource Sharing.
- **Model Short Answer:** "The original code used `allow_origins=['*']`, which allowed any arbitrary website visited by a developer to issue authenticated scan requests or exfiltrate scan history. We restricted origins to explicit localhost addresses (`http://127.0.0.1:8000`, `http://localhost:8000`) and disabled credential sharing with wildcard origins."
- **Common Wrong Answer:** "CORS prevents hackers from scanning our IP address on the internet."
- **Follow-up Trap:** *"Does CORS protect non-browser clients like curl or Python scripts?"*  
  *(Answer: No. CORS is enforced by web browsers. CLI and non-browser clients are authenticated using API keys via `X-API-Key` headers.)*

### Q3.7: Explain the view-mode toggle architecture in `frontend/app.js`.
- **What they are really testing:** Frontend state management and user-centered design.
- **Model Short Answer:** "In `frontend/app.js`, we maintain a `currentViewMode` state variable ('simple' vs 'technical') persisted in `sessionStorage`. When in Simple View, raw MITRE IDs and code snippets are replaced with plain-language explanations (from our rule dictionary), a 3-verdict status pill, and concrete action steps. In Technical View, full AST finding tables, hex dumps, and execution logs are exposed."
- **Common Wrong Answer:** "It redirects to two different HTML websites."
- **Follow-up Trap:** *"Why use `sessionStorage` instead of `localStorage`?"*  
  *(Answer: `sessionStorage` keeps the analyst's preference across page reloads in the active tab without leaking state across unrelated browser tabs or persisting stale settings forever.)*

### Q3.8: How did you implement Stored XSS defense in `frontend/app.js`?
- **What they are really testing:** DOM manipulation and client-side sanitization.
- **Model Short Answer:** "We created a helper `escapeHtml(str)` that converts `&`, `<`, `>`, `"`, and `'` into their respective HTML entities. Any dynamic data received from the backend—including file names, rule descriptions, and user inputs—passes through `escapeHtml()` before being inserted into HTML strings or rendered with `textContent` instead of `innerHTML`."
- **Common Wrong Answer:** "We used `eval()` to sanitize the input."
- **Follow-up Trap:** *"Can XSS occur even when using `textContent`?"*  
  *(Answer: No. Setting `textContent` treats all characters as raw string literals, completely preventing the browser HTML parser from interpreting tags or executing scripts.)*

---

# ROUND 4: SYSTEM DESIGN & SCALING (8 Questions)

### Q4.1: If SupplyShield were deployed as an enterprise service processing 100,000 packages/day, how would you architect it?
- **What they are really testing:** High-scale distributed systems and queuing models.
- **Model Short Answer:** "I would decouple ingestion from execution using an asynchronous message queue (like RabbitMQ or AWS SQS). The FastAPI web service would act as an API gateway accepting packages and returning a job ID. A cluster of autoscaled worker nodes running Celery would consume jobs, execute AST static checks in worker pods, and spin up microVMs (Firecracker) for dynamic detonation, writing final results to a PostgreSQL cluster and Redis cache."
- **Common Wrong Answer:** "I would make the Python server run 100,000 threads simultaneously."
- **Follow-up Trap:** *"How would you prioritize scans between real-time developer pre-commit hooks and nightly batch scans?"*  
  *(Answer: Implement priority queues: priority 1 for interactive CLI/IDE checks, priority 2 for CI pull requests, and priority 3 for bulk registry ingestion.)*

### Q4.2: Why would you choose microVMs (Firecracker/gVisor) over standard Docker containers for a production detonation sandbox?
- **What they are really testing:** Kernel security boundaries and container escape vulnerabilities.
- **Model Short Answer:** "Docker containers share the host Linux kernel via cgroups and namespaces. If a malicious package exploits a Linux kernel vulnerability (like a dirty COW or io_uring zero-day), it can break out of the container and compromise the host. MicroVMs like Firecracker run each detonation inside its own minimalist virtualized kernel with hardware isolation (KVM), ensuring that even a kernel exploit stays confined."
- **Common Wrong Answer:** "MicroVMs are smaller files so they download faster."
- **Follow-up Trap:** *"What is the latency trade-off of launching a microVM vs a container?"*  
  *(Answer: Modern microVMs like Firecracker boot in ~5-15 milliseconds, which is comparable to or faster than container startup while providing full hardware virtualization.)*

### Q4.3: How does the CLI tool integrate into CI/CD pipelines (e.g. GitHub Actions)?
- **What they are really testing:** DevSecOps automation, exit codes, and machine readability.
- **Model Short Answer:** "In `backend/cli.py`, the CLI returns standardized Unix exit codes: `0` for CLEAN (pass), `1` for SUSPICIOUS (warning), and `2` for CRITICAL_MALICIOUS (hard build block). In GitHub Actions (`.github/workflows/`), the workflow runs the CLI on modified dependencies. If a non-zero exit code is returned, GitHub Actions immediately halts the pipeline, preventing malicious PRs from merging."
- **Common Wrong Answer:** "It sends an email to the developer asking if the code is safe."
- **Follow-up Trap:** *"What output format should the CLI use for automated CI integration?"*  
  *(Answer: SARIF (Static Analysis Results Interchange Format) or structured JSON, allowing GitHub's Security tab to annotate findings directly on pull request code lines.)*

### Q4.4: How would you prevent an attacker from DDoS-ing the scanner with multi-gigabyte package uploads?
- **What they are really testing:** Infrastructure security, edge filtering, and streaming limits.
- **Model Short Answer:** "At the edge (Nginx or Cloudflare), enforce strict `client_max_body_size` (e.g. 10MB). In FastAPI, stream the body chunk-by-chunk and abort the connection if byte length exceeds the threshold before buffering into memory. In our code, we enforce `MAX_CODE_LENGTH_CHARS = 200,000` on the code API route."
- **Common Wrong Answer:** "Let Python download the whole file and then check its size using `os.path.getsize()`."
- **Follow-up Trap:** *"What if an attacker uploads a 'zip bomb' (a 1MB zip file that unpacks into 100GB)?"*  
  *(Answer: Enforce decompression limits: calculate uncompressed ratio during streaming and abort if the uncompressed size exceeds 50MB or if file count exceeds a safe threshold.)*

### Q4.5: How would you migrate from SQLite to PostgreSQL without downtime?
- **What they are really testing:** Database migrations and database abstraction layers.
- **Model Short Answer:** "1. Abstract database interactions behind a repository/ORM layer (like SQLAlchemy or SQLModel). 2. Create the schema in PostgreSQL using Alembic migrations. 3. Implement dual-writing (writing new scans to both SQLite and PostgreSQL). 4. Backfill historical records via batch script. 5. Switch read traffic to PostgreSQL and decommission SQLite."
- **Common Wrong Answer:** "Copy the `sqlite.db` file directly into PostgreSQL."
- **Follow-up Trap:** *"How would you handle SQLite's dynamic typing vs PostgreSQL's strict static types?"*  
  *(Answer: Validate schema mappings explicitly during migration, ensuring SQLite strings and timestamps are strictly converted to PostgreSQL `VARCHAR`, `TIMESTAMPTZ`, and `JSONB`.)*

### Q4.6: How would you cache scan results so you don't rescan the identical package multiple times?
- **What they are really testing:** Cryptographic hashing, idempotency, and caching strategies.
- **Model Short Answer:** "Compute the SHA-256 cryptographic hash of the package contents (canonicalized source files) before scanning. Store scan results in a Redis or PostgreSQL cache indexed by `sha256_hash`. If a package with the same hash is submitted again, return the cached assessment in O(1) time without detonating the sandbox."
- **Common Wrong Answer:** "Cache by package name and version string only."
- **Follow-up Trap:** *"Why is caching by package name and version alone insufficient?"*  
  *(Answer: Because attackers can republish or tamper with dependencies under the same version in private registries or git commits. Only content hashing guarantees immutability.)*

### Q4.7: How would you secure the communication between the dashboard, API, and worker nodes?
- **What they are really testing:** Transport Layer Security, mutual TLS, and zero-trust networking.
- **Model Short Answer:** "Enforce HTTPS/WSS with TLS 1.3 for all client-to-API communication. Between internal microservices and worker nodes, use mutual TLS (mTLS) with ephemeral certificates issued by an internal PKI (e.g. HashiCorp Vault), ensuring all IPC messages are encrypted and authenticated."
- **Common Wrong Answer:** "Encrypt the passwords using MD5."
- **Follow-up Trap:** *"How do you protect API keys from leaking in Git?"*  
  *(Answer: Keep keys in `.env` ignored by `.gitignore`, use `.env.example` with sanitized placeholders, enforce pre-commit secret scanners (like GitGuardian or TruffleHog), and rotate any detected leaks.)*

### Q4.8: How would you extend SupplyShield to support Go or Rust packages in addition to Python and npm?
- **What they are really testing:** Extensibility and modular engine architecture.
- **Model Short Answer:** "SupplyShield's pipeline is modular: `ast_analyzer` produces findings with unified fields (`finding_id`, `severity`, `mitre_id`). For Go or Rust, we would create a new static engine module (e.g., `go_analyzer.py`) using Go's `go/parser` or Tree-sitter to parse syntax trees. The dynamic sandbox and risk scorer already operate on agnostic system events and MITRE mappings, so they can be reused without changes."
- **Common Wrong Answer:** "Convert Go code into Python code first and then scan it."
- **Follow-up Trap:** *"What is fundamentally different about dynamic sandboxing for Go/Rust vs Python?"*  
  *(Answer: Go and Rust compile to native machine binaries rather than interpreted bytecode, so Python PEP 578 audit hooks cannot inspect them; isolation must rely on kernel ptrace, eBPF, or container seccomp filters.)*

---

# ROUND 5: BEHAVIORAL & HR (8 Questions)

### Q5.1: Why did you pick supply-chain security instead of a standard web development or machine learning project?
- **What they are really testing:** Passion, industry awareness, and problem-solving drive.
- **Model Short Answer:** "Almost every student project is an e-commerce website, a movie recommender, or a wrapper around a commercial LLM API. I wanted to tackle a critical, unsolved engineering problem. Supply-chain attacks have grown dramatically, and developer environments are an active attack vector. Building SupplyShield allowed me to study compilers, operating system internals, and security threat modeling from first principles."
- **Common Wrong Answer:** "My teacher assigned this topic to me randomly."
- **Follow-up Trap:** *"Do you intend to work full-time in cybersecurity, or are you open to general software engineering?"*  
  *(Answer: I enjoy backend systems engineering, developer infrastructure, and security. Whether in a core SDE, DevSecOps, or AppSec role, I bring a security-first engineering mindset.)*

### Q5.2: What was the most frustrating bug you encountered, and how did you resolve it?
- **What they are really testing:** Debugging methodology, persistence, and root-cause analysis.
- **Model Short Answer:** "During early dynamic sandbox testing on Windows, child processes created by malware were surviving after the watchdog timer fired. Python's `proc.kill()` was terminating the parent wrapper, but the spawned background process continued running as an orphan. I had to research Windows process tree architectures and implement `taskkill /F /T /PID` to cleanly terminate the entire subtree."
- **Common Wrong Answer:** "I didn't encounter any bugs because I wrote the code carefully."
- **Follow-up Trap:** *"How did you verify the fix worked?"*  
  *(Answer: I wrote an automated test case `test_canary_variants.py` that spawns a lingering subprocess and asserts that no orphan process handles remain in the system task list after the test concludes.)*

### Q5.3: How did you prioritize what features to build versus what to leave out?
- **What they are really testing:** Pragmatism, time management, and milestone planning.
- **Model Short Answer:** "I used a test-driven, risk-first approach. Phase 1 focused on the core detection engines and unit tests (now expanded to 113 pytest backend tests + 10 frontend tests) to prove the security primitives worked. Only when the detection logic was solid did I finalize the dashboard UI, CLI, and presentation materials. I deliberately left out complex dynamic multi-threading analysis to keep behavior deterministic."
- **Common Wrong Answer:** "I built whatever feature seemed fun on that day."
- **Follow-up Trap:** *"If you had two more weeks, what would be the single highest priority feature to add?"*  
  *(Answer: Upgrading the sandbox container layer to microVMs via Firecracker and implementing symbolic execution for obfuscated string decoders.)*

### Q5.4: If a viva examiner or senior engineer tells you that AST static analysis is too easy to bypass, how do you respond?
- **What they are really testing:** Professional composure, receptivity to feedback, and technical justification.
- **Model Short Answer:** "I completely agree with them. Pure AST analysis has inherent blind spots—such as runtime payloads pulled over the network or complex dynamic reflection. That is why SupplyShield is explicitly designed as a multi-stage pipeline: Stage 1 AST serves as a lightweight `<5 ms` pre-filter on typical files (`2595.75 ms` p50 on ~150KB packed files, capped at `3.0s`), while suspicious packages pass to Stage 2 sandbox detonation."
- **Common Wrong Answer:** "They are wrong; my AST parser catches everything."
- **Follow-up Trap:** *"Why not just run the dynamic sandbox on every single package and skip AST entirely?"*  
  *(Answer: Latency and compute cost. Dynamic detonation takes median `337.63 ms` in weak host mode (higher with container startup) and would stall high-velocity developer pre-commit checks.)*

### Q5.5: How did you ensure you weren't building on false claims or fake metrics?
- **What they are really testing:** Scientific honesty, integrity, and reproducibility.
- **Model Short Answer:** "We established strict ground rules early: no invented numbers, no estimated Docker times, and no fake badges. Every metric comes from committed scripts: `benchmarks/evaluate.py` (72 synthetic samples + 9 DataDog files), `benchmarks/evaluate_real_pypi.py` (50 top real PyPI packages showing 76% FPR), and `eval/run_eval.py` (20 tiny student eval samples). Where Docker wasn't running on Windows, we explicitly wrote `Not measured` instead of guessing."
- **Common Wrong Answer:** "I found benchmark numbers on Google and used those."
- **Follow-up Trap:** *"Where can an evaluator verify these numbers for themselves?"*  
  *(Answer: In `benchmarks/RESULTS.md` or by running `python benchmarks/evaluate.py` directly in the repository.)*

### Q5.6: Describe a situation where you had to make a trade-off between user experience and security.
- **What they are really testing:** Balancing security rigor with product usability.
- **Model Short Answer:** "In the dashboard, raw security telemetry (MITRE ATT&CK codes, AST node graphs, canary triggers) overwhelmed junior developers who just wanted to know if a package was safe. Rather than dumbing down the engine, we built a dual-view system: Simple View translates findings into plain-English guidance and a 3-tier verdict, while Technical View preserves complete raw telemetry for senior analysts."
- **Common Wrong Answer:** "Security always comes first, so user experience does not matter."
- **Follow-up Trap:** *"Did the Simple View omit any critical security warnings?"*  
  *(Answer: No. The verdict, score, and action guidance remain identical; only the phrasing and level of technical jargon are adjusted.)*

### Q5.7: How did you collaborate or seek feedback during this project?
- **What they are really testing:** Team orientation, communication skills, and mentorship utilization.
- **Model Short Answer:** "I conducted mock usability walkthroughs with peers, observing how they navigated the dashboard. When early participants noted confusion around terms like 'AST' and 'Canary', I added the 10-term Security Jargon Glossary and interactive onboarding tour. I also reviewed open-source supply-chain security research papers from USENIX and OpenSSF to align with industry conventions."
- **Common Wrong Answer:** "I worked completely in isolation without talking to anyone."
- **Follow-up Trap:** *"What feedback changed your code the most?"*  
  *(Answer: Feedback on our scoring formula: originally, offline sandboxing was diluting critical static findings, which led to redesigning the scoring formula with non-linear weighting and severity floors.)*

### Q5.8: Where do you see software supply-chain security heading in the next 3 to 5 years?
- **What they are really testing:** Forward-looking vision and knowledge of emerging industry trends.
- **Model Short Answer:** "I see supply-chain security shifting from reactive post-publish detection to hermetic, cryptographic developer provenance. Frameworks like SLSA, Sigstore for artifact signing, and automated SBOM (Software Bill of Materials) generation will become mandatory in enterprise CI/CD. However, malicious packages will continue targeting open-source registries, making pre-install behavioral detonation engines like SupplyShield essential."
- **Common Wrong Answer:** "Supply-chain security will be completely solved by AI next year."
- **Follow-up Trap:** *"Can AI solve supply-chain attacks completely?"*  
  *(Answer: LLMs can help synthesize explanations and suggest remediation patches, but they hallucinate and cannot replace deterministic compiler parsing or isolated OS-level process sandboxing.)*

---

# PART B: FILES I MUST BE ABLE TO EXPLAIN LINE BY LINE

Order of priority for viva examiners:

```
Priority 1: backend/engine/ast_analyzer.py  (Core compiler analysis)
Priority 2: backend/engine/sandbox.py       (Dynamic execution & tripwires)
Priority 3: backend/engine/risk_scorer.py   (Scoring formula & MITRE mapping)
Priority 4: backend/api/routes_scan.py      (FastAPI endpoints & WebSockets)
Priority 5: backend/main.py                 (ASGI server, CORS, Rate limiting)
Priority 6: frontend/app.js                 (State management, XSS defense)
```

---

### Priority 1: `backend/engine/ast_analyzer.py`
- **What it does:** Parses Python source into an Abstract Syntax Tree, tracks alias imports, folds constants, and identifies malicious patterns without execution.
- **3 Most Likely Viva Questions:**
  1. *Lines 80–120 (Alias Tracking):* "How do you detect when someone does `import os as my_helper; my_helper.system('rm -rf /')`?"  
     *(Answer: In `visit_Import` and `visit_ImportFrom`, we populate `self.aliases[alias.asname or alias.name] = alias.name`. When visiting `Call`, we check if the caller maps back to `os` in `self.aliases`.)*
  2. *Lines 130–165 (Constant Folding):* "How does `_resolve_constant_str` evaluate string concatenation?"  
     *(Answer: It checks if a node is `ast.BinOp` with `ast.Add`. It recursively evaluates left and right children; if both evaluate to string constants, it returns their concatenation.)*
  3. *Lines 200–240 (Trojan Source Bidi):* "Why does Bidi character detection run before `ast.parse`?"  
     *(Answer: Because the Python compiler strips comments during AST tokenization, but Trojan Source exploits Bidi characters placed inside comments to reorder visible code.)*

---

### Priority 2: `backend/engine/sandbox.py`
- **What it does:** Orchestrates isolated code execution inside Docker or host fallback, hooks system calls, fast-forwards sleep evasion, and manages canary tripwires.
- **3 Most Likely Viva Questions:**
  1. *Lines 75–115 (Dynamic Sleep-Skipping):* "How does `DYN-SLEEP-001` intercept `time.sleep`?"  
     *(Answer: We inject a prelude script that monkeypatches `time.sleep = lambda s: (_log_sleep(s), _original_sleep(0.001))`, allowing the script to proceed immediately to payload execution.)*
  2. *Lines 140–180 (Process Tree Termination):* "Why did you use `taskkill /F /T` on Windows instead of `proc.kill()`?"  
     *(Answer: `proc.kill()` only terminates the immediate parent process on Windows, leaving child processes orphaned. `/T` specifies tree kill, and `/F` specifies forceful termination.)*
  3. *Lines 210–250 (Audit Hooks & Canaries):* "How do PEP 578 audit hooks catch unauthorized file reads?"  
     *(Answer: `sys.addaudithook` monitors runtime events like `open`. When the path matches our synthetic canary tokens (`.aws/credentials`), the hook logs the violation and triggers process termination.)*

---

### Priority 3: `backend/engine/risk_scorer.py`
- **What it does:** Combines static findings and dynamic telemetry into a unified 0–100 score, enforces severity floors, and calculates SLSA provenance levels.
- **3 Most Likely Viva Questions:**
  1. *Lines 45–70 (Weighted Formula):* "Why use `max * 0.75 + min * 0.25` instead of an arithmetic average?"  
     *(Answer: An arithmetic average dilutes critical static findings if dynamic analysis runs offline or misses the payload. The weighted formula prioritizes the strongest signal while rewarding consensus.)*
  2. *Lines 85–110 (Severity Floors):* "What prevents a CRITICAL finding from scoring below 70?"  
     *(Answer: We enforce explicit floors: `if any_critical: score = max(score, 70)`. This guarantees that confirmed high-danger threats are never marked clean.)*
  3. *Lines 130–170 (SLSA Calculation):* "How do you evaluate SLSA levels?"  
     *(Answer: We check four verifiable attributes: build reproducibility, dependency hash pinning, network isolation, and dynamic evaluation absence.)*

---

### Priority 4: `backend/api/routes_scan.py`
- **What it does:** Exposes `/api/scan/code`, `/api/scan/file`, and `/ws/scan` WebSocket route for live telemetry streaming.
- **3 Most Likely Viva Questions:**
  1. *Lines 60–90 (WebSocket Streaming):* "How are pipeline stages pushed to the frontend?"  
     *(Answer: We use `await websocket.send_json({'stage': stage_name, 'status': status, 'details': details})` at the start and completion of each analysis engine.)*
  2. *Lines 110–140 (Input Validation & DoS Bounds):* "How does this route prevent server memory exhaustion?"  
     *(Answer: It checks `len(payload.code) > MAX_CODE_LENGTH_CHARS` (200,000 chars) and raises HTTP 413 Payload Too Large before passing code to AST parsing.)*
  3. *Lines 160–190 (Path Traversal Protection):* "How is uploaded file storage protected against `../../etc/passwd`?"  
     *(Answer: Filenames are wrapped in `os.path.basename()` to strip all directory traversal sequences before saving to isolated temp directories.)*

---

### Priority 5: `backend/main.py`
- **What it does:** Initializes the FastAPI app, configures CORS, mounts static assets, and registers rate-limiting and audit middlewares.
- **3 Most Likely Viva Questions:**
  1. *Lines 40–65 (Rate Limiting Middleware):* "How does the sliding window rate limiter work?"  
     *(Answer: It tracks request timestamps per client IP in a dictionary. Requests older than 60 seconds are purged, and if active requests exceed 30, it returns HTTP 429.)*
  2. *Lines 75–95 (CORS Configuration):* "Why did you restrict CORS origins instead of allowing `*`?"  
     *(Answer: Allowing `*` allows any malicious website opened in the developer's browser to send requests to `localhost:8000`. We restrict it to explicit local origin URLs.)*
  3. *Lines 110–135 (Application Lifespan):* "What happens during the FastAPI startup event?"  
     *(Answer: It initializes the database schema via `init_db()`, pre-warms the AST analyzer and sandbox engines, and verifies local Docker socket availability.)*

---

### Priority 6: `frontend/app.js`
- **What it does:** Manages dashboard state, WebSocket connections, Simple vs Technical view switching, and Stored XSS defense.
- **3 Most Likely Viva Questions:**
  1. *Lines 50–85 (XSS Defense):* "How do you prevent Stored XSS when rendering scan results?"  
     *(Answer: All dynamic strings pass through `escapeHtml()` converting `<>&"'` into safe HTML entities, or are rendered directly using DOM `element.textContent`.)*
  2. *Lines 120–160 (WebSocket Reconnection):* "How does the frontend handle WebSocket disconnects?"  
     *(Answer: It listens to the `onclose` event and updates the header badge to 'DISCONNECTED', providing a manual refresh fallback.)*
  3. *Lines 200–240 (Plain Verdict Mapping):* "How does Simple View translate raw scores into actionable guidance?"  
     *(Answer: Scores are mapped into 3 plain categories: 'No known indicators found (not a guarantee)' (0–29), 'Review Recommended' (30–69), and 'Do Not Install' (70–100), accompanied by concrete next-step action checklists.)*

---

# ROUND 6: HARDENING, SECURITY AUDIT & VIVA DEFENSE (15 In-Depth Questions)

### Q6.1: What is the "Fail-Closed" principle in SupplyShield, and how is it implemented when an error or syntax failure occurs?
- **What they are really testing:** Whether you understand resilient security engineering versus naive exception suppression.
- **Model Short Answer:** "In `backend/engine/risk_scorer.py` (lines 50–80), if AST parsing raises `SyntaxError`, `RecursionError`, or `MemoryError`, or if the sandbox crashes, times out, or lacks isolation, `is_ast_fault` or `is_sandbox_fault` is set to `True`. The score is floored at 50, and the verdict is forced to `INCONCLUSIVE` (treated as at least `SUSPICIOUS`, action `MANUAL_REVIEW_REQUIRED`), never `CLEAN` and never an unhandled 500 error."
- **Common Wrong Answer:** "If code has a syntax error, we just ignore it and return clean because it can't execute anyway."
- **Follow-up Trap (Honest Limitation):** *"What is the downside of failing closed on SyntaxError?"*  
  *(Answer: A legitimate package written in Python 3.13+ syntax scanned on a Python 3.12 runner will trigger a SyntaxError and be marked INCONCLUSIVE/SUSPICIOUS. We accept this false positive trade-off because malware authors deliberately construct malformed syntax to crash security scanners.)*

### Q6.2: Why is Docker container isolation strictly superior to Python audit hooks (`sys.addaudithook`)?
- **What they are really testing:** Understanding of operating system security boundaries versus interpreter-level hooks.
- **Model Short Answer:** "`sys.addaudithook` (PEP 578) operates exclusively within the Python runtime. In `backend/engine/sandbox.py`, if an attacker invokes native C extensions (`.pyd`/`.so`) or raw syscalls via `ctypes.cdll.msvcrt` or `ctypes.CDLL('libc.so.6')`, the Python audit hook is bypassed entirely. Hardened Docker containerization enforces kernel-level cgroups and Linux namespaces (`--network none`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--read-only`), making native syscall escapes impossible without a kernel exploit."
- **Common Wrong Answer:** "Python audit hooks are identical to Docker because both intercept system calls."
- **Follow-up Trap (Honest Limitation):** *"If Docker is superior, why does SupplyShield have weak host mode?"*  
  *(Answer: For developer usability in environments where Docker is not installed (such as local Windows workstations). However, it is disabled by default (refusal with INCONCLUSIVE) and runs only if `SUPPLYSHIELD_ALLOW_WEAK_MODE=1` is set, labeling all results as NO ISOLATION.)*

### Q6.3: Why must WebSocket connections (`/ws/telemetry` and `/ws/scan`) validate the HTTP Origin header?
- **What they are really testing:** WebSocket security architecture and Cross-Site WebSocket Hijacking (CSWSH).
- **Model Short Answer:** "Unlike standard cross-origin HTTP requests where browsers enforce Same-Origin Policy (SOP), browsers do NOT apply SOP to WebSocket handshakes (`ws://` / `wss://`). Any malicious website opened in the developer's browser could open `new WebSocket('ws://localhost:8000/ws/scan')` and interact with the scanner. In `backend/main.py` and `backend/api/websocket_feed.py`, we inspect `websocket.headers.get('origin')` against `settings.ALLOWED_WS_ORIGINS` and reject cross-origin handshakes with HTTP 403."
- **Common Wrong Answer:** "WebSockets are automatically protected by CORS middleware."
- **Follow-up Trap (Honest Limitation):** *"Does validating Origin protect against non-browser attackers?"*  
  *(Answer: No. A script using `curl` or Python `websockets` can forge any Origin header. Hence, API key authentication (`?token=` or handshake message) is enforced concurrently.)*

### Q6.4: How does SupplyShield protect against drive-by Cross-Site Request Forgery (CSRF) on multipart scan uploads?
- **What they are really testing:** Understanding of simple vs preflighted cross-origin requests and multipart attack vectors.
- **Model Short Answer:** "Standard HTML forms (`<form action='http://localhost:8000/api/scan/package' method='POST' enctype='multipart/form-data'>`) can submit files cross-site without triggering a CORS preflight. In `backend/main.py`, our custom CSRF guard checks all `multipart/form-data` POSTs and requires a custom header: either `X-Requested-With: XMLHttpRequest` or `X-API-Key`. Because standard HTML forms cannot set custom headers, drive-by CSRF attacks fail with HTTP 403 Forbidden."
- **Common Wrong Answer:** "CSRF tokens stored in cookies are the only way to stop form attacks."
- **Follow-up Trap (Honest Limitation):** *"Can an attacker bypass this if CORS allows all origins (`*`)?"*  
  *(Answer: If `Access-Control-Allow-Origin: *` were enabled with credentials, an attacker could fetch with custom headers. We strictly restrict CORS to localhost/127.0.0.1 in `backend/main.py`.)*

### Q6.5: How does SupplyShield defeat DNS Rebinding attacks targeting localhost services?
- **What they are really testing:** Browser security models and network boundary bypasses.
- **Model Short Answer:** "In a DNS rebinding attack, an attacker controls a domain whose DNS record initially resolves to their IP, then immediately re-binds to `127.0.0.1`. The victim's browser makes requests to `http://attacker.com:8000`, communicating with the local SupplyShield service. We use Starlette's `TrustedHostMiddleware` in `backend/main.py`, which validates the HTTP `Host` header against `ALLOWED_HOSTS` (`localhost`, `127.0.0.1`), immediately rejecting any rebinding domain with HTTP 400 Bad Request."
- **Common Wrong Answer:** "DNS rebinding is stopped by HTTPS certificates alone."
- **Follow-up Trap (Honest Limitation):** *"What happens if a developer accesses SupplyShield via their machine's LAN IP?"*  
  *(Answer: The request is blocked with HTTP 400 unless that specific IP or hostname is added to `ALLOWED_HOSTS` in `config.py`.)*

### Q6.6: How does the audit log ensure tamper-evident integrity against retroactive modification?
- **What they are really testing:** Cryptographic hashing, blockchain-style ledgers, and forensic audit integrity.
- **Model Short Answer:** "In `backend/database.py`, every audit record stored in SQLite computes a cryptographic block hash: `record_hash = SHA-256(prev_hash + package_name + verdict + score + findings_json + timestamp)`. Each row stores the previous row's hash, forming an immutable hash chain. The function `verify_audit_chain()` and CLI command `python cli.py audit-verify` verify the chain from the genesis record; if an attacker modifies a verdict or deletes a row, the chain breaks."
- **Common Wrong Answer:** "SQLite database tables are read-only so they cannot be modified."
- **Follow-up Trap (Honest Limitation):** *"Can an attacker with local OS write access rewrite the database and recompute the entire hash chain?"*  
  *(Answer: Yes, if the attacker compromises the server itself, they can recalculate a valid chain forward. To prevent this in production, the tip hash must be periodically committed to an external append-only log or transparency notary like Sigstore/Rekor.)*

### Q6.7: How is the gateway rate limiter protected against memory exhaustion (DoS), and what are its scaling limits?
- **What they are really testing:** Resource bounding, algorithmic complexity, and distributed architecture limits.
- **Model Short Answer:** "In `backend/main.py`, the IP tracking dictionary is bounded by `MAX_TRACKED_IPS = 10,000`. The middleware automatically evicts stale IP records older than 10 minutes. Furthermore, it rejects spoofed `X-Forwarded-For` headers by default, inspecting client IP from the direct socket unless `TRUSTED_PROXY=True` is enabled."
- **Common Wrong Answer:** "Python dictionaries have unlimited memory so rate limiters don't need bounding."
- **Follow-up Trap (Honest Limitation):** *"How does this rate limiter behave in a multi-worker cluster?"*  
  *(Answer: It is currently single-process and in-memory. In a multi-worker Gunicorn or clustered deployment, each worker maintains an independent dictionary, requiring a distributed cache like Redis for cluster-wide limits.)*

### Q6.8: Why do you report Precision, Recall, and F1-Score instead of Detection Accuracy in security evaluations?
- **What they are really testing:** Understanding of machine learning / security benchmark metrics under severe class imbalance.
- **Model Short Answer:** "Software supply-chain datasets have extreme class imbalance (50 benign : 22 malicious in our benchmark; in real registries, benign packages outnumber malware 10,000:1). A naive 'dummy' detector that classifies every package as CLEAN achieves 69.4% accuracy despite having 0% recall. Precision (`TP / (TP + FP)`) and Recall (`TP / (TP + FN)`) directly measure threat interception and false alarm resistance independently of class distribution."
- **Common Wrong Answer:** "Accuracy is the standard metric in all computer science benchmarks."
- **Follow-up Trap (Honest Limitation):** *"Does 100% recall on 22 samples mean zero false negatives in real PyPI?"*  
  *(Answer: No. 100% recall reflects complete detection across our 22 modeled threat categories. Novel or unmodeled zero-day evasions in the wild can still evade static or dynamic rules.)*

### Q6.9: What is a Wilson 95% Confidence Interval and why is it used for your metrics?
- **What they are really testing:** Statistical rigor, binomial proportions, and avoiding overfitted benchmark claims.
- **Model Short Answer:** "With small sample sizes (such as 22 malicious and 50 benign packages), point estimates like '100% recall' or '0% false positive rate' are misleading. The Wilson score interval computes confidence bounds for binomial proportions without assuming a normal distribution (which fails near 0 and 1). In `benchmarks/RESULTS.md`, our 95% Wilson interval for Recall is `[85.13%, 100.00%]`, honestly stating that true underlying recall falls in that range with 95% confidence."
- **Common Wrong Answer:** "A confidence interval is the percentage of tests that passed without errors."
- **Follow-up Trap (Honest Limitation):** *"How can you narrow the Wilson confidence interval?"*  
  *(Answer: By expanding the ground-truth benchmark corpus to hundreds or thousands of packages from datasets like DataDog's malicious package dataset.)*

### Q6.10: How does SupplyShield defend its AST static analyzer against Algorithmic Complexity / DoS attacks?
- **What they are really testing:** Parser vulnerability defenses, stack exhaustion, and algorithmic complexity attacks.
- **Model Short Answer:** "In `backend/engine/ast_analyzer.py`, we enforce three strict resource guards:
  1. Node budget: `MAX_AST_NODES = 50,000` halts traversal if an adversary submits an astronomical AST.
  2. Decoded byte budget: `MAX_TOTAL_DECODED_BYTES = 500,000` prevents exponential memory expansion from recursive base64/zlib unpacking.
  3. Recursion depth: `MAX_RECURSION_DEPTH = 3` bounds nested payload analysis. If a `RecursionError` occurs, it is caught and assigned verdict `INCONCLUSIVE` (fail-closed) with score 50."
- **Common Wrong Answer:** "Python AST traversal is in C, so it is immune to DoS."
- **Follow-up Trap (Honest Limitation):** *"What happens to code after node 50,000?"*  
  *(Answer: It is not analyzed statically; however, the package is flagged with `SEC-AST-LIMIT-NODES` and assigned verdict INCONCLUSIVE (fail-closed).)*

### Q6.11: How does dynamic sleep-skipping work across different asynchronous and threading primitives?
- **What they are really testing:** Dynamic instrumentation, runtime hooking, and anti-evasion engineering.
- **Model Short Answer:** "Malware authors use delay evasion (`time.sleep(120)`) to exceed standard sandbox watchdogs (10 seconds). In `backend/engine/sandbox.py`, we inject a hook that monkeypatches `time.sleep`, `threading.Event().wait()`, and `select.select()`, clamping requested timeouts to a maximum of 0.05 seconds while recording finding `DYN-SLEEP-001` with the intercepted duration."
- **Common Wrong Answer:** "Sleep-skipping speeds up the computer's CPU clock during detonation."
- **Follow-up Trap (Honest Limitation):** *"Can sleep-skipping fast-forward a CPU busy-wait spinloop?"*  
  *(Answer: No. A loop like `while time.time() < target: pass` does not call sleep functions. It runs until the 10-second watchdog issues a SIGKILL and assigns INCONCLUSIVE.)*

### Q6.12: Why were CLI exit codes standardized to 0, 1, and 2, and how do they integrate with CI/CD pipelines?
- **What they are really testing:** DevSecOps ergonomics, exit code contracts, and automated gate integration.
- **Model Short Answer:** "In `backend/cli.py`, exit codes follow Unix DevSecOps conventions:
  - `0`: Clean package (no known indicators found).
  - `1`: Suspicious package, inconclusive analysis, or warning threshold met (`--fail-on SUSPICIOUS`).
  - `2`: Critical malicious package (`CRITICAL_MALICIOUS` verdict or fatal security block).
  This allows CI/CD pipelines (`.github/workflows/supplyshield-security-audit.yml`) to differentiate between ambiguous packages requiring human review (exit code 1) versus severe exploit attempts requiring immediate automated pipeline blocking (exit code 2)."
- **Common Wrong Answer:** "Exit code 1 is the only exit code Python supports for errors."
- **Follow-up Trap (Honest Limitation):** *"What happens if a CI runner only checks `exit != 0`?"*  
  *(Answer: Both suspicious and critical packages will fail the build; developers should configure `--fail-on` according to organizational risk tolerance.)*

### Q6.13: What is combosquatting, and how is it detected compared to traditional typosquatting?
- **What they are really testing:** Understanding of package registry naming threats and lexical analysis.
- **Model Short Answer:** "Traditional typosquatting uses small edit distances (Levenshtein distance <= 2) to mimic target names (e.g., `reqeusts` vs `requests`). Combosquatting combines a well-known brand or package name with common prefixes or suffixes (e.g., `python-requests`, `requests-utils`, `requests2`, `aws-boto3`). In `backend/engine/ast_analyzer.py`, `check_typosquat()` tests both Levenshtein distance and token combinations (`pkg-tool`, `python-pkg`, `pkg2`) against a documented, bounded list of top PyPI packages."
- **Common Wrong Answer:** "Combosquatting is just multiple hackers attacking simultaneously."
- **Follow-up Trap (Honest Limitation):** *"Can combosquatting heuristics flag legitimate third-party extensions?"*  
  *(Answer: Yes, legitimate libraries like `requests-toolbelt` match prefix/suffix patterns. We assign combosquatting a MEDIUM severity score (25), requiring additional behavioral indicators to trigger blocking.)*

### Q6.14: How does SupplyShield identify Trojan Source attacks (CVE-2021-42574) without creating false positives on legitimate Arabic or Hebrew text?
- **What they are really testing:** Unicode bidirectional text processing, CVE knowledge, and internationalization awareness.
- **Model Short Answer:** "Trojan Source exploits invisible Unicode Bidirectional (Bidi) override characters (`\u202E`, `\u202D`, etc.) to visually invert code logic while compiling in reverse order. In `backend/engine/ast_analyzer.py`, `check_trojan_source_line()` checks for Bidi override codepoints. However, to eliminate false positives on legitimate bilingual docstrings or comments in Arabic or Hebrew, it checks whether the line contains genuine Arabic/Hebrew script (`[\u0600-\u06FF]`), starts with a `#` comment, and uses balanced embedding/pop formatting."
- **Common Wrong Answer:** "We ban all Unicode characters in Python files."
- **Follow-up Trap (Honest Limitation):** *"Are Bidi characters permitted in executable code strings?"*  
  *(Answer: No. In active code expressions, Bidi overrides are always flagged, as they have no valid syntax purpose and pose severe visual spoofing risks.)*

### Q6.15: What is a scoring oracle attack, and how is it mitigated in SupplyShield?
- **What they are really testing:** Adversarial machine learning, side-channel feedback, and black-box evasion.
- **Model Short Answer:** "An adversary attempting to publish malware might submit iterative variations of an obfuscated script to the scanner's API, using the score returned (e.g. 'Score: 39 vs 40') to pinpoint exact detection thresholds and craft an evasion. We mitigate this by:
  1. Bounding and rate-limiting scanning endpoints.
  2. Returning high-level verdict categories (`CLEAN`, `SUSPICIOUS`, `INCONCLUSIVE`, `CRITICAL_MALICIOUS`) and plain English explanations rather than fine-grained numeric error hints.
  3. Requiring API key authentication on history and report query endpoints."
- **Common Wrong Answer:** "A scoring oracle is an Oracle database that calculates risk scores."
- **Follow-up Trap (Honest Limitation):** *"Does this protect against white-box attacks?"*  
  *(Answer: No. In open-source systems where adversaries have access to the source code, they can inspect scoring formulas directly. Defense relies on defense-in-depth across AST and sandbox layers rather than obscurity.)*

### Q6.16: How does `eval/run_eval.py` work, and why are its results separate from `benchmarks/REAL_PYPI_RESULTS.md`?
- **What they are really testing:** Experimental discipline and understanding benchmark bias.
- **Model Short Answer:** "`eval/run_eval.py` runs `scan_file_local()` on 20 tiny synthetic samples (10 benign + 10 synthetic suspicious patterns in `eval/samples/`), saves `eval/results.csv`, and computes `TP=10, FP=0, FN=0, TN=10` (100% precision/recall) using `compute_metrics()`. We separate this from `benchmarks/REAL_PYPI_RESULTS.md` (50 real PyPI sdists = 76% FPR) and `datadog_real/` (3/5 real packages flagged statically) so we never claim synthetic accuracy applies directly to wild packages."
- **Common Wrong Answer:** "Because 100% on 20 synthetic samples means our scanner is production-ready."
- **Follow-up Trap (Honest Limitation):** *"What did the DataDog real-malware subset miss, and why?"*  
  *(Answer: `datadog_Roblox-com_setup.py` scored 0 (`MISSED`) because its payload was listed inside `install_requires` transitive dependencies rather than inline Python calls in `setup.py`; `datadog_0wneg_setup.py` also scored 0 because a PoC touching `~/0wneg` lacks dangerous shell, socket, or sensitive credential targets.)*

### Q6.17: How does the optional Gemini explanation (`explain_finding`) stay safe and fail-open?
- **What they are really testing:** Secret hygiene, privacy boundaries, and optional AI fallback engineering.
- **Model Short Answer:** "In `backend/services/ai_explain.py`, `explain_finding(snippet)` checks `GEMINI_API_KEY` from the environment (returning `None` immediately if unset), slices the input to at most `[:500]` characters so full packages are never leaked externally, passes the key via the `x-goog-api-key` header over `urllib.request` with a 5-second timeout, and returns `None` cleanly inside `try/except`. Reports render an HTML-escaped `AI explanation:` line only when non-None."
- **Common Wrong Answer:** "We send the entire uploaded file to the LLM and fail the scan if the API call doesn't return."
- **Follow-up Trap (Honest Limitation):** *"Can the LLM explanation override the risk score or verdict?"*  
  *(Answer: No. Scoring and verdicts are 100% deterministic in `risk_scorer.py`; AI output is purely advisory text and can occasionally hallucinate or miss subtle context.)*

### Q6.18: Why did running SupplyShield statically on 50 real PyPI packages produce a 76% False Positive Rate?
- **What they are really testing:** Whether you actually ran your tool on real data and understand root causes.
- **Model Short Answer:** "Because raw production PyPI packages ship `tests/`, `docs/conf.py`, `setup.py` C-compiler callers (`subprocess.run`), dynamic Python 2/3 import helpers (`six`, `numpy`), and legitimate high-entropy Unicode/lookup tables (`idna`, `charset-normalizer`). Also, `detect_combosquats('six')` matched `'pip'` at Levenshtein distance 2. Measuring this honestly in `REAL_PYPI_RESULTS.md` shows clear next steps: filter `tests/` weight, restrict Levenshtein typosquat checks to names of length >= 5, and use call-context heuristics."
- **Common Wrong Answer:** "There are zero false positives in real PyPI packages."
- **Follow-up Trap (Honest Limitation):** *"Why didn't you silently delete those test packages from the benchmark to make the number look good?"*  
  *(Answer: Cherry-picking or hiding failures destroys credibility in security engineering; documenting exact false positives and misses drives targeted v2 fixes.)*

