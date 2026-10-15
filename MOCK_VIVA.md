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
| **Detection Quality** | "Our tool has 0% false positives and is 100% foolproof." | "On our 72-package benchmark, the engine achieved a **4.00% False Positive Rate** and **90.91% Recall** using heuristic and behavioral indicators." |
| **Security Maturity** | "This provides military-grade, bulletproof container isolation." | "This is an **educational prototype**; in production, Docker should be backed by microVM isolation like AWS Firecracker or gVisor to prevent kernel escapes." |
| **Static vs Dynamic** | "Static analysis catches all malware without ever running it." | "Static AST analysis has a median latency of **1.15 ms** for fast pre-filtering, while the dynamic sandbox catches runtime evasion and obfuscated strings." |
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
  *(Answer: `pip-audit` checks package names against databases of known disclosed CVEs. If an attacker publishes a zero-day malicious package today, it has no CVE entry yet. SupplyShield inspects the raw code and behavior directly.)*

### Q1.2: Why use an Abstract Syntax Tree (AST) instead of Regular Expressions (Regex) for static analysis?
- **What they are really testing:** Fundamentals of compilers and syntactic parsing.
- **Model Short Answer:** "Regex operates on unstructured text. It can be fooled by string splitting (`'o' + 's'`), whitespace, multiline breaks, comments, and variable aliasing (`o = __import__('os')`). The AST compiler parses code into structured syntax nodes (`Call`, `Import`, `Assign`). In `backend/engine/ast_analyzer.py`, we track alias mappings (`self.aliases`) and perform constant folding, allowing us to detect malicious intent regardless of formatting."
- **Common Wrong Answer:** "AST is faster than Regex because Python compiles it to machine code."
- **Follow-up Trap:** *"Can AST static analysis alone detect every payload? Why or why not?"*  
  *(Answer: No, because dynamic payloads using `base64.b64decode()` received over a network socket or decrypted at runtime cannot be statically resolved without execution.)*

### Q1.3: What is the purpose of dynamic sandboxing if we already have static AST checks?
- **What they are really testing:** Understanding defense-in-depth and dynamic analysis trade-offs.
- **Model Short Answer:** "Static analysis has low latency (median 1.15 ms in our benchmarks), but it cannot observe runtime behavior—such as network socket connections, dynamically generated shell commands, or environment variable reads via indirect reflection. The dynamic sandbox detonates the code in an isolated container to capture actual system calls and canary file access."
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
- **Model Short Answer:** "A False Positive is flagging benign code as malicious; a False Negative is missing real malware. In a pre-commit or CI/CD gate, False Negatives introduce catastrophic security breaches, while excessive False Positives cause developer alert fatigue and build blockage. SupplyShield balances this by keeping False Positive Rate at **4.00%** while maintaining **90.91% Recall** on our benchmark."
- **Common Wrong Answer:** "False positives are never acceptable, any positive alert must always be malware."
- **Follow-up Trap:** *"Give an example of a benign code pattern that triggers a false positive in SupplyShield."*  
  *(Answer: `benchmarks/samples/benign/22_env_loader.py` reads environment variables legitimately, scoring a 40/SUSPICIOUS baseline because the heuristic notes environment variable access.)*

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
- **Model Short Answer:** "I used a test-driven, risk-first approach. Phase 1 was strictly the backend detection engines and test suite (83 tests) to prove the core concept worked. Only when the detection logic was mathematically sound and benchmarked did I build the web dashboard, CLI, and presentation materials. I deliberately left out complex dynamic multi-threading analysis to keep the system deterministic."
- **Common Wrong Answer:** "I built whatever feature seemed fun on that day."
- **Follow-up Trap:** *"If you had two more weeks, what would be the single highest priority feature to add?"*  
  *(Answer: Upgrading the sandbox container layer to microVMs via Firecracker and implementing symbolic execution for obfuscated string decoders.)*

### Q5.4: If a viva examiner or senior engineer tells you that AST static analysis is too easy to bypass, how do you respond?
- **What they are really testing:** Professional composure, receptivity to feedback, and technical justification.
- **Model Short Answer:** "I completely agree with them. Pure AST analysis has inherent blind spots—such as runtime payloads pulled over the network or complex dynamic reflection. That is why SupplyShield is explicitly designed as a multi-stage pipeline: Stage 1 AST serves as a lightweight 1.15ms pre-filter, but suspicious packages are passed to Stage 2 dynamic sandbox detonation where runtime behavior is observed."
- **Common Wrong Answer:** "They are wrong; my AST parser catches everything."
- **Follow-up Trap:** *"Why not just run the dynamic sandbox on every single package and skip AST entirely?"*  
  *(Answer: Latency and compute cost. Dynamic detonation has a median latency of 356 ms and requires isolated container instantiation, which would stall high-velocity developer pre-commit workflows.)*

### Q5.5: How did you ensure you weren't building on false claims or fake metrics?
- **What they are really testing:** Scientific honesty, integrity, and reproducibility.
- **Model Short Answer:** "We established strict ground rules early: no invented numbers, no hardcoded scores, and no fake badges. Every metric in our documentation comes from automated scripts committed in the repo: `benchmarks/evaluate.py` executed across 72 real packages, generating `benchmarks/RESULTS.md`. If a metric was not measured, we explicitly marked it as a TODO or documented it as a limitation."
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
     *(Answer: Scores are mapped into 3 plain categories: 'Safe to Install' (0–29), 'Review Recommended' (30–69), and 'Do Not Install' (70–100), accompanied by concrete next-step action checklists.)*
