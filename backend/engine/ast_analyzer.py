"""
SupplyShield - Abstract Syntax Tree (AST) Static Security Engine
Parses Python source code into AST representations to identify dangerous imports,
command executions, dynamic code evaluation, credential theft patterns, and
obfuscation before code is detonated or installed.

Features:
- Full alias resolution (e.g. from os import system as s; import subprocess as sp)
- Constant folding for dynamic call construction, string reversal ([::-1]), "".join(), chr(), and rot13
- Context-aware scoring (safe literal lists vs shell=True command injection)
- Multi-layer recursive unpacking (Base64, Hex, zlib/gzip, rot13, single-byte XOR)
- AST DoS Hardening: Node budget caps (50,000), total decoded bytes caps (500,000), recursion & memory error guards
- Trojan Source Bidi filtering reducing false positives on legitimate bilingual RTL comments
- Package-level scope: Combosquatting detection, .pth execution hooks, compiled binary artifact audits
"""

import ast
import re
import math
import time
import base64
import zlib
import codecs
import os
from typing import Dict, List, Any, Optional

# Trojan Source Bidirectional Unicode Control Characters (CVE-2021-42574)
BIDI_OVERRIDE_CHARS = {
    '\u202A': 'LEFT-TO-RIGHT EMBEDDING (LRE)',
    '\u202B': 'RIGHT-TO-LEFT EMBEDDING (RLE)',
    '\u202D': 'LEFT-TO-RIGHT OVERRIDE (LRO)',
    '\u202E': 'RIGHT-TO-LEFT OVERRIDE (RLO)',
    '\u202C': 'POP DIRECTIONAL FORMATTING (PDF)',
    '\u2066': 'LEFT-TO-RIGHT ISOLATE (LRI)',
    '\u2067': 'RIGHT-TO-LEFT ISOLATE (RLI)',
    '\u2068': 'FIRST STRONG ISOLATE (FSI)',
    '\u2069': 'POP DIRECTIONAL ISOLATE (PDI)'
}

# Credential and sensitive host system file regex patterns
SENSITIVE_PATTERNS = [
    r"\.ssh[/\\]id_rsa",
    r"\.ssh[/\\]id_ed25519",
    r"\.aws[/\\]credentials",
    r"(?:^|[/\\])\.env(?:\.local|\.dev|\.prod|\.test)?(?:\'|\"|$|[/\\])",
    r"/etc/shadow",
    r"/etc/passwd",
    r"\.config[/\\]gcloud",
    r"chrome.*cookies",
    r"cookies\.sqlite",
    r"AppData.*Chrome",
    r"SUPPLYSHIELD_CANARY"
]

# Network and exfiltration library imports
NETWORK_IMPORT_MODULES = [
    "requests", "httpx", "aiohttp", "urllib", "urllib2", "urllib3",
    "http.client", "ftplib", "smtplib", "imaplib", "paramiko", "socket"
]

# File deletion / anti-forensic function calls
FILE_DELETION_CALLS = [
    "os.remove", "os.unlink", "os.rmdir", "shutil.rmtree",
    "pathlib.Path.unlink", "pathlib.Path.rmdir"
]

# Decompression functions used in multi-stage unpackers
DECOMPRESSION_CALLS = [
    "zlib.decompress", "gzip.decompress", "bz2.decompress", "lzma.decompress"
]

LOGIC_BOMB_SLEEP_THRESHOLD = 30.0

# AST DoS and Resource Protection Limits
MAX_AST_NODES = 50_000
MAX_TOTAL_DECODED_BYTES = 500_000
MAX_RECURSION_DEPTH = 3
MAX_AST_ANALYSIS_SECONDS = 3.0  # Per-file time budget for static AST traversal

POPULAR_PYPI_PACKAGES = [
    "requests", "urllib3", "numpy", "pandas", "flask", "django",
    "cryptography", "boto3", "torch", "scipy", "setuptools", "pip",
    "wheel", "certifi", "idna", "charset-normalizer", "pydantic",
    "fastapi", "pillow", "pytest", "black", "mypy", "click", "jinja2"
]


def check_trojan_source_line(line: str) -> bool:
    """
    Evaluates whether a line contains a genuine Trojan Source exploit (CVE-2021-42574).
    Reduces false positives for legitimate RTL bilingual text (Arabic/Hebrew) in comments.
    """
    found_chars = [c for c in line if c in BIDI_OVERRIDE_CHARS]
    if not found_chars:
        return False

    has_rtl_script = bool(re.search(r'[\u0600-\u06FF\u0590-\u05FF]', line))
    embed_count = sum(1 for c in found_chars if c in ('\u202A', '\u202B', '\u202D', '\u202E'))
    pdf_count = sum(1 for c in found_chars if c == '\u202C')
    isolate_count = sum(1 for c in found_chars if c in ('\u2066', '\u2067', '\u2068'))
    pdi_count = sum(1 for c in found_chars if c == '\u2069')
    is_balanced = (embed_count == pdf_count) and (isolate_count == pdi_count)

    stripped = line.strip()
    is_comment = stripped.startswith('#')

    # If legitimate RTL alphabet is present in a comment and formatting is balanced, avoid FP
    if has_rtl_script and is_comment and is_balanced:
        return False

    return True


def levenshtein_distance(s1: str, s2: str) -> int:
    """Standard Levenshtein string distance algorithm."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def detect_combosquats(package_name: str) -> List[Dict[str, Any]]:
    """Detects combosquatting and typosquatting against high-value top PyPI dependencies."""
    findings = []
    clean_name = package_name.lower().replace("_", "-").strip()
    if clean_name.endswith(".py"):
        clean_name = clean_name[:-3]
    
    prefixes = ["python-", "py-", "lib-", "utils-"]
    suffixes = ["-python", "-utils", "-lib", "-client", "-core", "2", "3", "-security", "-dev"]
    
    for target in POPULAR_PYPI_PACKAGES:
        if clean_name == target:
            continue
        
        is_combo = False
        for p in prefixes:
            if clean_name == p + target:
                is_combo = True
                break
        if not is_combo:
            for s in suffixes:
                if clean_name == target + s:
                    is_combo = True
                    break
                    
        if is_combo:
            findings.append({
                "rule_id": "SEC-PKG-COMBOSQUAT",
                "severity": "HIGH",
                "title": f"Combosquatting Pattern Targeting '{target}'",
                "message": f"Package name '{package_name}' matches combosquatting pattern targeting popular dependency '{target}'.",
                "line": 1,
                "snippet": package_name,
                "mitre_tag": "T1036.005 Masquerading: Match Legitimate Name",
                "mitre_justification": "Adversary mimics reputable package using prefix/suffix combination to trick developers."
            })
            continue

        if abs(len(clean_name) - len(target)) <= 2:
            dist = levenshtein_distance(clean_name, target)
            if 1 <= dist <= 2:
                findings.append({
                    "rule_id": "SEC-PKG-TYPOSQUAT",
                    "severity": "HIGH",
                    "title": f"Typosquatting Target Detected ('{target}')",
                    "message": f"Package name '{package_name}' has Levenshtein distance {dist} from popular dependency '{target}'.",
                    "line": 1,
                    "snippet": package_name,
                    "mitre_tag": "T1036.005 Masquerading: Match Legitimate Name",
                    "mitre_justification": "Typographic misspelling deployed to harvest accidental download traffic."
                })
    return findings


def safe_decompress(data_bytes: bytes, max_bytes: int = 500_000) -> Optional[bytes]:
    """Safely decompresses zlib or gzip data with decompression bomb prevention."""
    try:
        d = zlib.decompressobj()
        out = d.decompress(data_bytes, max_bytes)
        if d.unconsumed_tail:
            return None
        return out
    except Exception:
        pass
    try:
        import gzip
        decompressed = gzip.decompress(data_bytes)
        if len(decompressed) > max_bytes:
            return None
        return decompressed
    except Exception:
        pass
    return None


def check_single_byte_xor(data_bytes: bytes) -> Optional[str]:
    """Scans byte sequence for single-byte XOR obfuscated system commands."""
    targets = [b"import ", b"os.system", b"subprocess", b"/bin/sh", b"powershell", b"socket.", b"exec(", b"eval("]
    for key in range(1, 256):
        xored = bytes(b ^ key for b in data_bytes)
        for target in targets:
            if target in xored:
                try:
                    return xored.decode("utf-8", errors="replace")
                except Exception:
                    return None
    return None


class ASTSecurityVisitor(ast.NodeVisitor):
    """
    Compiler-level NodeVisitor traversing the AST with alias tracking,
    constant expression evaluation, and context-sensitive risk scoring.
    """

    def __init__(self, raw_lines: List[str], current_depth: int = 0, total_decoded_bytes: int = 0, start_time: Optional[float] = None, time_budget: float = MAX_AST_ANALYSIS_SECONDS):
        self.raw_lines = raw_lines
        self.current_depth = current_depth
        self.total_decoded_bytes = total_decoded_bytes
        self.visited_nodes = 0
        self.start_time = start_time if start_time is not None else time.monotonic()
        self.time_budget = time_budget
        self.findings: List[Dict[str, Any]] = []
        self.dangerous_calls_count = 0
        self.obfuscated_strings_count = 0
        self.imported_modules: List[str] = []
        # Alias map: tracks custom import bindings (e.g. s -> os.system, sp -> subprocess)
        self.aliases: Dict[str, str] = {}

    def visit(self, node: ast.AST):
        """Bounded traversal enforcing MAX_AST_NODES and per-file time budget DoS guard."""
        self.visited_nodes += 1
        if self.visited_nodes % 250 == 0:
            if (time.monotonic() - self.start_time) > self.time_budget:
                raise TimeoutError(f"AST static traversal exceeded per-file time budget of {self.time_budget:.1f}s")
        if self.visited_nodes > MAX_AST_NODES:
            self.findings.append({
                "rule_id": "SEC-AST-LIMIT-NODES",
                "severity": "HIGH",
                "title": f"AST Node Budget Exceeded ({MAX_AST_NODES}+ nodes)",
                "message": f"Source tree exceeded node limit of {MAX_AST_NODES}. Halting traversal to prevent DoS.",
                "line": getattr(node, "lineno", 1),
                "snippet": self._get_snippet(getattr(node, "lineno", None)),
                "mitre_tag": "T1497 Virtualization/Sandbox Evasion",
                "mitre_justification": "Astronomical node counts deployed as algorithmic complexity attack against AST analyzers."
            })
            return
        super().visit(node)

    def _get_snippet(self, lineno: Optional[int]) -> str:
        if lineno is not None and 1 <= lineno <= len(self.raw_lines):
            return self.raw_lines[lineno - 1].strip()
        return ""

    def _evaluate_constant_str(self, node: ast.AST) -> Optional[str]:
        """
        Evaluates string constants and constant-folded expressions:
        - String additions ('a' + 'b')
        - String reversals ('metsys'[::-1])
        - String joins (''.join([...]))
        - chr() / bytes() expressions
        - rot13 decoded strings (codecs.decode(..., 'rot13'))
        """
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return node.value
            return None

        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            operand = self._evaluate_constant_str(node.operand) if isinstance(node.operand, ast.Constant) else None
            if isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, (int, float)):
                return -node.operand.value

        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._evaluate_constant_str(node.left)
            right = self._evaluate_constant_str(node.right)
            if left is not None and right is not None:
                return left + right

        elif isinstance(node, ast.Subscript):
            val = self._evaluate_constant_str(node.value)
            if isinstance(val, str) and isinstance(node.slice, ast.Slice):
                step = None
                if isinstance(node.slice.step, ast.UnaryOp) and isinstance(node.slice.step.op, ast.USub):
                    if isinstance(node.slice.step.operand, ast.Constant) and node.slice.step.operand.value == 1:
                        step = -1
                elif isinstance(node.slice.step, ast.Constant) and node.slice.step.value == -1:
                    step = -1
                if step == -1:
                    return val[::-1]

        elif isinstance(node, ast.Call):
            # chr(n)
            if isinstance(node.func, ast.Name) and node.func.id == "chr" and node.args:
                if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, int):
                    return chr(node.args[0].value)

            # "".join([...])
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "join":
                sep = self._evaluate_constant_str(node.func.value)
                if isinstance(sep, str) and node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
                    elts = [self._evaluate_constant_str(elt) for elt in node.args[0].elts]
                    if all(isinstance(e, str) for e in elts):
                        return sep.join(elts)

            # codecs.decode(s, 'rot13')
            elif (isinstance(node.func, ast.Attribute) and node.func.attr == "decode") or \
                 (isinstance(node.func, ast.Name) and node.func.id == "decode"):
                if len(node.args) >= 2:
                    s = self._evaluate_constant_str(node.args[0])
                    codec = self._evaluate_constant_str(node.args[1])
                    if isinstance(s, str) and isinstance(codec, str) and codec.lower() in ("rot13", "rot_13"):
                        return codecs.decode(s, "rot_13")

        return None

    def _resolve_callable_name(self, node: ast.AST) -> str:
        """
        Resolves callable expressions to normalized module.function paths,
        handling aliases, getattr calls, and dynamic module loaders.
        """
        # Case 1: Simple Name (e.g. eval, or alias 's')
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)

        # Case 2: Attribute access (e.g. os.system, sp.Popen)
        elif isinstance(node, ast.Attribute):
            base = self._resolve_callable_name(node.value)
            full_name = f"{base}.{node.attr}" if base else node.attr
            return self.aliases.get(full_name, full_name)

        # Case 3: Call expression returning module or function (getattr, __import__, importlib)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "getattr" and len(node.args) >= 2:
                base = self._resolve_callable_name(node.args[0])
                attr = self._evaluate_constant_str(node.args[1])
                if base and attr:
                    full_name = f"{base}.{attr}"
                    return self.aliases.get(full_name, full_name)

            elif isinstance(node.func, ast.Name) and node.func.id == "__import__" and node.args:
                mod_name = self._evaluate_constant_str(node.args[0])
                if mod_name:
                    return self.aliases.get(mod_name, mod_name)

            elif isinstance(node.func, ast.Attribute) and node.func.attr == "import_module" and node.args:
                mod_name = self._evaluate_constant_str(node.args[0])
                if mod_name:
                    return self.aliases.get(mod_name, mod_name)

        return ""

    # ─────────────────────────────────────────────────────────────────────────
    # IMPORT TRACKING (ALIAS RESOLUTION)
    # ─────────────────────────────────────────────────────────────────────────
    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            self.imported_modules.append(alias.name)
            if alias.asname:
                self.aliases[alias.asname] = alias.name
            else:
                self.aliases[alias.name] = alias.name

            if alias.name in ["pty", "ctypes"]:
                self.findings.append({
                    "rule_id": "SEC-IMP-001",
                    "severity": "MEDIUM",
                    "title": f"Low-Level System Import ({alias.name})",
                    "message": f"Module '{alias.name}' can be leveraged for terminal hijacking or raw memory manipulation.",
                    "line": node.lineno,
                    "snippet": self._get_snippet(node.lineno),
                    "mitre_tag": "T1059 Command and Scripting Interpreter",
                    "mitre_justification": f"Imported low-level interface ({alias.name}) often used to evade high-level monitoring."
                })
            elif alias.name in NETWORK_IMPORT_MODULES:
                self.findings.append({
                    "rule_id": "SEC-IMP-002",
                    "severity": "LOW",
                    "title": f"Network Communication Library Import ({alias.name})",
                    "message": f"Module '{alias.name}' provides network communication capabilities.",
                    "line": node.lineno,
                    "snippet": self._get_snippet(node.lineno),
                    "mitre_tag": "T1071 Application Layer Protocol",
                    "mitre_justification": "Network socket or HTTP library capable of C2 communication or data exfiltration."
                })
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        mod = node.module or ""
        if mod:
            self.imported_modules.append(mod)

        for alias in node.names:
            full_target = f"{mod}.{alias.name}" if mod else alias.name
            if alias.asname:
                self.aliases[alias.asname] = full_target
            else:
                self.aliases[alias.name] = full_target

        mod_base = mod.split(".")[0]
        if mod_base in NETWORK_IMPORT_MODULES or mod in NETWORK_IMPORT_MODULES:
            self.findings.append({
                "rule_id": "SEC-IMP-002",
                "severity": "LOW",
                "title": f"Network/HTTP Library Import (from {mod})",
                "message": f"Module '{mod}' enables outbound HTTP/TCP data transmission.",
                "line": node.lineno,
                "snippet": self._get_snippet(node.lineno),
                "mitre_tag": "T1071 Application Layer Protocol",
                "mitre_justification": "Imported networking module capable of remote communication."
            })
        self.generic_visit(node)

    # ─────────────────────────────────────────────────────────────────────────
    # CALL VISITATION & CONTEXT-AWARE RISK EVALUATION
    # ─────────────────────────────────────────────────────────────────────────
    def visit_Call(self, node: ast.Call):
        func_name = self._resolve_callable_name(node.func)
        lineno = getattr(node, 'lineno', None)
        snippet = self._get_snippet(lineno)

        # Rule 1: Dynamic Execution (eval, exec, compile)
        if func_name in ["eval", "exec", "compile", "__import__"]:
            self.dangerous_calls_count += 1
            self.findings.append({
                "rule_id": "SEC-DYN-001",
                "severity": "CRITICAL",
                "title": f"Dynamic Code Execution ({func_name})",
                "message": f"Direct call to '{func_name}', standard in obfuscated backdoors to execute runtime strings.",
                "line": lineno,
                "snippet": snippet,
                "mitre_tag": "T1059.006 Python Command Execution",
                "mitre_justification": f"Dynamic interpreter call '{func_name}' executes unchecked strings as code."
            })

        # Rule 2: Shell & Subprocess Execution (Context-Aware)
        elif func_name in ["os.system", "os.popen", "os.spawn", "subprocess.Popen", "subprocess.run", "subprocess.call"]:
            self.dangerous_calls_count += 1
            has_shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            is_literal_list = False
            if node.args and isinstance(node.args[0], ast.List):
                if all(isinstance(elt, ast.Constant) for elt in node.args[0].elts):
                    is_literal_list = True

            if has_shell_true or func_name in ["os.system", "os.popen"]:
                sev = "HIGH"
                desc = f"Shell command execution via '{func_name}' (shell=True or direct shell string). High risk of command injection."
            elif is_literal_list:
                sev = "LOW"
                desc = f"Subprocess invocation via '{func_name}' using static literal argument list."
            else:
                sev = "HIGH"
                desc = f"Subprocess invocation via '{func_name}' with dynamic argument expressions."

            self.findings.append({
                "rule_id": "SEC-SYS-002",
                "severity": sev,
                "title": f"Host OS Command Spawning ({func_name})",
                "message": desc,
                "line": lineno,
                "snippet": snippet,
                "mitre_tag": "T1059 Command Execution",
                "mitre_justification": f"Execution of operating system commands via Python subprocess API ({func_name})."
            })

        # Rule 3: Network Sockets & Outbound Requests
        elif func_name in ["socket.socket", "socket.getaddrinfo", "urllib.request.urlopen", "urllib.request.urlretrieve", "requests.post", "requests.get", "http.client.HTTPConnection"]:
            self.findings.append({
                "rule_id": "SEC-NET-003",
                "severity": "MEDIUM",
                "title": f"Outbound Network Connection ({func_name})",
                "message": f"Network transmission capability invoked via '{func_name}'.",
                "line": lineno,
                "snippet": snippet,
                "mitre_tag": "T1071 Application Layer Protocol",
                "mitre_justification": f"API call '{func_name}' establishes network connection to remote endpoints."
            })

        # Rule 4: File Deletion / Anti-Forensics
        elif func_name in FILE_DELETION_CALLS:
            self.dangerous_calls_count += 1
            self.findings.append({
                "rule_id": "SEC-SYS-003",
                "severity": "HIGH",
                "title": f"Anti-Forensic File Deletion ({func_name})",
                "message": f"Destructive file deletion via '{func_name}'. Common in malware wiping traces after execution.",
                "line": lineno,
                "snippet": snippet,
                "mitre_tag": "T1070.004 Indicator Removal: File Deletion",
                "mitre_justification": f"File deletion call '{func_name}' can destroy system evidence or hostage files."
            })

        # Rule 5: Decompression Obfuscation (zlib/gzip + base64)
        elif func_name in DECOMPRESSION_CALLS:
            self.obfuscated_strings_count += 1
            self.findings.append({
                "rule_id": "SEC-OBF-007",
                "severity": "LOW",
                "title": f"Decompression Routine ({func_name})",
                "message": f"Decompression routine '{func_name}' frequently used in compressed shellcode unpackers.",
                "line": lineno,
                "snippet": snippet,
                "mitre_tag": "T1027 Obfuscated Files or Information",
                "mitre_justification": "Payload decompression routine used to evade basic string scanning."
            })

        # Rule 6: Logic Bomb Sleep Delay (time.sleep >= 30)
        elif func_name == "time.sleep" and node.args:
            try:
                sleep_arg = node.args[0]
                sleep_val = None
                if isinstance(sleep_arg, ast.Constant) and isinstance(sleep_arg.value, (int, float)):
                    sleep_val = float(sleep_arg.value)
                if sleep_val is not None and sleep_val >= LOGIC_BOMB_SLEEP_THRESHOLD:
                    self.findings.append({
                        "rule_id": "SEC-TIME-008",
                        "severity": "HIGH",
                        "title": f"Logic Bomb Sleep Delay ({sleep_val}s)",
                        "message": f"time.sleep({sleep_val}) with delay >= {LOGIC_BOMB_SLEEP_THRESHOLD}s is a classic sandbox evasion technique.",
                        "line": lineno,
                        "snippet": snippet,
                        "mitre_tag": "T1497.003 Virtualization/Sandbox Evasion: Time Based Evasion",
                        "mitre_justification": f"Sleep delay of {sleep_val}s designed to exceed analysis watchdog limits."
                    })
            except Exception:
                pass

        # Rule 6b: Import Hook Manipulation (sys.meta_path)
        elif func_name in ["sys.meta_path.insert", "sys.meta_path.append"]:
            self.findings.append({
                "rule_id": "SEC-HOOK-002",
                "severity": "HIGH",
                "title": f"Import Hook Manipulation ({func_name})",
                "message": "Dynamic registration of custom import finder/loader to intercept module imports.",
                "line": lineno,
                "snippet": snippet,
                "mitre_tag": "T1546.012 Event Triggered Execution",
                "mitre_justification": "Manipulating sys.meta_path intercepts import statements to inject rogue code."
            })

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        # Detect monkeypatching of builtins
        for target in node.targets:
            target_name = self._resolve_callable_name(target)
            if target_name.startswith("builtins.") or target_name.startswith("__builtins__."):
                self.dangerous_calls_count += 1
                self.findings.append({
                    "rule_id": "SEC-HOOK-001",
                    "severity": "CRITICAL",
                    "title": f"Builtin Function Monkeypatching ({target_name})",
                    "message": f"Overriding standard builtin symbol '{target_name}' to hijack runtime behavior.",
                    "line": getattr(node, "lineno", None),
                    "snippet": self._get_snippet(getattr(node, "lineno", None)),
                    "mitre_tag": "T1562.001 Impair Defenses",
                    "mitre_justification": f"Modification of builtin function '{target_name}' hijacks execution of benign libraries."
                })
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name):
        # Homoglyph / confusable identifier check (Unicode TR39)
        if any(ord(c) > 127 for c in node.id):
            already = any(f.get("rule_id") == "SEC-HOMOGLYPH-001" and f.get("line") == getattr(node, "lineno", None) for f in self.findings)
            if not already:
                self.findings.append({
                    "rule_id": "SEC-HOMOGLYPH-001",
                    "severity": "HIGH",
                    "title": f"Non-ASCII Homoglyph Identifier ({node.id})",
                    "message": f"Identifier '{node.id}' contains non-ASCII characters, characteristic of Trojan typosquatting.",
                    "line": getattr(node, "lineno", None),
                    "snippet": self._get_snippet(getattr(node, "lineno", None)),
                    "mitre_tag": "T1036 Masquerading",
                    "mitre_justification": "Cyrillic or Unicode homoglyph characters used to visually mimic standard library identifiers."
                })
        self.generic_visit(node)

    # ─────────────────────────────────────────────────────────────────────────
    # STRING CONSTANT & PAYLOAD UNPACKING
    # ─────────────────────────────────────────────────────────────────────────
    def visit_Constant(self, node: ast.Constant):
        text = ""
        if isinstance(node.value, str):
            text = node.value
        elif isinstance(node.value, (bytes, bytearray)):
            try:
                text = node.value.decode("utf-8", errors="ignore")
            except Exception:
                text = ""

        if text:
            lineno = getattr(node, 'lineno', None)
            snippet = self._get_snippet(lineno)

            # Rule 7: Sensitive Target Paths (.ssh, .env, .aws)
            for pattern in SENSITIVE_PATTERNS:
                if re.search(pattern, text, re.IGNORECASE):
                    self.findings.append({
                        "rule_id": "SEC-CRED-005",
                        "severity": "HIGH",
                        "title": "Sensitive Credential File Targeted",
                        "message": f"Hardcoded sensitive path indicator: '{text}'.",
                        "line": lineno,
                        "snippet": snippet,
                        "mitre_tag": "T1552 Credentials in Files",
                        "mitre_justification": f"Literal path references credential or key store '{text}'."
                    })

            # Rule 7b: Ransomware / Extortion Indicators
            if any(term in text.lower() for term in ["encrypted_by_ransomware", "your files are encrypted", "decrypt_instructions"]):
                self.findings.append({
                    "rule_id": "SEC-RANSOM-001",
                    "severity": "CRITICAL",
                    "title": "Ransomware / Extortion Indicator",
                    "message": f"Hardcoded ransomware ransom or encryption marker found: '{text}'.",
                    "line": lineno,
                    "snippet": snippet,
                    "mitre_tag": "T1486 Data Encrypted for Impact",
                    "mitre_justification": "Text contains overt indicators of ransomware encryption or extortion ransom note."
                })

            # Rule 8: Multi-Stage Decoders (Base64 / Hex / zlib / rot13 / XOR)
            decoded_candidates: List[tuple[str, str]] = []  # List of (decoded_text, decoder_type)

            # 8a: Base64 Decoding
            if len(text) >= 32 and re.match(r'^[A-Za-z0-9+/=_\-]+$', text.strip()):
                try:
                    padded = text.strip() + "=" * ((4 - len(text.strip()) % 4) % 4)
                    raw_b64 = base64.b64decode(padded)
                    self.total_decoded_bytes += len(raw_b64)
                    if self.total_decoded_bytes > MAX_TOTAL_DECODED_BYTES:
                        self.findings.append({
                            "rule_id": "SEC-AST-LIMIT-DECODE",
                            "severity": "HIGH",
                            "title": "Decompressed Payload Size Exceeded (Decompression Bomb Protection)",
                            "message": f"Cumulative decoded payload size exceeded threshold of {MAX_TOTAL_DECODED_BYTES} bytes.",
                            "line": lineno,
                            "snippet": snippet,
                            "mitre_tag": "T1497 Virtualization/Sandbox Evasion",
                            "mitre_justification": "Decompression bomb deployed to exhaust scanner memory."
                        })
                    else:
                        # Try decompression
                        decomp = safe_decompress(raw_b64, max_bytes=MAX_TOTAL_DECODED_BYTES - self.total_decoded_bytes)
                        active_bytes = decomp if decomp is not None else raw_b64
                        decoded_candidates.append((active_bytes.decode('utf-8', errors='ignore'), "Base64"))
                except Exception:
                    pass

            # 8b: Hex Decoding
            if len(text) >= 32 and re.match(r'^[0-9a-fA-F]+$', text.strip()) and len(text.strip()) % 2 == 0:
                try:
                    raw_hex = bytes.fromhex(text.strip())
                    self.total_decoded_bytes += len(raw_hex)
                    if self.total_decoded_bytes <= MAX_TOTAL_DECODED_BYTES:
                        decoded_candidates.append((raw_hex.decode('utf-8', errors='ignore'), "Hex"))
                except Exception:
                    pass

            # 8c: Single-byte XOR Detection on raw byte candidates
            if len(text) >= 20:
                try:
                    xor_recovered = check_single_byte_xor(text.encode('utf-8', errors='ignore'))
                    if xor_recovered:
                        decoded_candidates.append((xor_recovered, "XOR"))
                except Exception:
                    pass

            # Process Decoded Candidates Recursively
            for dec_text, dec_type in decoded_candidates:
                if len(dec_text.strip()) > 10:
                    try:
                        ast.parse(dec_text)
                        self.obfuscated_strings_count += 1
                        self.findings.append({
                            "rule_id": "SEC-OBF-004",
                            "severity": "CRITICAL",
                            "title": f"Executable Python Code Hidden in {dec_type}",
                            "message": f"{dec_type} payload decodes to valid Python code ({len(dec_text)} chars): '{dec_text[:60]}...'",
                            "line": lineno,
                            "snippet": snippet,
                            "mitre_tag": "T1027 Obfuscated Files or Information",
                            "mitre_justification": f"Embedded {dec_type} literal contains full executable Python source code."
                        })

                        if self.current_depth < MAX_RECURSION_DEPTH:
                            inner_res = analyze_source_ast(
                                dec_text,
                                current_depth=self.current_depth + 1,
                                total_decoded_bytes=self.total_decoded_bytes
                            )
                            for f in inner_res.get("findings", []):
                                f_copy = dict(f)
                                f_copy["title"] = f"[Decoded Layer {self.current_depth + 1}] {f_copy.get('title')}"
                                self.findings.append(f_copy)

                    except SyntaxError:
                        if any(token in dec_text for token in [
                            "import ", "socket", "os.", "subprocess", "/bin/", "powershell", "http://", "https://"
                        ]):
                            self.obfuscated_strings_count += 1
                            self.findings.append({
                                "rule_id": "SEC-OBF-004",
                                "severity": "CRITICAL",
                                "title": f"Decodable {dec_type} Obfuscated Command Payload",
                                "message": f"{dec_type} string decodes to command/script payload: '{dec_text[:60]}...'",
                                "line": lineno,
                                "snippet": snippet,
                                "mitre_tag": "T1027 Obfuscated Files or Information",
                                "mitre_justification": f"Encoded {dec_type} payload reveals underlying system commands or network endpoints."
                            })

            # Rule 9: High Shannon Entropy String Literal
            if len(text) >= 64:
                entropy = self._calculate_entropy(text)
                if entropy > 4.6:
                    has_digits = any(c.isdigit() for c in text)
                    has_alpha = any(c.isalpha() for c in text)
                    if has_digits and has_alpha:
                        self.findings.append({
                            "rule_id": "SEC-ENT-006",
                            "severity": "MEDIUM",
                            "title": f"High Entropy String Literal (Entropy: {entropy:.2f})",
                            "message": f"String of length {len(text)} exhibits high Shannon entropy ({entropy:.2f}), suggesting packed payload or cryptographic key.",
                            "line": lineno,
                            "snippet": snippet,
                            "mitre_tag": "T1027 Obfuscated Files or Information",
                            "mitre_justification": "Unusually high Shannon entropy in string literal indicates packed or encrypted bytes."
                        })

        self.generic_visit(node)

    @staticmethod
    def _calculate_entropy(data: str) -> float:
        """Computes standard Shannon entropy: H(X) = -sum(p(x) * log2(p(x)))."""
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        for x in set(data):
            p_x = data.count(x) / length
            entropy += - p_x * math.log2(p_x)
        return entropy


try:
    from backend.engine.custom_rules import CustomRuleEngine
except ModuleNotFoundError:
    from engine.custom_rules import CustomRuleEngine


def analyze_source_ast(
    source_code: str,
    package_name: Optional[str] = None,
    custom_rules_path: Optional[str] = None,
    current_depth: int = 0,
    total_decoded_bytes: int = 0,
    time_budget_seconds: float = MAX_AST_ANALYSIS_SECONDS
) -> Dict[str, Any]:
    """
    Main entrypoint for AST Static Analysis.
    Performs Trojan Source pre-scan with RTL tolerance, AST visitor traversal,
    combosquatting checks, DoS limits, and returns fail-closed assessments.
    """
    start_time = time.monotonic()
    raw_lines = source_code.splitlines()

    # 1. Trojan Source (Bidi Overrides) Pre-Scan
    bidi_findings = []
    for idx, line in enumerate(raw_lines, 1):
        if check_trojan_source_line(line):
            for char, char_name in BIDI_OVERRIDE_CHARS.items():
                if char in line:
                    bidi_findings.append({
                        "rule_id": "SEC-BIDI-000",
                        "severity": "CRITICAL",
                        "title": f"Trojan Source Unicode Override Detected ({char_name})",
                        "message": "Invisible bidirectional control character alters visual code layout (CVE-2021-42574).",
                        "line": idx,
                        "snippet": line.strip(),
                        "mitre_tag": "T1036 Masquerading",
                        "mitre_justification": "Bidirectional Unicode control character hides executable code logic from code reviewers."
                    })

    # 2. Package Name Combosquatting & Typosquatting Check
    package_findings = []
    if package_name and current_depth == 0:
        package_findings = detect_combosquats(package_name)

    # 3. Compiler AST Parsing (Fail-Closed Guards)
    try:
        tree = ast.parse(source_code)
    except SyntaxError as e:
        finding = {
            "rule_id": "SEC-ERR-SYNTAX",
            "severity": "HIGH",
            "title": "Syntax Error / Unparseable Python Grammar",
            "message": f"SyntaxError during AST compilation: {str(e)[:120]}. Fail-closed policy enforces INCONCLUSIVE verdict.",
            "line": getattr(e, "lineno", 1) or 1,
            "snippet": getattr(e, "text", "") or "",
            "mitre_tag": "T1497 Virtualization/Sandbox Evasion",
            "mitre_justification": "Malware uses invalid syntax or newer language features to abort static parser."
        }
        return {
            "status": "SYNTAX_ERROR",
            "is_valid_syntax": False,
            "error": str(e),
            "findings": [finding] + bidi_findings + package_findings,
            "static_risk_score": 50,
            "metrics": {"total_lines": len(raw_lines), "ast_nodes_count": 0}
        }
    except RecursionError as e:
        finding = {
            "rule_id": "SEC-ERR-RECURSION",
            "severity": "HIGH",
            "title": "AST Deep Recursion / Parser Exhaustion Limit Exceeded",
            "message": "Encountered deeply nested expressions exceeding AST recursion budget. Fail-closed policy enforces INCONCLUSIVE verdict.",
            "line": 1,
            "snippet": "Deeply nested recursive AST construct",
            "mitre_tag": "T1497 Virtualization/Sandbox Evasion",
            "mitre_justification": "Deeply nested expressions cause stack exhaustion to prevent static analysis."
        }
        return {
            "status": "RECURSION_ERROR",
            "is_valid_syntax": False,
            "error": str(e),
            "findings": [finding] + bidi_findings + package_findings,
            "static_risk_score": 50,
            "metrics": {"total_lines": len(raw_lines), "ast_nodes_count": 0}
        }
    except MemoryError as e:
        finding = {
            "rule_id": "SEC-ERR-MEMORY",
            "severity": "HIGH",
            "title": "Memory Allocation Exhaustion During AST Analysis",
            "message": "Memory limit exceeded during AST construction. Fail-closed policy enforces INCONCLUSIVE verdict.",
            "line": 1,
            "snippet": "",
            "mitre_tag": "T1497 Virtualization/Sandbox Evasion",
            "mitre_justification": "Resource exhaustion attempt to crash static scanner."
        }
        return {
            "status": "MEMORY_ERROR",
            "is_valid_syntax": False,
            "error": str(e),
            "findings": [finding] + bidi_findings + package_findings,
            "static_risk_score": 50,
            "metrics": {"total_lines": len(raw_lines), "ast_nodes_count": 0}
        }
    except Exception as e:
        finding = {
            "rule_id": "SEC-ERR-PARSE",
            "severity": "HIGH",
            "title": "Unexpected AST Parse Exception",
            "message": f"AST parse failed: {str(e)[:120]}. Fail-closed policy enforces INCONCLUSIVE verdict.",
            "line": 1,
            "snippet": "",
            "mitre_tag": "T1497 Virtualization/Sandbox Evasion",
            "mitre_justification": "Unhandled parser exception caught to maintain fail-closed security."
        }
        return {
            "status": "ERROR",
            "is_valid_syntax": False,
            "error": str(e),
            "findings": [finding] + bidi_findings + package_findings,
            "static_risk_score": 50,
            "metrics": {"total_lines": len(raw_lines), "ast_nodes_count": 0}
        }

    # 4. AST Node Budget Guard
    node_count = 0
    for _ in ast.walk(tree):
        node_count += 1
        if node_count > MAX_AST_NODES:
            break

    if node_count > MAX_AST_NODES:
        finding = {
            "rule_id": "SEC-AST-LIMIT-NODES",
            "severity": "HIGH",
            "title": f"AST Node Budget Exceeded ({node_count}+ nodes)",
            "message": f"Source tree exceeds node threshold of {MAX_AST_NODES}. Halting traversal to prevent DoS.",
            "line": 1,
            "snippet": "",
            "mitre_tag": "T1497 Virtualization/Sandbox Evasion",
            "mitre_justification": "Astronomical node counts deployed as algorithmic complexity attack against AST analyzers."
        }
        return {
            "status": "AST_NODE_LIMIT_EXCEEDED",
            "is_valid_syntax": True,
            "findings": [finding] + bidi_findings + package_findings,
            "static_risk_score": 50,
            "metrics": {"total_lines": len(raw_lines), "ast_nodes_count": node_count}
        }

    # 5. Node Visitor Traversal (Protected)
    visitor = ASTSecurityVisitor(
        raw_lines,
        current_depth=current_depth,
        total_decoded_bytes=total_decoded_bytes,
        start_time=start_time,
        time_budget=time_budget_seconds
    )
    try:
        visitor.visit(tree)
    except TimeoutError as e:
        visitor.findings.append({
            "rule_id": "SEC-ERR-TIMEOUT",
            "severity": "HIGH",
            "title": "AST Analysis Time Budget Exceeded",
            "message": f"Static analysis exceeded per-file time budget of {time_budget_seconds:.1f}s. Fail-closed policy enforces INCONCLUSIVE verdict.",
            "line": 1,
            "snippet": "Static traversal halted due to algorithmic complexity / time budget",
            "mitre_tag": "T1497 Virtualization/Sandbox Evasion",
            "mitre_justification": "Malware utilizes algorithmic complexity or extreme obfuscation to induce parser timeouts."
        })
    except RecursionError:
        visitor.findings.append({
            "rule_id": "SEC-ERR-RECURSION",
            "severity": "HIGH",
            "title": "AST Traversal Recursion Limit Exceeded",
            "message": "Encountered deeply nested expressions exceeding AST recursion depth.",
            "line": 1,
            "snippet": "",
            "mitre_tag": "T1497 Virtualization/Sandbox Evasion",
            "mitre_justification": "Deeply nested expressions cause stack exhaustion to prevent static analysis."
        })
    except MemoryError:
        visitor.findings.append({
            "rule_id": "SEC-ERR-MEMORY",
            "severity": "HIGH",
            "title": "Memory Allocation Exhaustion During Visitor Traversal",
            "message": "Memory limit exceeded during AST visitor traversal.",
            "line": 1,
            "snippet": "",
            "mitre_tag": "T1497 Virtualization/Sandbox Evasion",
            "mitre_justification": "Resource exhaustion attempt to crash static scanner."
        })

    # 6. Custom Enterprise Policy Rule Evaluation (root depth only)
    custom_findings = []
    if current_depth == 0:
        try:
            custom_engine = CustomRuleEngine(rules_path_or_list=custom_rules_path)
            custom_findings = custom_engine.evaluate_source(source_code, ast_tree=tree)
        except Exception:
            custom_findings = []

    all_findings = bidi_findings + package_findings + visitor.findings + custom_findings

    # 7. Calculate Static Risk Score (0 - 100)
    score = 0
    for finding in all_findings:
        sev = finding.get("severity")
        if sev == "CRITICAL":
            score += 35
        elif sev == "HIGH":
            score += 20
        elif sev == "MEDIUM":
            score += 10
        elif sev == "LOW":
            score += 3

    final_score = min(score, 100)

    status = "SUCCESS"
    if any(f.get("rule_id") == "SEC-ERR-TIMEOUT" for f in all_findings):
        status = "TIMEOUT"
        final_score = max(final_score, 50)

    return {
        "status": status,
        "is_valid_syntax": True,
        "metrics": {
            "total_lines": len(raw_lines),
            "ast_nodes_count": node_count,
            "imported_modules": list(set(visitor.imported_modules)),
            "dangerous_calls_count": visitor.dangerous_calls_count,
            "obfuscated_strings_count": visitor.obfuscated_strings_count,
            "custom_rule_violations_count": len(custom_findings),
            "recursion_depth": current_depth
        },
        "findings": all_findings,
        "static_risk_score": final_score
    }


def inspect_package_directory(directory_path: str) -> Dict[str, Any]:
    """
    Scans entire package directory structure:
    - setup.py, __init__.py, conftest.py, build hooks
    - *.pth files with executable lines (import ...)
    - Precompiled binary artifacts (.so, .pyd, .dll, .exe)
    """
    binary_extensions = (".so", ".pyd", ".dll", ".exe", ".dylib", ".bin")
    package_findings: List[Dict[str, Any]] = []
    scanned_files = []

    if not os.path.exists(directory_path):
        return {"status": "ERROR", "message": f"Directory not found: {directory_path}", "findings": []}

    for root, dirs, files in os.walk(directory_path):
        for f in files:
            full_path = os.path.join(root, f)
            rel_path = os.path.relpath(full_path, directory_path)
            scanned_files.append(rel_path)

            # Check .pth files
            if f.endswith(".pth"):
                try:
                    with open(full_path, "r", encoding="utf-8", errors="ignore") as pth_f:
                        for line_idx, line in enumerate(pth_f, 1):
                            stripped = line.strip()
                            if stripped.startswith("import ") or ";import " in stripped:
                                package_findings.append({
                                    "rule_id": "SEC-PKG-PTH",
                                    "severity": "CRITICAL",
                                    "title": f"Executable Python Path Hook ({rel_path}:{line_idx})",
                                    "message": f"Line {line_idx} in '{rel_path}' executes Python code on startup: '{stripped[:60]}'",
                                    "line": line_idx,
                                    "snippet": stripped[:80],
                                    "mitre_tag": "T1059.006 Command and Scripting Interpreter: Python",
                                    "mitre_justification": ".pth configuration files containing 'import' statements trigger code execution during site initialization."
                                })
                except Exception:
                    pass

            # Check binary artifacts in source packages
            if f.lower().endswith(binary_extensions):
                package_findings.append({
                    "rule_id": "SEC-PKG-BIN",
                    "severity": "HIGH",
                    "title": f"Precompiled Binary in Source Package ({rel_path})",
                    "message": f"Precompiled binary file '{rel_path}' embedded in package; cannot be statically audited via AST.",
                    "line": 1,
                    "snippet": rel_path,
                    "mitre_tag": "T1027 Obfuscated/Encrypted Information",
                    "mitre_justification": "Binary libraries embedded in sdist packages bypass source-level static code auditing."
                })

            # Scan all python files
            if f.endswith(".py"):
                try:
                    with open(full_path, "r", encoding="utf-8", errors="ignore") as py_f:
                        code = py_f.read()
                    file_ast = analyze_source_ast(code, package_name=f)
                    for finding in file_ast.get("findings", []):
                        f_copy = dict(finding)
                        f_copy["title"] = f"[{rel_path}] {f_copy.get('title')}"
                        package_findings.append(f_copy)
                except Exception:
                    pass

    return {
        "status": "SUCCESS",
        "scanned_files_count": len(scanned_files),
        "scanned_files": scanned_files,
        "findings": package_findings
    }
