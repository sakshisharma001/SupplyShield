"""
SupplyShield - Authoritative MITRE ATT&CK Mapping & Taxonomy
Every technique mapped in SupplyShield is cataloged here with its official
MITRE tactic, formal technique name, and specific supply-chain justification.
Conforms to attack.mitre.org standards.
"""

from typing import Dict, Any

MITRE_TAXONOMY: Dict[str, Dict[str, str]] = {
    "T1059": {
        "tactic": "Execution",
        "name": "Command and Scripting Interpreter",
        "justification": "Adversaries abuse command interpreters to execute arbitrary scripts or binaries during package installation."
    },
    "T1059.004": {
        "tactic": "Execution",
        "name": "Command and Scripting Interpreter: Unix Shell",
        "justification": "Spawning /bin/sh or bash to execute piped shell strings or launch interactive reverse shells."
    },
    "T1059.006": {
        "tactic": "Execution",
        "name": "Command and Scripting Interpreter: Python",
        "justification": "Direct Python execution via python -c or runtime dynamic evaluation (eval, exec, compile)."
    },
    "T1059.007": {
        "tactic": "Execution",
        "name": "Command and Scripting Interpreter: JavaScript",
        "justification": "Node.js dynamic evaluation (eval(), Function()) or child_process executions in npm manifests."
    },
    "T1027": {
        "tactic": "Defense Evasion",
        "name": "Obfuscated/Encrypted Information",
        "justification": "Encoding payloads via Base64, Hex, rot13, XOR, or zlib compression to evade static regex filters."
    },
    "T1036": {
        "tactic": "Defense Evasion",
        "name": "Masquerading",
        "justification": "Disguising malicious code as benign comments or documentation via Unicode bidirectional overrides (CVE-2021-42574)."
    },
    "T1036.005": {
        "tactic": "Defense Evasion",
        "name": "Masquerading: Match Legitimate Name",
        "justification": "Typosquatting or combosquatting popular package names to deceive developers into installing malware."
    },
    "T1041": {
        "tactic": "Exfiltration",
        "name": "Exfiltration Over C2 Channel",
        "justification": "Exfiltrating harvested credentials or host discovery tokens over an established command-and-control connection."
    },
    "T1071": {
        "tactic": "Command and Control",
        "name": "Application Layer Protocol",
        "justification": "Employing standard application protocols (HTTP, raw TCP sockets) for remote communication."
    },
    "T1071.001": {
        "tactic": "Command and Control",
        "name": "Application Layer Protocol: Web Protocols",
        "justification": "Communicating with external command-and-control infrastructure using HTTP/HTTPS requests."
    },
    "T1071.004": {
        "tactic": "Command and Control",
        "name": "Application Layer Protocol: DNS",
        "justification": "Employing DNS tunneling or suspicious domain lookups to exfiltrate data without triggering TCP port blocks."
    },
    "T1552": {
        "tactic": "Credential Access",
        "name": "Unsecured Credentials",
        "justification": "Searching local filesystem locations or environment blocks for plaintext tokens, API keys, and passwords."
    },
    "T1552.001": {
        "tactic": "Credential Access",
        "name": "Unsecured Credentials: Credentials In Files",
        "justification": "Accessing sensitive credential files such as ~/.aws/credentials, /etc/shadow, or .env files."
    },
    "T1552.004": {
        "tactic": "Credential Access",
        "name": "Unsecured Credentials: Private Keys",
        "justification": "Targeting private cryptographic keys (~/.ssh/id_rsa, id_ed25519) to compromise identity and pivot across servers."
    },
    "T1552.005": {
        "tactic": "Credential Access",
        "name": "Unsecured Credentials: Cloud Instance Metadata and Environment Variables",
        "justification": "Harvesting secrets directly from os.environ or cloud metadata endpoints (e.g. AWS_SECRET_ACCESS_KEY)."
    },
    "T1497": {
        "tactic": "Defense Evasion",
        "name": "Virtualization/Sandbox Evasion",
        "justification": "Inspecting runtime environment features or omitting container isolation to evade automated dynamic analysis."
    },
    "T1497.003": {
        "tactic": "Defense Evasion",
        "name": "Virtualization/Sandbox Evasion: Time Based Evasion",
        "justification": "Introducing artificial sleep delays (time.sleep, threading.Event.wait) to outlast automated scanner timeouts."
    },
    "T1105": {
        "tactic": "Command and Control",
        "name": "Ingress Tool Transfer",
        "justification": "Downloading secondary payload stages, compiled binaries, or cryptominers from remote servers."
    },
    "T1106": {
        "tactic": "Execution",
        "name": "Native API",
        "justification": "Invoking low-level native system APIs directly via ctypes or Win32 calls to bypass Python audit hooks."
    },
    "T1053.003": {
        "tactic": "Persistence",
        "name": "Scheduled Task/Job: Cron",
        "justification": "Modifying crontab or scheduled task directories to maintain persistence across system reboots."
    },
    "T1070.004": {
        "tactic": "Defense Evasion",
        "name": "Indicator Removal: File Deletion",
        "justification": "Deleting downloaded droppers, logs, or canary tripwires to hinder incident response and forensic analysis."
    },
    "T1083": {
        "tactic": "Discovery",
        "name": "File and Directory Discovery",
        "justification": "Enumerating files, directories, and filesystem permissions to identify target assets or container boundary escapes."
    },
    "T1195.001": {
        "tactic": "Initial Access",
        "name": "Supply Chain Compromise: Compromise Software Dependencies",
        "justification": "Publishing poisoned or typosquatted dependencies to public registries (PyPI/npm) to compromise downstream consumers."
    },
    "T1195.002": {
        "tactic": "Initial Access",
        "name": "Supply Chain Compromise: Compromise Software Supply Chain",
        "justification": "Subverting build hooks (setup.py, npm postinstall) to execute unvetted code during dependency resolution."
    }
}


def get_mitre_info(technique_id: str) -> Dict[str, str]:
    """Retrieves normalized MITRE ATT&CK metadata for a given technique ID."""
    base_id = technique_id.split()[0].strip()
    if base_id in MITRE_TAXONOMY:
        entry = MITRE_TAXONOMY[base_id]
        return {
            "technique_id": base_id,
            "tactic": entry["tactic"],
            "name": entry["name"],
            "justification": entry["justification"]
        }
    return {
        "technique_id": base_id,
        "tactic": "General",
        "name": technique_id,
        "justification": "Observed suspicious behavior mapped to standard adversary technique."
    }
