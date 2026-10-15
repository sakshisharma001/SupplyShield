"""
SupplyShield - AST Engine Test Suite
Runs the AST Static Engine against benign, obfuscated, and credential-stealer samples to verify detection accuracy.
"""
import os
import sys
import io
from engine.ast_analyzer import analyze_source_ast

# Safely reconfigure UTF-8 stdout if supported
if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PRIMARY_SAMPLES_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "samples", "DO_NOT_RUN"))
SAMPLES_DIR = PRIMARY_SAMPLES_DIR if os.path.exists(PRIMARY_SAMPLES_DIR) else os.path.join(BASE_DIR, "samples")

def test_samples():
    samples = [
        ("Safe Math Package", os.path.join(SAMPLES_DIR, "safe_math_pkg.py")),
        ("Obfuscated Backdoor", os.path.join(SAMPLES_DIR, "obfuscated_backdoor.py")),
        ("Credential Stealer", os.path.join(SAMPLES_DIR, "credential_stealer.py")),
    ]
    
    print("=" * 70)
    print(" [SUPPLYSHIELD] AST STATIC ENGINE - VERIFICATION SUITE")
    print("=" * 70)
    
    for label, filepath in samples:
        with open(filepath, "r", encoding="utf-8") as f:
            code = f.read()
            
        result = analyze_source_ast(code)
        
        print(f"\n[+] Testing Sample: {label} ({filepath})")
        print(f"    - Total Lines: {result['metrics']['total_lines']}")
        print(f"    - AST Node Count: {result['metrics']['ast_nodes_count']}")
        print(f"    - Risk Score: {result['static_risk_score']} / 100")
        print(f"    - Total Findings: {len(result['findings'])}")
        
        for idx, finding in enumerate(result['findings'], 1):
            print(f"      [{idx}] [{finding['severity']}] Line {finding['line']}: {finding['title']}")
            print(f"          -> MITRE Tag: {finding['mitre_tag']}")
            print(f"          -> Snippet: {finding['snippet']}")

    print("\n" + "=" * 70)
    print(" [*] ALL SAMPLES PROCESSED SUCCESSFULLY!")
    print("=" * 70)

if __name__ == "__main__":
    test_samples()
