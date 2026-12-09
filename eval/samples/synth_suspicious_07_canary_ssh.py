# SYNTHETIC SUSPICIOUS SAMPLE (not real malware) - synthetic SSH canary access
import os

target = os.path.expanduser("~/.ssh/id_rsa")
try:
    with open(target, "r", encoding="utf-8") as handle:
        _ = handle.read()
except Exception:
    pass
