import os
import sys

# Ensure backend root is on sys.path
BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

# Enable weak sandbox mode for local pytest execution unless explicitly disabled
os.environ.setdefault("SUPPLYSHIELD_ALLOW_WEAK_MODE", "1")
