# SYNTHETIC BENIGN SAMPLE - date helper
from datetime import datetime, timezone


def utc_today():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")
