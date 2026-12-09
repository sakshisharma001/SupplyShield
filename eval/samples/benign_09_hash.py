# SYNTHETIC BENIGN SAMPLE - sha256 checksum helper
import hashlib


def digest_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
