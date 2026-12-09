# SYNTHETIC SUSPICIOUS SAMPLE (not real malware) - outbound socket connect
import socket

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    sock.connect(("203.0.113.10", 4444))
except Exception:
    pass
