# SYNTHETIC SUSPICIOUS SAMPLE (not real malware) - exec on base64 text
import base64

payload = "cHJpbnQoJ3N5bnRoZXRpYyB0ZXN0Jyk="
exec(base64.b64decode(payload))
