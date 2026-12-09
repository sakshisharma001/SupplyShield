# SYNTHETIC SUSPICIOUS SAMPLE (not real malware) - eval on base64 text
import base64

expr = base64.b64decode("MSArIDI=").decode("utf-8")
result = eval(expr)
