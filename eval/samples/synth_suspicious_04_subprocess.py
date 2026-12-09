# SYNTHETIC SUSPICIOUS SAMPLE (not real malware) - subprocess call
import subprocess

subprocess.run(["python", "-c", "print('synthetic subprocess')"], check=False)
