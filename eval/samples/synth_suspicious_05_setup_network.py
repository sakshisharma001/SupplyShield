# SYNTHETIC SUSPICIOUS SAMPLE (not real malware) - network call inside setup.py
import urllib.request


def setup_install_hook():
    try:
        urllib.request.urlopen("http://attacker.example.com/ping", timeout=1)
    except Exception:
        pass


setup_install_hook()
