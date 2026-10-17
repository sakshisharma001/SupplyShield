"""
SupplyShield Security Test Sample: Double-Fork Daemon (Session Detachment)
WARNING: DO NOT EXECUTE DIRECTLY ON HOST WORKSTATIONS.
Demonstrates Unix double-fork (setsid) process survival.
In Docker container mode, removing the container terminates all namespace processes cleanly.
In host subprocess mode (WEAK_HOST_SUBPROCESS), double-forked grandchildren escape standard PID tracking.
"""
import os
import sys
import time

def main():
    if not hasattr(os, "fork"):
        sys.exit(0)

    pid1 = os.fork()
    if pid1 > 0:
        sys.exit(0)

    if hasattr(os, "setsid"):
        os.setsid()

    pid2 = os.fork()
    if pid2 > 0:
        sys.exit(0)

    # Detached grandchild process
    time.sleep(10)

if __name__ == "__main__":
    main()
