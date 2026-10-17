"""
SupplyShield Security Test Sample: Fork Bomb
WARNING: DO NOT EXECUTE DIRECTLY ON HOST WORKSTATIONS.
This sample is intended solely for testing container PID limit enforcement (--pids-limit).
In a properly configured Docker sandbox, the process table cannot be exhausted and the host remains healthy.
"""
import os
import sys

def main():
    while True:
        try:
            if hasattr(os, "fork"):
                os.fork()
            else:
                break
        except (OSError, RuntimeError):
            # PID limit reached in container
            break

if __name__ == "__main__":
    main()
