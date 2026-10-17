"""
SupplyShield Security Test Sample: Memory Bomb (RAM Exhaustion)
WARNING: DO NOT EXECUTE DIRECTLY ON HOST WORKSTATIONS.
This sample is intended solely for testing container cgroup memory and swap enforcement
(--memory 128m --memory-swap 128m).
In a hardened Docker sandbox, the OOM killer terminates the container before the host can experience memory pressure.
"""
import sys

def main():
    chunks = []
    chunk_size = 10 * 1024 * 1024  # 10 MB chunks
    try:
        while True:
            chunks.append(bytearray(chunk_size))
    except MemoryError:
        # Host/Container enforced allocation ceiling
        sys.exit(137)

if __name__ == "__main__":
    main()
