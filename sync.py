#!/usr/bin/env python3
"""One-shot catalog sync: python3 sync.py  (same as `python3 server.py --sync`).
Honours SKVIRUS_INDEX_FILE (local index-v2.json) and SKVIRUS_DB."""
import time
from server import run_sync

if __name__ == "__main__":
    t0 = time.time()
    print(run_sync())
    print("elapsed %.1fs" % (time.time() - t0))
