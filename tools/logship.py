#!/usr/bin/env python3
"""A1-36 log shipper (drone side, e.g. Raspberry Pi -> ground PC).

Tails local log files and forwards new lines over UDP to the log sink on the
ground station, so the dashboard can show drone-side stdout (terminal encrypt,
sim source) even though the processes run on another machine. Lossy is fine
for visualization; protocol correctness never depends on these logs.

Usage (on the Pi):
    python3 tools/logship.py --target 127.0.0.1:9720 \
        --file /tmp/pi_term.log --file /tmp/pi_sim.log --file /tmp/pi_uplink.log

Stdlib only.
"""
from __future__ import annotations

import argparse
import os
import socket
import time


def main() -> None:
    ap = argparse.ArgumentParser(description="A1-36 log shipper")
    ap.add_argument("--target", default="127.0.0.1:9720")
    ap.add_argument("--file", action="append", default=[],
                    help="log file to tail (repeatable)")
    ap.add_argument("--poll", type=float, default=0.4)
    args = ap.parse_args()
    host, _, port = args.target.rpartition(":")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dst = (host, int(port))
    state: dict[str, tuple] = {}  # path -> (ino, pos)
    print("[logship] tail %d file(s) -> %s" % (len(args.file), args.target), flush=True)
    while True:
        for path in args.file:
            try:
                st = os.stat(path)
            except OSError:
                continue
            ino, pos = state.get(path, (st.st_ino, 0))
            if st.st_ino != ino:
                ino, pos = st.st_ino, 0  # rotated / recreated
            if st.st_size < pos:
                pos = 0
            if st.st_size > pos:
                with open(path, "rb") as f:
                    f.seek(pos)
                    chunk = f.read()
                    pos = f.tell()
                for line in chunk.splitlines():
                    if line.strip():
                        sock.sendto(line[:4000] + b"\n", dst)
            state[path] = (ino, pos)
        time.sleep(args.poll)


if __name__ == "__main__":
    main()
