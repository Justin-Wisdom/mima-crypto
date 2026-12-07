#!/usr/bin/env python3
"""WSL side: bidirectional MAVLink relay between SITL and the Windows dashboard.

Why: the Windows browser cannot reliably reach a WSL-hosted :8899 through the
WSL2 localhost relay. So the dashboard runs on WINDOWS (stable localhost), and
this relay bridges MAVLink across the WSL boundary:

  SITL telemetry  -> Windows:14550 (dashboard/3D)   [full]
  SITL telemetry  -> Pi:14550     (crypto terminal)  [1/--every]
  Windows command -> SITL:18570   (arm/takeoff/...)  [uplink]

Classification is by source IP: datagrams from 127.0.0.1 are SITL telemetry;
anything else arriving on our port is a command coming back from the dashboard.

Usage (in WSL):
  python3 tools/wsl_relay.py --win <WINDOWS_IP>:14550 --pi 127.0.0.1:14550
If --win is omitted, the WSL default gateway (the Windows host) is used.
Stdlib only.
"""
from __future__ import annotations

import argparse
import socket
import struct
import subprocess
import sys
import threading
import time

try:
    if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def _crc_accumulate(byte: int, crc: int) -> int:
    tmp = byte ^ (crc & 0xFF)
    tmp = (tmp ^ (tmp << 4)) & 0xFF
    return ((crc >> 8) ^ (tmp << 8) ^ (tmp << 3) ^ (tmp >> 4)) & 0xFFFF


def _mavlink_crc(data: bytes, extra: int) -> int:
    crc = 0xFFFF
    for b in data:
        crc = _crc_accumulate(b, crc)
    return _crc_accumulate(extra, crc)


def heartbeat(seq: int, sysid: int = 255) -> bytes:
    payload = struct.pack("<IBBBBB", 0, 6, 8, 0, 4, 3)
    hdr = bytes([len(payload), 0, 0, seq & 0xFF, sysid, 1, 0, 0, 0])
    body = hdr + payload
    return b"\xfd" + body + struct.pack("<H", _mavlink_crc(body, 50))


def host_gateway() -> str:
    try:
        out = subprocess.check_output(["ip", "route", "show", "default"],
                                      text=True, timeout=5)
        return out.split()[2]
    except Exception:
        return ""


def addr(s: str) -> tuple[str, int]:
    h, _, p = s.rpartition(":")
    return h, int(p)


def main() -> None:
    ap = argparse.ArgumentParser(description="WSL<->Windows MAVLink relay")
    ap.add_argument("--listen", default="0.0.0.0:14550")
    ap.add_argument("--sitl", default="127.0.0.1:18570")
    ap.add_argument("--win", default="", help="Windows host:port; default = WSL gateway:14550")
    ap.add_argument("--pi", default="127.0.0.1:14550")
    ap.add_argument("--every", type=int, default=10, help="forward 1/N telemetry to Pi")
    args = ap.parse_args()

    win_host = args.win
    if not win_host:
        gw = host_gateway()
        if not gw:
            print("[relay] cannot detect Windows host; pass --win host:port", flush=True)
            sys.exit(1)
        win_host = gw + ":14550"
    win = addr(win_host)
    pi = addr(args.pi)
    sitl = addr(args.sitl)
    src = addr(args.listen)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(src)
    sock.settimeout(1.0)
    print("[relay] listen %s | SITL %s | Windows %s | Pi %s (1/%d)"
          % (args.listen, args.sitl, win_host, args.pi, args.every), flush=True)

    def beat() -> None:
        seq = 0
        while True:
            try:
                sock.sendto(heartbeat(seq), sitl)
            except OSError:
                pass
            seq += 1
            time.sleep(1.0)

    threading.Thread(target=beat, daemon=True).start()
    down, up, to_pi = 0, 0, 0
    while True:
        try:
            data, a = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            continue
        if a[0] == "127.0.0.1":
            # SITL telemetry -> Windows (full) + Pi (decimated)
            down += 1
            try:
                sock.sendto(data, win)
            except OSError:
                pass
            if down % args.every == 0:
                try:
                    sock.sendto(data, pi)
                    to_pi += 1
                except OSError:
                    pass
        else:
            # command from dashboard -> SITL
            up += 1
            try:
                sock.sendto(data, sitl)
            except OSError:
                pass
        if down and down % 1000 == 0:
            print("[relay] telemetry=%d to-pi=%d uplink=%d" % (down, to_pi, up), flush=True)


if __name__ == "__main__":
    main()
