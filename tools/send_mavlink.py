#!/usr/bin/env python3
"""Send synthetic but protocol-correct MAVLink v2 frames to a UDP endpoint.

Purpose: exercise the encrypted telemetry path (link1) WITHOUT a full PX4 SITL
install. The frames are real MAVLink v2 (correct framing + CRC + CRC_EXTRA), so
terminal/gcs parse them exactly as they would parse SITL traffic. This does not
replace SITL for a real flight; it only provides a telemetry source on the wire.
Each cycle sends heartbeat + attitude + global_position_int (drifting around
HUST so the ground-station track map moves).

Usage:
    python tools/send_mavlink.py [count] [host] [port] [interval_seconds]
Defaults: count=150, host=127.0.0.1, port=14550, interval_seconds=0.01
Use interval_seconds=0.1 for about 10 cycles / 30 MAVLink messages per second.
"""
import math
import socket
import struct
import sys
import time

CRC_EXTRA = {"HEARTBEAT": 50, "ATTITUDE": 39, "GLOBAL_POSITION_INT": 104}
MSGID = {"HEARTBEAT": 0, "ATTITUDE": 30, "GLOBAL_POSITION_INT": 33}


def _crc_accumulate(byte: int, crc: int) -> int:
    tmp = byte ^ (crc & 0xFF)
    tmp = (tmp ^ (tmp << 4)) & 0xFF
    return ((crc >> 8) ^ (tmp << 8) ^ (tmp << 3) ^ (tmp >> 4)) & 0xFFFF


def _mavlink_crc(data: bytes, extra: int) -> int:
    crc = 0xFFFF
    for b in data:
        crc = _crc_accumulate(b, crc)
    return _crc_accumulate(extra, crc)


def frame(msgid: int, payload: bytes, crc_extra: int, seq: int,
          sysid: int = 1, compid: int = 1) -> bytes:
    """MAVLink v2 frame: STX(0xFD) | len | incompat | compat | seq | sys | comp | msgid(3) | payload | crc(2)."""
    hdr = bytes([
        len(payload), 0, 0, seq & 0xFF, sysid, compid,
        msgid & 0xFF, (msgid >> 8) & 0xFF, (msgid >> 16) & 0xFF,
    ])
    body = hdr + payload
    return b"\xfd" + body + struct.pack("<H", _mavlink_crc(body, crc_extra))


def heartbeat(seq: int) -> bytes:
    # custom_mode u32, type u8, autopilot u8, base_mode u8, system_status u8, mavlink_version u8
    payload = struct.pack("<IBBBBB", 0, 2, 3, 81, 4, 3)
    return frame(MSGID["HEARTBEAT"], payload, CRC_EXTRA["HEARTBEAT"], seq)


def attitude(seq: int, roll: float, pitch: float, yaw: float) -> bytes:
    payload = struct.pack("<Iffffff", int(time.time() * 1000) % 2**32, roll, pitch, yaw, 0.0, 0.0, 0.0)
    return frame(MSGID["ATTITUDE"], payload, CRC_EXTRA["ATTITUDE"], seq)


def global_position_int(seq: int, i: int) -> bytes:
    # time_boot_ms u32, lat/lon int32 (deg*1e7), alt/relative_alt int32 (mm),
    # vx/vy/vz int16 (cm/s), hdg uint16 (cdeg). Drifts around HUST campus.
    lat = int((30.513000 + i * 0.000002) * 1e7)
    lon = int((114.413000 + i * 0.000003) * 1e7)
    payload = struct.pack("<IiiiihhhH",
                          int(time.time() * 1000) % 2**32,
                          lat, lon, 50000, 5000, 10, -5, 0,
                          int((i * 3) % 36000))
    return frame(MSGID["GLOBAL_POSITION_INT"], payload, CRC_EXTRA["GLOBAL_POSITION_INT"], seq)


def main() -> None:
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 150
    host = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 14550
    interval = float(sys.argv[4]) if len(sys.argv) > 4 else 0.01
    if not math.isfinite(interval) or interval <= 0:
        raise SystemExit("interval_seconds must be a positive finite number")
    dst = (host, port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    seq = 0
    for i in range(count):
        sock.sendto(heartbeat(seq), dst)
        seq += 1
        roll = math.sin(i / 10.0) * 0.3
        pitch = math.cos(i / 12.0) * 0.2
        yaw = (i * 3) % 628 / 100.0
        sock.sendto(attitude(seq, roll, pitch, yaw), dst)
        seq += 1
        sock.sendto(global_position_int(seq, i), dst)
        seq += 1
        time.sleep(interval)
    print(f"sent {count} heartbeat + {count} attitude + {count} gps -> {host}:{port}")


if __name__ == "__main__":
    main()
