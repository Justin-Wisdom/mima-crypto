"""C2 command channel: build MAVLink v2 COMMAND_LONG/COMMAND_INT frames and send them to
gcs --qgc-in. gcs seals them (SM4-GCM) and forwards to the terminal (Pi),
which opens and injects them into the flight controller.

Standard library only. Frame format mirrors tools/send_mavlink.py.
"""
import socket
import struct
import math

# MAV_CMD (common)
ARM_DISARM = 400        # MAV_CMD_COMPONENT_ARM_DISARM (p1: 1=arm, 0=disarm)
NAV_TAKEOFF = 22        # p7 = target altitude in metres AMSL
NAV_LAND = 21
NAV_RTL = 20
DO_SET_MODE = 176       # p1 = base_mode, p2 = custom_main_mode, p3 = custom_sub_mode
DO_FLIGHTTERMINATION = 185  # p1 = 1 -> terminate (kill)
DO_REPOSITION = 192     # COMMAND_INT x/y = degrees x1e7; z = altitude AMSL
GLOBAL_INT = 5

# PX4 custom mode: AUTO main=4, sub LOITER=3 / RTL=5 / MISSION=4
PX4_AUTO_LOITER = (1.0, 4.0, 3.0)

ACTIONS = {
    "arm": (ARM_DISARM, {"p1": 1.0}),
    "disarm": (ARM_DISARM, {"p1": 0.0}),
    "takeoff": (NAV_TAKEOFF, {}),          # p7 filled from alt
    "land": (NAV_LAND, {}),
    "rtl": (NAV_RTL, {}),
    "loiter": (DO_SET_MODE, {"p1": 1.0, "p2": 4.0, "p3": 3.0}),
    # 飞控模式切换：p2 = PX4 custom main mode（1=MANUAL 2=ALTCTL 3=POSCTL）
    "posctl": (DO_SET_MODE, {"p1": 1.0, "p2": 3.0}),
    "altctl": (DO_SET_MODE, {"p1": 1.0, "p2": 2.0}),
    "kill": (DO_FLIGHTTERMINATION, {"p1": 1.0}),
    # 定点飞行：p5/p6/p7 由 send_action 按 lat/lon/alt 填充
    "goto": (DO_REPOSITION, {}),
}


def _crc_acc(b, crc):
    t = (b ^ (crc & 0xFF)) & 0xFF
    t = (t ^ (t << 4)) & 0xFF
    return ((crc >> 8) ^ (t << 8) ^ (t << 3) ^ (t >> 4)) & 0xFFFF


def _crc(data, extra):
    c = 0xFFFF
    for b in data:
        c = _crc_acc(b, c)
    return _crc_acc(extra, c)


_seq = [0]


def command_long_frame(command, p1=0.0, p2=0.0, p3=0.0, p4=0.0, p5=0.0, p6=0.0,
                       p7=0.0, target_sys=1, target_comp=1, sysid=255, compid=190):
    """Serialize a COMMAND_LONG (msgid 76) MAVLink v2 frame. CRC_EXTRA=152."""
    payload = struct.pack(
        "<fffffffHBBB", p1, p2, p3, p4, p5, p6, p7,
        command, target_sys, target_comp, 0,
    )
    seq = _seq[0] & 0xFF
    _seq[0] += 1
    hdr = bytes([len(payload), 0, 0, seq, sysid, compid, 76, 0, 0])
    body = hdr + payload
    return b"\xfd" + body + struct.pack("<H", _crc(body, 152))


def command_int_frame(command, lat, lon, altitude, speed=-1.0, yaw=float("nan"),
                      target_sys=1, target_comp=1, sysid=255, compid=190):
    """Global-absolute COMMAND_INT, CRC_EXTRA=158; yaw is degrees on wire."""
    payload = struct.pack("<4fiifHBBB", speed, 1.0, 0.0, yaw,
                          round(lat * 1e7), round(lon * 1e7), altitude,
                          command, target_sys, target_comp, GLOBAL_INT)
    seq = _seq[0] & 0xff
    _seq[0] += 1
    body = bytes((len(payload), 0, 0, seq, sysid, compid, 75, 0, 0)) + payload
    return b"\xfd" + body + struct.pack("<H", _crc(body, 158))


def send_action(host, port, action, alt=2.5, lat=None, lon=None, *,
                home_alt=None, current_alt=None):
    """Send one C2 action; returns (command_id, params) actually sent."""
    if action not in ACTIONS:
        raise ValueError(f"unknown action: {action}")
    cmd, params = ACTIONS[action]
    params = dict(params)
    if action == "takeoff":
        relative = float(alt)
        if home_alt is None or not math.isfinite(float(home_alt)):
            raise ValueError("起飞需要新鲜的海拔/相对高度遥测以确定 Home 海拔")
        if not math.isfinite(relative) or not 0.5 <= relative <= 30:
            raise ValueError("目标相对高度需为0.5–30米")
        params["p7"] = float(home_alt) + relative
        # Empty MAVLink takeoff coordinates must be NaN; zero points to (0, 0).
        frame = command_long_frame(cmd, p5=math.nan, p6=math.nan, **params)
    elif action == "goto":
        if lat is None or lon is None:
            raise ValueError("goto 需要 lat/lon 参数")
        lat, lon = float(lat), float(lon)
        if not math.isfinite(lat) or not math.isfinite(lon) or not -90 <= lat <= 90 or not -180 <= lon <= 180:
            raise ValueError("无效经纬度")
        if alt is None and current_alt is None:
            raise ValueError("未指定目标高度且没有当前相对高度遥测")
        relative = float(current_alt if alt is None else alt)
        if not math.isfinite(relative) or not 0.5 <= relative <= 30:
            raise ValueError("定点目标相对高度需为0.5–30米")
        if home_alt is None or not math.isfinite(float(home_alt)):
            raise ValueError("goto 需要新鲜的 Home 海拔以编码 AMSL 高度")
        home_alt = float(home_alt)
        altitude_amsl = home_alt + relative
        params = {"x": round(lat * 1e7), "y": round(lon * 1e7), "z": altitude_amsl,
                  "alt_rel": relative, "home_alt": home_alt,
                  "frame": GLOBAL_INT, "yaw_deg": None}
        frame = command_int_frame(cmd, lat, lon, altitude_amsl)
    if action not in ("goto", "takeoff"):
        frame = command_long_frame(cmd, **params)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(frame, (host, int(port)))
    finally:
        sock.close()
    return cmd, params


if __name__ == "__main__":
    import sys
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 14550
    a = sys.argv[3] if len(sys.argv) > 3 else "arm"
    alt = float(sys.argv[4]) if len(sys.argv) > 4 else 2.5
    c, pr = send_action(h, p, a, alt)
    print(f"sent {a} -> MAV_CMD {c} {pr} to {h}:{p}")
