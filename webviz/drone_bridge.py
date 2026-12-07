#!/usr/bin/env python3
"""MAVLink telemetry + control bridge for the webviz dashboard.

Talks directly to a running PX4 SITL over MAVLink (default udpin:0.0.0.0:14550).
This is a SEPARATE channel from the project's own encrypted link (terminal<->gcs):
it exists only so the dashboard can show live flight state and issue flight
commands. It does not touch the project's crypto or the Rust crates.

Requires: pymavlink (WSL: pip install --user pymavlink).
"""
from __future__ import annotations

import threading
import time
import math
import struct

try:
    from pymavlink import mavutil
    _imp_err = None
except Exception as _e1:  # noqa: BLE001
    # A freshly spawned python may not have the per-user site-packages on
    # sys.path (seen on Windows when launched from a service/other shell).
    # Append the usual locations and retry before giving up.
    import sys as _sys
    import site as _site
    import os as _os
    _cands = []
    try:
        _cands.append(_site.getusersitepackages())
    except Exception:  # noqa: BLE001
        pass
    _appdata = _os.environ.get("APPDATA")
    if _appdata:
        _cands.append(_os.path.join(_appdata, "Python", "Python%s%s" % _sys.version_info[:2],
                                    "site-packages"))
    for _p in _cands:
        if _p and _os.path.isdir(_p) and _p not in _sys.path:
            _sys.path.append(_p)
    try:
        from pymavlink import mavutil
        _imp_err = None
    except Exception as _e2:  # noqa: BLE001
        mavutil = None
        _imp_err = _e2


# MAVLink msg ids we forward
_ID_ATTITUDE = 30
_ID_LOCAL_POSITION_NED = 32
_ID_GLOBAL_POSITION_INT = 33
_ID_SYS_STATUS = 1
_ID_HEARTBEAT = 0
_ID_VFR_HUD = 74
_ID_STATUSTEXT = 253
_ID_COMMAND_ACK = 77

PX4_MAIN = {1: "MANUAL", 2: "ALTCTL", 3: "POSCTL", 4: "AUTO", 5: "ACRO",
            6: "OFFBOARD", 7: "STABILIZED", 8: "RATTITUDE", 9: "SIMPLE", 10: "TERMINATION"}
PX4_SUB_AUTO = {1: "READY", 2: "TAKEOFF", 3: "LOITER", 4: "MISSION", 5: "RTL",
                6: "LAND", 8: "FOLLOW", 9: "PRECLAND", 10: "VTOL_TAKEOFF"}

# name -> (main_mode, sub_mode). custom_mode = (sub<<24)|(main<<16).
MODE_TABLE = {
    "MANUAL": (1, 0), "ALTCTL": (2, 0), "POSCTL": (3, 0), "ACRO": (5, 0),
    "STABILIZED": (7, 0), "OFFBOARD": (6, 0),
    "AUTO_TAKEOFF": (4, 2), "AUTO_LOITER": (4, 3), "AUTO_MISSION": (4, 4),
    "AUTO_RTL": (4, 5), "AUTO_LAND": (4, 6), "AUTO_PRECLAND": (4, 9),
}

LIMIT_PARAMS = ("MPC_XY_VEL_MAX", "MPC_ACC_HOR", "MPC_JERK_AUTO", "NAV_ACC_RAD",
                "MPC_Z_V_AUTO_UP", "MPC_Z_V_AUTO_DN", "MPC_Z_VEL_MAX_UP",
                "MPC_Z_VEL_MAX_DN", "MPC_ACC_UP_MAX", "MPC_ACC_DOWN_MAX", "NAV_MC_ALT_RAD")
# Optional (does not gate readiness): PX4 default cruise speed, used as the
# "manual" pilot speed so the dashboard can defer to the flight controller.
CRUISE_PARAM = "MPC_XY_CRUISE"
SITL_PARAMS = ("SYS_AUTOSTART", "SIH_VEHICLE_TYPE", "SIH_MASS", "SIH_KDV", "MPC_TILTMAX_AIR")


def mode_name(custom_mode: int) -> str:
    main = (custom_mode >> 16) & 0xFF
    sub = (custom_mode >> 24) & 0xFF
    m = PX4_MAIN.get(main, str(main))
    if main == 4 and sub in PX4_SUB_AUTO:
        return f"AUTO.{PX4_SUB_AUTO[sub]}"
    return m


def mode_value(name: str):
    return MODE_TABLE.get(name.upper())


class DroneBridge:
    """Owns the MAVLink connection; one reader thread fans telemetry out via a
    callback; control methods send COMMAND_LONG/DO_SET_MODE from the caller's
    thread guarded by a lock."""

    def __init__(self, conn_str: str, broadcast, ack_cb=None):
        if mavutil is None:
            raise RuntimeError("pymavlink 未安装（%r）" % (_imp_err,))
        self.conn_str = conn_str
        self.broadcast = broadcast          # callable(event_dict)
        self.ack_cb = ack_cb                # callable(action, ack_dict) optional
        self.lock = threading.Lock()
        self.command_lock = threading.Lock()
        self.pilot_lock = threading.Lock()
        self.pilot_deadline = 0.0
        self.ack_condition = threading.Condition()
        self.ack_times = {}
        self.have_global_position = False
        self.flight_params = {}
        self.param_times = {}
        self.last_param_request = 0.0
        self.mav = None
        self._stop = False
        self.state = {
            "roll": 0.0, "pitch": 0.0, "yaw": 0.0,
            "x": 0.0, "y": 0.0, "z": 0.0,
            "lat": 0.0, "lon": 0.0, "alt": 0.0, "rel_alt": 0.0,
            "vx": 0.0, "vy": 0.0, "vz": 0.0, "groundspeed": 0.0,
            "bat": None, "armed": False, "mode": "?",
            "connected": False, "t": 0.0,
            "speed_limits": {"ready": False},
        }
        self.last_ack = {}   # command id -> result code

    # ------------------------------------------------------------------ connect
    def start(self):
        # bind to receive PX4 telemetry; PX4's GCS instance targets 127.0.0.1:14550
        self.mav = mavutil.mavlink_connection(self.conn_str, source_system=255)
        t = threading.Thread(target=self._reader, daemon=True)
        t.start()
        threading.Thread(target=self._pilot_watchdog, daemon=True).start()
        return self

    def _pilot_watchdog(self):
        while not self._stop:
            self._expire_pilot()
            time.sleep(0.1)

    def _expire_pilot(self):
        with self.pilot_lock:
            if self.pilot_deadline and time.monotonic() > self.pilot_deadline:
                self.pilot_deadline = 0.0
                try:
                    self._pilot("hold")
                except Exception:  # connection loss must not terminate watchdog
                    pass

    def _reader(self):
        last_hb = 0.0
        while not self._stop:
            try:
                msg = self.mav.recv_match(blocking=True, timeout=1.0)
            except Exception:  # noqa: BLE001
                time.sleep(0.5)
                continue
            # send a GCS heartbeat ~1Hz so PX4 latches us and accepts commands
            now = time.time()
            if now - last_hb > 1.0:
                try:
                    self.mav.mav.heartbeat_send(
                        mavutil.mavlink.MAV_TYPE_GCS,
                        mavutil.mavlink.MAV_AUTOPILOT_INVALID, 0, 0, 0)
                except Exception:  # noqa: BLE001
                    pass
                last_hb = now
            if msg is None:
                continue
            self._on_msg(msg)
            if self.state["connected"] and now - self.last_param_request > 10:
                self.last_param_request = now
                try:
                    with self.lock:
                        for name in LIMIT_PARAMS + SITL_PARAMS + (CRUISE_PARAM,):
                            self.mav.mav.param_request_read_send(
                                self.mav.target_system or 1, self.mav.target_component or 1,
                                name.encode("ascii"), -1)
                except Exception:  # connection may be restarting
                    self.last_param_request = now - 8

    def _on_msg(self, msg):
        t = msg.get_type()
        s = self.state
        changed = False
        if t == "ATTITUDE":
            s["roll"], s["pitch"], s["yaw"] = msg.roll, msg.pitch, msg.yaw
            changed = True
        elif t == "LOCAL_POSITION_NED":
            s["x"], s["y"], s["z"] = msg.x, msg.y, msg.z
            s["vx"], s["vy"], s["vz"] = msg.vx, msg.vy, msg.vz
            changed = True
        elif t == "GLOBAL_POSITION_INT":
            self.have_global_position = True
            s["lat"], s["lon"] = msg.lat / 1e7, msg.lon / 1e7
            s["alt"], s["rel_alt"] = msg.alt / 1000.0, msg.relative_alt / 1000.0
            changed = True
        elif t == "SYS_STATUS":
            s["bat"] = msg.battery_remaining if msg.battery_remaining >= 0 else None
            changed = True
        elif t == "HEARTBEAT":
            s["armed"] = bool(msg.base_mode & 0x80)
            s["mode"] = mode_name(msg.custom_mode)
            changed = True
        elif t == "VFR_HUD":
            s["groundspeed"] = msg.groundspeed
            s["alt_hud"] = msg.alt
            changed = True
        elif t == "PARAM_VALUE":
            name = msg.param_id
            if isinstance(name, bytes):
                name = name.decode("ascii", "replace")
            name = name.rstrip("\x00")
            value = float(msg.param_value)
            # PX4 sends integer parameters bytewise in the float wire field.
            if getattr(msg, "param_type", None) == 6:  # MAV_PARAM_TYPE_INT32
                value = float(struct.unpack("<i", struct.pack("<f", value))[0])
            if math.isfinite(value) and ((name in LIMIT_PARAMS and value > 0)
                                        or (name in SITL_PARAMS and value >= 0)
                                        or (name == CRUISE_PARAM and value > 0)):
                self.flight_params[name] = value
                self.param_times[name] = time.monotonic()
                s["speed_limits"] = self.speed_limits()
                changed = True
        elif t == "STATUSTEXT":
            text = msg.text if isinstance(msg.text, str) else msg.text.decode("utf-8", "replace")
            self.broadcast({"kind": "statustext", "raw": f"[px4] {text}", "groups": [text], "t": time.time()})
        elif t == "COMMAND_ACK":
            with self.ack_condition:
                self.last_ack[int(msg.command)] = int(msg.result)
                self.ack_times[int(msg.command)] = time.monotonic()
                self.ack_condition.notify_all()
            if self.ack_cb:
                self.ack_cb(msg.command, {"result": int(msg.result)})
        if changed:
            s["speed_limits"] = self.speed_limits()
            s["connected"] = True
            s["t"] = time.time()
            self.broadcast({"kind": "telem", "raw": "", "groups": [], "t": s["t"],
                            "fields": dict(s)})

    # ------------------------------------------------------------------ control
    def speed_limits(self):
        p = self.flight_params
        if any(name not in p or time.monotonic() - self.param_times.get(name, 0) > 35
               for name in LIMIT_PARAMS):
            return {"ready": False}
        limits = {"ready": True, "horizontal": p["MPC_XY_VEL_MAX"],
                "up": min(p["MPC_Z_V_AUTO_UP"], p["MPC_Z_VEL_MAX_UP"]),
                "down": min(p["MPC_Z_V_AUTO_DN"], p["MPC_Z_VEL_MAX_DN"]),
                "acceleration": p["MPC_ACC_HOR"], "jerk": p["MPC_JERK_AUTO"],
                "acceptance_radius": p["NAV_ACC_RAD"]}
        if (CRUISE_PARAM in p
                and time.monotonic() - self.param_times.get(CRUISE_PARAM, 0) <= 35):
            limits["cruise"] = p[CRUISE_PARAM]
        # SIH's quadrotor drag is linear: F_drag = KDV * v. At constant altitude,
        # the allowed tilt supplies horizontal force m*g*tan(tilt). This is an
        # estimate for this particular simulator, never a real-aircraft rating.
        if (all(name in p and time.monotonic()-self.param_times.get(name, 0) <= 35 for name in SITL_PARAMS)
                and p["SYS_AUTOSTART"] == 10040 and p["SIH_VEHICLE_TYPE"] == 0
                and p["SIH_MASS"] > 0 and p["SIH_KDV"] > 0 and 0 < p["MPC_TILTMAX_AIR"] < 89):
            limits["model_hold_speed"] = p["SIH_MASS"] * 9.80665 * math.tan(math.radians(p["MPC_TILTMAX_AIR"])) / p["SIH_KDV"]
        return limits

    def _checked_speed(self, speed):
        speed = float(speed)
        limits = self.speed_limits()
        if not math.isfinite(speed) or speed < 0.5:
            raise ValueError("水平速度需为有限数值且不低于 0.5 米/秒")
        if not limits["ready"]:
            raise ValueError("正在读取飞控速度限制，请稍后重试")
        return min(speed, limits["horizontal"]), limits

    @staticmethod
    def _lookahead(speed, acceleration, jerk, radius):
        # Allow cruise tracking plus acceleration/jerk-limited braking, rather
        # than continually commanding a point inside PX4's slowdown region.
        return max(3.0, radius + 2 * speed + speed * speed / (2 * acceleration)
                   + speed * acceleration / jerk)

    def _cmd(self, command, p1=0, p2=0, p3=0, p4=0, p5=0, p6=0, p7=0, blocking=False):
        self.pilot_deadline = 0.0
        def send():
            with self.lock:
                self.mav.mav.command_long_send(
                    self.mav.target_system or 1, self.mav.target_component or 1,
                    command, 0, p1, p2, p3, p4, p5, p6, p7)
        return self._send_and_wait(command, send)

    def _send_and_wait(self, command, send):
        with self.command_lock:
            started = time.monotonic()
            send()
            with self.ack_condition:
                received = self.ack_condition.wait_for(
                    lambda: self.ack_times.get(int(command), 0) >= started
                    and self.last_ack.get(int(command)) != 5, timeout=4)
                result = self.last_ack.get(int(command)) if received else None
            errors = {1: "飞控暂时拒绝：检查定位和预检状态", 2: "飞控拒绝指令",
                      3: "飞控不支持此指令", 4: "飞控执行失败", 6: "飞控取消指令"}
            response = {"sent": True, "accepted": result == 0,
                        "command": int(command), "result": result}
            if result != 0:
                response["error"] = errors.get(result, "未收到飞控回执，请检查连接")
            return response

    def _absolute_altitude(self, relative):
        relative = float(relative)
        if not math.isfinite(relative) or not 0.5 <= relative <= 30:
            raise ValueError("目标高度需为 0.5–30 米")
        if not self.have_global_position or time.time() - self.state["t"] > 3:
            raise ValueError("等待有效的飞控位置遥测")
        return self.state["alt"] - self.state["rel_alt"] + relative

    def arm(self):
        # param2=21196 forces arm bypassing preflight checks (SITL convenience)
        return self._cmd(mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM, 1, 21196)

    def disarm(self):
        return self._cmd(mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM, 0)

    def takeoff(self, alt=2.5):
        if not self.state["armed"]:
            return {"sent": False, "error": "请先解锁电机，再起飞"}
        # NAV_TAKEOFF altitude is AMSL; NaN coordinates keep the current location.
        return self._cmd(mavutil.mavlink.MAV_CMD_NAV_TAKEOFF,
                         p4=float("nan"), p5=float("nan"), p6=float("nan"),
                         p7=self._absolute_altitude(alt))

    def land(self):
        return self._cmd(mavutil.mavlink.MAV_CMD_NAV_LAND)

    def set_mode(self, mode_name):
        mv = mode_value(mode_name)
        if mv is None:
            return {"sent": False, "error": f"未知模式 {mode_name}"}
        main, sub = mv
        return self._cmd(mavutil.mavlink.MAV_CMD_DO_SET_MODE,
                         mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, main, sub)

    def goto(self, lat, lon, alt=2.5, speed=1.5, yaw=float("nan")):
        self.pilot_deadline = 0.0
        if not self.state["armed"] or self.state["rel_alt"] < 0.5:
            return {"sent": False, "error": "地图导航需先解锁并起飞至 0.5 米以上"}
        if not math.isfinite(lat) or not math.isfinite(lon) or not -90 <= lat <= 90 or not -180 <= lon <= 180:
            raise ValueError("无效的目标经纬度")
        altitude = self._absolute_altitude(alt)
        # -1 is MAVLink's default cruise speed, used for braking/hold even when
        # parameter telemetry is temporarily unavailable.
        if speed != -1:
            speed, _ = self._checked_speed(speed)
        command = mavutil.mavlink.MAV_CMD_DO_REPOSITION
        # ATTITUDE/internal geometry uses radians; DO_REPOSITION param4 is degrees.
        wire_yaw = math.degrees(yaw) if math.isfinite(yaw) else yaw
        def send():
            with self.lock:
                # Integer coordinates preserve precision; flag 1 enables LOITER.
                self.mav.mav.command_int_send(
                    self.mav.target_system or 1, self.mav.target_component or 1,
                    mavutil.mavlink.MAV_FRAME_GLOBAL_INT, command, 0, 0,
                    speed, 1, 0, wire_yaw, round(lat * 1e7), round(lon * 1e7), altitude)
        return self._send_and_wait(command, send)

    def pilot(self, direction, speed=1.5):
        with self.pilot_lock:
            result = self._pilot(direction, speed)
            if result.get("accepted") and direction != "hold":
                self.pilot_deadline = time.monotonic() + 1.2
            return result

    def _pilot(self, direction, speed=1.5):
        """Body-relative rolling targets, executed by PX4's position controller.

        A held UI button repeats these; release sends a hold at current position.
        This deliberately avoids switching the simulator to OFFBOARD.
        """
        s = dict(self.state)
        if direction == "hold":
            self.pilot_deadline = 0.0
            return {**self.goto(s["lat"], s["lon"], max(0.6, min(30.0, s["rel_alt"])),
                                -1, s["yaw"]), "speed": 0.0, "lookahead": 0.0}
        if speed == -1:
            # Manual mode: defer to the flight controller's default cruise speed.
            limits = self.speed_limits()
            if not limits.get("ready"):
                raise ValueError("正在读取飞控速度限制，请稍后重试")
            cmd_speed, cruise = -1.0, limits.get("cruise", 3.0)
        else:
            cmd_speed, limits = self._checked_speed(speed)
            cruise = cmd_speed
        north = east = 0.0
        yaw = s["yaw"]
        altitude = s["rel_alt"]
        distance = self._lookahead(cruise, limits["acceleration"], limits["jerk"],
                                   limits["acceptance_radius"])
        if direction in ("forward", "backward", "strafe_left", "strafe_right"):
            angle = yaw + {"forward": 0, "backward": math.pi,
                           "strafe_left": -math.pi / 2, "strafe_right": math.pi / 2}[direction]
            north, east = distance * math.cos(angle), distance * math.sin(angle)
        elif direction in ("turn_left", "turn_right"):
            yaw += math.radians(18) * (-1 if direction == "turn_left" else 1)
        elif direction in ("up", "down"):
            vertical_speed = limits[direction]
            acceleration = self.flight_params["MPC_ACC_UP_MAX" if direction == "up" else "MPC_ACC_DOWN_MAX"]
            altitude += self._lookahead(vertical_speed, acceleration, limits["jerk"],
                                        self.flight_params["NAV_MC_ALT_RAD"]) * (1 if direction == "up" else -1)
            altitude = max(0.6, min(30.0, altitude))
        elif direction != "hold":
            raise ValueError("未知手柄方向")
        lat = s["lat"] + north / 111320.0
        lon = s["lon"] + east / (111320.0 * max(0.01, math.cos(math.radians(s["lat"]))))
        result = self.goto(lat, lon, max(0.6, min(30.0, altitude)), cmd_speed,
                           math.atan2(math.sin(yaw), math.cos(yaw)))
        return {**result, "speed": limits[direction] if direction in ("up", "down") else cruise,
                "speed_limit": limits["horizontal"], "manual": cmd_speed == -1,
                "lookahead": distance if north or east else 0.0}

    def stop(self):
        self._stop = True
