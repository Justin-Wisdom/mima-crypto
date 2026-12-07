#!/usr/bin/env python3
"""Small closed-loop MAVLink v2 quadrotor for the A1-36 control demo.

The simulator can feed both the local webviz and the Pi terminal:
    python webviz/vfc.py --to 127.0.0.1:14550 --to 127.0.0.1:14550 \
        --bind 0.0.0.0:14570 --origin-lat 45.467115 --origin-lon -73.757831

The Pi terminal encrypts outgoing telemetry and returns authenticated/decrypted
MAVLink commands to the simulator's source endpoint. The local dashboard may
also send direct commands on its separate localhost MAVLink connection.
Only explicitly supported, CRC-valid COMMAND_LONG/COMMAND_INT frames are run.
"""
from __future__ import annotations

import argparse
import json
import math
import socket
import struct
import sys
import time
from dataclasses import dataclass

MAVLINK_V2 = 0xFD
CRC_EXTRA = {
    0: 50, 1: 124, 20: 214, 22: 220, 30: 39, 32: 185, 33: 104,
    74: 20, 75: 158, 76: 152, 77: 143,
}
MSG_HEARTBEAT, MSG_SYS_STATUS = 0, 1
MSG_PARAM_REQUEST_READ, MSG_PARAM_VALUE = 20, 22
MSG_ATTITUDE, MSG_GLOBAL_POSITION_INT = 30, 33
MSG_COMMAND_INT, MSG_COMMAND_LONG, MSG_COMMAND_ACK = 75, 76, 77

CMD_NAV_TAKEOFF = 22
CMD_NAV_LAND = 21
CMD_NAV_RTL = 20
CMD_DO_SET_MODE = 176
CMD_DO_SET_HOME = 179
CMD_DO_REPOSITION = 192
CMD_ARM_DISARM = 400
CMD_FLIGHTTERMINATION = 185
MAV_FRAME_GLOBAL = 0
MAV_FRAME_GLOBAL_RELATIVE_ALT = 3
MAV_FRAME_GLOBAL_INT = 5
MAV_FRAME_GLOBAL_RELATIVE_ALT_INT = 6
MAV_RESULT_ACCEPTED = 0
MAV_RESULT_DENIED = 2

MAV_TYPE_QUADROTOR = 2
MAV_AUTOPILOT_PX4 = 12
MAV_MODE_FLAG_CUSTOM_MODE_ENABLED = 1
MAV_MODE_FLAG_SAFETY_ARMED = 128
MAV_PARAM_TYPE_REAL32 = 9
MAV_PARAM_TYPE_INT32 = 6

PARAMS: dict[str, tuple[float, int]] = {
    "MPC_XY_VEL_MAX": (12.0, MAV_PARAM_TYPE_REAL32),
    "MPC_ACC_HOR": (3.0, MAV_PARAM_TYPE_REAL32),
    "MPC_JERK_AUTO": (4.0, MAV_PARAM_TYPE_REAL32),
    "NAV_ACC_RAD": (2.0, MAV_PARAM_TYPE_REAL32),
    "MPC_Z_V_AUTO_UP": (3.0, MAV_PARAM_TYPE_REAL32),
    "MPC_Z_V_AUTO_DN": (1.5, MAV_PARAM_TYPE_REAL32),
    "MPC_Z_VEL_MAX_UP": (3.0, MAV_PARAM_TYPE_REAL32),
    "MPC_Z_VEL_MAX_DN": (1.5, MAV_PARAM_TYPE_REAL32),
    "MPC_ACC_UP_MAX": (3.0, MAV_PARAM_TYPE_REAL32),
    "MPC_ACC_DOWN_MAX": (3.0, MAV_PARAM_TYPE_REAL32),
    "NAV_MC_ALT_RAD": (0.8, MAV_PARAM_TYPE_REAL32),
    "MPC_XY_CRUISE": (5.0, MAV_PARAM_TYPE_REAL32),
    "SYS_AUTOSTART": (0.0, MAV_PARAM_TYPE_INT32),
    "SIH_VEHICLE_TYPE": (0.0, MAV_PARAM_TYPE_INT32),
    "SIH_MASS": (1.0, MAV_PARAM_TYPE_REAL32),
    "SIH_KDV": (1.0, MAV_PARAM_TYPE_REAL32),
    "MPC_TILTMAX_AIR": (45.0, MAV_PARAM_TYPE_REAL32),
}


def crc_accumulate(byte: int, crc: int) -> int:
    tmp = (byte ^ (crc & 0xFF)) & 0xFF
    tmp = (tmp ^ (tmp << 4)) & 0xFF
    return ((crc >> 8) ^ (tmp << 8) ^ (tmp << 3) ^ (tmp >> 4)) & 0xFFFF


def mavlink_crc(data: bytes, extra: int) -> int:
    crc = 0xFFFF
    for byte in data:
        crc = crc_accumulate(byte, crc)
    return crc_accumulate(extra, crc)


class FrameEncoder:
    def __init__(self, system_id: int = 1, component_id: int = 1):
        self.system_id = system_id
        self.component_id = component_id
        self.sequence = 0

    def frame(self, msgid: int, payload: bytes) -> bytes:
        extra = CRC_EXTRA[msgid]
        header = bytes((len(payload), 0, 0, self.sequence & 0xFF,
                        self.system_id, self.component_id)) + struct.pack("<I", msgid)[:3]
        self.sequence = (self.sequence + 1) & 0xFF
        body = header + payload
        return bytes((MAVLINK_V2,)) + body + struct.pack("<H", mavlink_crc(body, extra))


@dataclass(frozen=True)
class Command:
    command: int
    params: tuple[float, ...]
    target_lat: float | None
    target_lon: float | None
    target_alt: float | None
    frame: int | None
    source_system: int
    source_component: int
    param_name: str | None = None


def parse_commands(datagram: bytes) -> list[Command]:
    """Return only complete, CRC-valid MAVLink v2 COMMAND_LONG/INT frames."""
    commands: list[Command] = []
    offset = 0
    while offset + 12 <= len(datagram):
        if datagram[offset] != MAVLINK_V2:
            offset += 1
            continue
        payload_len = datagram[offset + 1]
        incompat = datagram[offset + 2]
        signed = bool(incompat & 1)
        total_len = 1 + 9 + payload_len + 2 + (13 if signed else 0)
        if offset + total_len > len(datagram):
            break
        msgid = int.from_bytes(datagram[offset + 7:offset + 10], "little")
        payload_start = offset + 10
        payload = datagram[payload_start:payload_start + payload_len]
        extra = CRC_EXTRA.get(msgid)
        if extra is not None and not signed:
            body = datagram[offset + 1:payload_start + payload_len]
            expected = mavlink_crc(body, extra)
            received = int.from_bytes(datagram[payload_start + payload_len:payload_start + payload_len + 2], "little")
            if expected == received:
                source_system, source_component = datagram[offset + 5], datagram[offset + 6]
                if msgid == MSG_COMMAND_LONG and payload_len >= 30:
                    values = struct.unpack_from("<7fH", payload)
                    target_system = payload[30] if payload_len > 30 else 0
                    target_component = payload[31] if payload_len > 31 else 0
                    if target_system in (0, 1) and target_component in (0, 1):
                        commands.append(Command(values[7], tuple(values[:7]), None, None, None, None,
                                                source_system, source_component))
                elif msgid == MSG_COMMAND_INT and payload_len >= 33:
                    p1, p2, p3, p4, x, y = struct.unpack_from("<4fii", payload)
                    z = struct.unpack_from("<f", payload, 24)[0]
                    command = struct.unpack_from("<H", payload, 28)[0]
                    frame = payload[32] if payload_len > 32 else MAV_FRAME_GLOBAL_INT
                    target_system = payload[30] if payload_len > 30 else 0
                    target_component = payload[31] if payload_len > 31 else 0
                    if target_system in (0, 1) and target_component in (0, 1):
                        commands.append(Command(command, (p1, p2, p3, p4, x / 1e7, y / 1e7, z),
                                                x / 1e7, y / 1e7, z, frame,
                                                source_system, source_component))
                elif msgid == MSG_PARAM_REQUEST_READ and payload_len >= 4:
                    # param_index(2), target_system, target_component, param_id(16).
                    padded = payload.ljust(20, b"\0")
                    name = padded[4:20].split(b"\0", 1)[0].decode("ascii", "ignore")
                    if name in PARAMS and padded[2] in (0, 1) and padded[3] in (0, 1):
                        commands.append(Command(-MSG_PARAM_REQUEST_READ, (0.0,), None, None, None,
                                                None, source_system, source_component, name))
        offset += total_len
    return commands


class Sim:
    def __init__(self, origin_lat: float, origin_lon: float, origin_alt: float = 30.0):
        self.origin_lat = origin_lat
        self.origin_lon = origin_lon
        self.origin_alt = origin_alt
        self.armed = False
        self.mode_main, self.mode_sub = 3, 0  # POSCTL
        self.phase = "ground"
        self.alt = self.vz = self.north = self.east = self.vn = self.ve = self.yaw = 0.0
        self.target_alt = self.goto_north = self.goto_east = 0.0
        self.target_speed = 3.0
        self.target_yaw = None
        self.battery = 87.0
        self.home_lat, self.home_lon, self.home_alt = origin_lat, origin_lon, origin_alt

    def command(self, cmd: Command) -> tuple[bool, str]:
        p = cmd.params
        if cmd.command == CMD_ARM_DISARM:
            if p[0] > 0.5:
                self.armed = True
                return True, "ARM"
            self.armed = False
            if self.alt > 0.2:
                self.phase = "fall"
                return True, "in-air disarm/fall"
            self.armed = False
            self.phase = "ground"
            self.vz = self.vn = self.ve = 0.0
            return True, "DISARM"
        if cmd.command == CMD_NAV_TAKEOFF:
            altitude = p[6] if len(p) > 6 else 2.5
            target = max(0.5, altitude - self.origin_alt)
            if self.armed and self.alt >= target - 0.2:
                return True, "already at takeoff altitude; task unchanged"
            self.target_alt = target
            self.armed = True
            self.phase = "takeoff"
            self.mode_main, self.mode_sub = 4, 2
            return True, f"takeoff {self.target_alt:.1f}m"
        if cmd.command == CMD_NAV_LAND:
            self.phase = "land"
            self.mode_main, self.mode_sub = 4, 6
            return True, "land"
        if cmd.command == CMD_NAV_RTL:
            self.begin_return()
            return True, "RTL"
        if cmd.command == CMD_DO_SET_MODE:
            main, sub = int(p[1]), int(p[2])
            if main not in (1, 2, 3, 4) or (main == 4 and sub not in (1, 2, 3, 5, 6)):
                return False, "mode not implemented by virtual controller"
            self.mode_main, self.mode_sub = main, sub
            if main == 4 and sub == 5:
                self.begin_return()
            elif main == 4 and sub == 6:
                self.phase = "land"
            elif main == 4 and sub == 2 and self.alt < 0.5:
                self.target_alt = 2.5
                self.armed = True
                self.phase = "takeoff"
            else:
                self.phase = "hover" if self.alt > 0.05 else "ground"
                self.vn = self.ve = self.vz = 0.0
            return True, f"mode {self.mode_main}/{self.mode_sub}"
        if cmd.command == CMD_DO_SET_HOME:
            if p[0] > 0.5:
                self.home_lat = self.origin_lat + self.north / 111320.0
                self.home_lon = self.origin_lon + self.east / (111320.0 * math.cos(math.radians(self.origin_lat)))
                self.home_alt = self.origin_alt + self.alt
            elif cmd.target_lat is not None:
                if not -90 <= cmd.target_lat <= 90 or not -180 <= cmd.target_lon <= 180 or not math.isfinite(cmd.target_alt):
                    return False, "invalid home coordinates"
                self.home_lat, self.home_lon = cmd.target_lat, cmd.target_lon
                self.home_alt = cmd.target_alt or self.origin_alt
            else:
                if not all(math.isfinite(value) for value in p[4:7]) or not -90 <= p[4] <= 90 or not -180 <= p[5] <= 180:
                    return False, "invalid home coordinates"
                self.home_lat, self.home_lon = p[4], p[5]
                self.home_alt = p[6]
            return True, "set home"
        if cmd.command == CMD_FLIGHTTERMINATION:
            self.phase = "fall"
            self.mode_main, self.mode_sub = 10, 0
            return True, "termination"
        if cmd.command == CMD_DO_REPOSITION:
            lat = cmd.target_lat if cmd.target_lat is not None else p[4]
            lon = cmd.target_lon if cmd.target_lon is not None else p[5]
            altitude = cmd.target_alt if cmd.target_alt is not None else p[6]
            if not all(math.isfinite(value) for value in (lat, lon, altitude)) or not -90 <= lat <= 90 or not -180 <= lon <= 180:
                return False, "invalid target coordinates"
            self.goto_north = (lat - self.origin_lat) * 111320.0
            self.goto_east = (lon - self.origin_lon) * 111320.0 * math.cos(math.radians(self.origin_lat))
            relative_frames = (MAV_FRAME_GLOBAL_RELATIVE_ALT, MAV_FRAME_GLOBAL_RELATIVE_ALT_INT)
            self.target_alt = max(0.0, altitude + self.home_alt - self.origin_alt
                                  if cmd.frame in relative_frames else altitude - self.origin_alt)
            self.target_speed = min(12.0, p[0]) if math.isfinite(p[0]) and p[0] > 0 else 3.0
            self.target_yaw = math.radians(p[3]) if math.isfinite(p[3]) else None
            if self.target_yaw is not None:
                self.yaw = self.target_yaw
            if self.alt <= 0.05 and self.target_alt > 0.3:
                self.armed = True
            self.phase = "goto"
            self.mode_main, self.mode_sub = 3, 0
            return True, f"goto N{self.goto_north:+.1f} E{self.goto_east:+.1f} alt={self.target_alt:.1f}m"
        return False, f"unsupported cmd {cmd.command}"

    def begin_return(self) -> None:
        self.goto_north = (self.home_lat - self.origin_lat) * 111320.0
        self.goto_east = (self.home_lon - self.origin_lon) * 111320.0 * math.cos(math.radians(self.origin_lat))
        self.target_alt = max(self.home_alt - self.origin_alt + 2.0, self.alt)
        self.target_yaw = None
        self.phase = "rtl"
        self.mode_main, self.mode_sub = 4, 5

    def restore(self, state: dict) -> None:
        self.north = float(state.get("x", 0.0))
        self.east = float(state.get("y", 0.0))
        absolute_alt = float(state.get("alt", self.origin_alt + float(state.get("rel_alt", 0.0))))
        self.alt = max(0.0, absolute_alt - self.origin_alt)
        self.home_alt = absolute_alt - float(state.get("rel_alt", self.alt))
        self.yaw = float(state.get("yaw", 0.0))
        self.armed = bool(state.get("armed", False))
        self.target_alt = self.alt
        self.goto_north, self.goto_east = self.north, self.east
        self.phase = "hover" if self.alt > 0.05 else "ground"
        self.mode_main, self.mode_sub = (4, 3) if self.phase == "hover" else (3, 0)
        battery = state.get("bat")
        if battery is not None:
            self.battery = float(battery)

    def tick(self, dt: float) -> None:
        if self.phase == "takeoff":
            self.vz = min(self.vz + 2.0 * dt, 1.5)
            self.alt += self.vz * dt
            if self.alt >= self.target_alt:
                self.alt = self.target_alt
                self.vz = 0.0
                self.phase, self.mode_main, self.mode_sub = "hover", 4, 3
        elif self.phase == "land":
            self.vz = max(self.vz - 2.0 * dt, -1.0)
            self.alt = max(0.0, self.alt + self.vz * dt)
            if self.alt <= 0:
                self.touchdown()
        elif self.phase == "rtl":
            if self.alt < 2.0:
                self.target_alt = 2.0
                self.vz = min(self.vz + 2.0 * dt, 1.0)
                self.alt += self.vz * dt
            else:
                self._move_to_target(dt)
                if math.hypot(self.goto_north - self.north, self.goto_east - self.east) <= 0.8:
                    self.phase, self.mode_main, self.mode_sub = "land", 4, 6
        elif self.phase == "goto":
            self._move_to_target(dt)
            if math.hypot(self.goto_north - self.north, self.goto_east - self.east) <= 0.8 and abs(self.target_alt - self.alt) <= 0.2:
                self.vn = self.ve = self.vz = 0.0
                self.phase, self.mode_main, self.mode_sub = "hover", 3, 0
        elif self.phase == "fall":
            self.vz = max(self.vz - 9.8 * dt, -6.0)
            self.alt += self.vz * dt
            if self.alt <= 0:
                self.touchdown(crash=True)
        else:
            self.vn *= max(0.0, 1.0 - 3.0 * dt)
            self.ve *= max(0.0, 1.0 - 3.0 * dt)
            if self.phase == "hover":
                self.alt = max(0.0, self.alt + self.vz * dt)
        self.battery = max(5.0, self.battery - dt * (0.05 if self.alt > 0.05 else 0.02))

    def _move_to_target(self, dt: float) -> None:
        dz = self.target_alt - self.alt
        self.vz = max(-1.0, min(1.0, dz))
        self.alt = max(0.0, self.alt + self.vz * dt)
        dn, de = self.goto_north - self.north, self.goto_east - self.east
        dist = math.hypot(dn, de)
        if dist > 0.8:
            speed = min(self.target_speed, max(0.5, 0.5 + 0.4 * dist))
            self.vn, self.ve = dn / dist * speed, de / dist * speed
            self.north += self.vn * dt
            self.east += self.ve * dt
            if self.target_yaw is None:
                self.yaw = math.atan2(self.ve, self.vn)
        else:
            self.vn = self.ve = 0.0

    def touchdown(self, crash: bool = False) -> None:
        self.alt = self.vz = self.vn = self.ve = 0.0
        self.armed = False
        self.phase, self.mode_main, self.mode_sub = "ground", 3, 0

    def telemetry_payloads(self, boot_ms: int) -> list[tuple[int, bytes]]:
        custom_mode = (self.mode_main << 16) | (self.mode_sub << 24)
        base_mode = MAV_MODE_FLAG_CUSTOM_MODE_ENABLED | (MAV_MODE_FLAG_SAFETY_ARMED if self.armed else 0)
        hb = struct.pack("<IBBBBB", custom_mode, MAV_TYPE_QUADROTOR, MAV_AUTOPILOT_PX4,
                         base_mode, 4 if self.armed or self.alt > .05 else 3, 3)
        voltage_mv = int(15100 + 200 * self.battery / 100)
        sys_status = struct.pack("<IIIHHhHHHHHHb", 0x3BEF, 0x3BEF, 0x3BEF,
                                 500, voltage_mv, -80 if self.alt <= .05 else -200,
                                 0, 0, 0, 0, 0, 0, int(self.battery))
        lat = int((self.origin_lat + self.north / 111320.0) * 1e7)
        lon = int((self.origin_lon + self.east / (111320.0 * math.cos(math.radians(self.origin_lat)))) * 1e7)
        gpi = struct.pack("<IiiiihhhH", boot_ms & 0xffffffff, lat, lon,
                          int((self.origin_alt + self.alt) * 1000), int((self.origin_alt + self.alt - self.home_alt) * 1000),
                          int(self.vn * 100), int(self.ve * 100), int(-self.vz * 100),
                          int(math.degrees(self.yaw) % 360 * 100) % 36000)
        # N/E velocity -> body Forward/Right before producing FRD attitude.
        # Positive pitch is nose-up; positive roll is right-wing-down.
        forward = self.vn * math.cos(self.yaw) + self.ve * math.sin(self.yaw)
        right = -self.vn * math.sin(self.yaw) + self.ve * math.cos(self.yaw)
        attitude = struct.pack("<Iffffff", boot_ms & 0xffffffff,
                               max(-.5, min(.5, right * .06)),
                               max(-.5, min(.5, -forward * .06)), self.yaw, 0., 0., 0.)
        local_position = struct.pack("<Iffffff", boot_ms & 0xffffffff,
                                     self.north, self.east, -self.alt, self.vn, self.ve, -self.vz)
        speed = math.hypot(self.vn, self.ve)
        vfr_hud = struct.pack("<ffffhH", speed, speed, self.origin_alt + self.alt,
                             self.vz, int(math.degrees(self.yaw) % 360), 50 if self.armed else 0)
        return [(MSG_HEARTBEAT, hb), (MSG_SYS_STATUS, sys_status),
                (MSG_ATTITUDE, attitude), (MSG_GLOBAL_POSITION_INT, gpi),
                (32, local_position), (74, vfr_hud)]

    def parameter_payload(self, name: str) -> bytes | None:
        spec = PARAMS.get(name)
        if spec is None:
            return None
        value, kind = spec
        wire_value = struct.unpack("<f", struct.pack("<i", int(value)))[0] if kind == MAV_PARAM_TYPE_INT32 else float(value)
        param_id = name.encode("ascii")[:16].ljust(16, b"\0")
        return struct.pack("<fHH16sB", wire_value, len(PARAMS), 0, param_id, kind)


def parse_command_intent(data: bytes) -> tuple[int, tuple[float, ...]] | None:
    for cmd in parse_commands(data):
        if cmd.command == -MSG_PARAM_REQUEST_READ:
            continue
        return cmd.command, cmd.params
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description="A1-36 virtual flight controller")
    parser.add_argument("--to", action="append", dest="destinations", default=None,
                        help="MAVLink telemetry destination; repeat for local dashboard and Pi")
    parser.add_argument("--bind", default="0.0.0.0:14570", help="MAVLink command receive socket")
    parser.add_argument("--origin-lat", type=float, default=45.467115)
    parser.add_argument("--origin-lon", type=float, default=-73.757831)
    parser.add_argument("--origin-alt", type=float, default=30.0)
    parser.add_argument("--initial-state", help="Restore a local dashboard snapshot on simulator restart")
    args = parser.parse_args()
    destinations = args.destinations or ["127.0.0.1:14550"]
    dest_addrs = [(item.rsplit(":", 1)[0], int(item.rsplit(":", 1)[1])) for item in destinations]
    bind_host, bind_port = args.bind.rsplit(":", 1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if sys.platform == "win32":
        try:
            import ctypes
            nbytes = ctypes.c_ulong(0)
            false = ctypes.c_bool(False)
            ctypes.windll.ws2_32.WSAIoctl(sock.fileno(), 0x9800000C,
                ctypes.byref(false), 1, None, 0, ctypes.byref(nbytes), None, None)
        except Exception:
            pass
    sock.bind((bind_host, int(bind_port)))
    sock.setblocking(False)
    encoder = FrameEncoder()
    sim = Sim(args.origin_lat, args.origin_lon, args.origin_alt)
    if args.initial_state:
        with open(args.initial_state, encoding="utf-8") as source:
            sim.restore(json.load(source))
    boot = time.monotonic()
    previous_tick = boot
    next_heartbeat = next_status = next_position = 0.0
    print(f"[vfc] ready bind={args.bind} to={','.join(destinations)} origin={args.origin_lat:.7f},{args.origin_lon:.7f}", flush=True)

    while True:
        now = time.monotonic()
        sim.tick(min(now - previous_tick, 0.2))
        previous_tick = now
        try:
            data, source = sock.recvfrom(4096)
        except BlockingIOError:
            data = None
            source = None
        if data is not None and source is not None:
            for command in parse_commands(data):
                if command.command == -MSG_PARAM_REQUEST_READ:
                    payload = sim.parameter_payload(command.param_name or "")
                    if payload is not None:
                        sock.sendto(encoder.frame(MSG_PARAM_VALUE, payload), source)
                    continue
                before = sim.phase
                accepted, result = sim.command(command)
                print(f"[vfc] command={command.command} accepted={accepted} result={result} "
                      f"source={source[0]}:{source[1]} sender={command.source_system}/{command.source_component} "
                      f"phase={before}->{sim.phase}", flush=True)
                ack = encoder.frame(MSG_COMMAND_ACK, struct.pack("<HB", command.command,
                    0 if accepted else MAV_RESULT_DENIED))
                sock.sendto(ack, source)

        boot_ms = int((now - boot) * 1000)
        messages = []
        if now >= next_heartbeat:
            next_heartbeat = now + 1.0
            messages.append(sim.telemetry_payloads(boot_ms)[:1])
        if now >= next_status:
            next_status = now + 2.0
            messages.append(sim.telemetry_payloads(boot_ms)[1:2])
            print(f"[vfc] state phase={sim.phase} armed={sim.armed} alt={sim.alt:.2f}m n={sim.north:.1f} e={sim.east:.1f}", flush=True)
        if now >= next_position:
            next_position = now + 0.2
            messages.append(sim.telemetry_payloads(boot_ms)[2:])
        for batch in messages:
            for msgid, payload in batch:
                packet = encoder.frame(msgid, payload)
                for destination in dest_addrs:
                    try:
                        sock.sendto(packet, destination)
                    except OSError as error:
                        print(f"[vfc] send {destination}: {error}", flush=True)
        time.sleep(0.01)


if __name__ == "__main__":
    main()
