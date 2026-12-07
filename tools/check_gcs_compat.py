"""Decode the station's real UDP frames with both models and pymavlink.
Usage: python tools/check_gcs_compat.py --gcs-source <feat/gcs-station checkout>
No flight commands are sent: this uses an ephemeral loopback receiver.
"""
import argparse
import importlib.util
import math
from pathlib import Path
import socket
import sys


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


parser = argparse.ArgumentParser()
parser.add_argument("--gcs-source", type=Path, required=True)
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
c2 = load("station_c2", args.gcs_source / "webviz/c2link.py")
station = load("station_vfc", args.gcs_source / "webviz/vfc.py")
local = load("local_vfc", root / "webviz/vfc.py")
from pymavlink.dialects.v20 import common

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
    receiver.bind(("127.0.0.1", 0))
    receiver.settimeout(2)
    port = receiver.getsockname()[1]
    lat, lon = 30.5149601, 114.4009807
    c2.send_action("127.0.0.1", port, "goto", 3., lat, lon)
    packet, _ = receiver.recvfrom(2048)
    decoded = common.MAVLink(None).parse_char(packet)
    assert decoded.get_type() == "COMMAND_INT" and decoded.command == 192
    assert (decoded.x, decoded.y, decoded.frame) == (round(lat * 1e7), round(lon * 1e7), 6)
    local_model = local.Sim(30.514938, 114.400960, 32.5)
    station_model = station.Sim(30.514938, 114.400960, 32.5)
    assert local_model.command(local.parse_commands(packet)[0])[0]
    assert station_model.command(*station.parse_command_long(packet)[0])[0]
    assert local_model.target_alt == station_model.target_alt == 3.
    for _ in range(100):
        local_model.tick(.05)
        station_model.tick(.05)
    assert local_model.north > 0 and station_model.n > 0
    c2.send_action("127.0.0.1", port, "takeoff", 2.5, home_alt=32.5)
    packet, _ = receiver.recvfrom(2048)
    decoded = common.MAVLink(None).parse_char(packet)
    assert decoded.command == 22 and decoded.param7 == 35.
    assert local.parse_commands(packet)[0].params[6] == 35.
    assert station.parse_command_long(packet)[0][1][6] == 35.
    packet = c2.command_int_frame(192, lat, lon, 3., yaw=90.)
    assert local.parse_commands(packet)[0].params[3] == 90.
    print("PASS: real station UDP COMMAND_INT coordinates/frame, dual-model execution, AMSL takeoff and yaw degrees")
