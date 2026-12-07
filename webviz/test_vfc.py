import struct
import math
import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path

import vfc


def mavlink_v2(msgid, crc_extra, payload, source_system=255, source_component=190):
    header = bytes((len(payload), 0, 0, 1, source_system, source_component)) + struct.pack("<I", msgid)[:3]
    body = header + payload
    return b"\xfd" + body + struct.pack("<H", vfc.mavlink_crc(body, crc_extra))


class VirtualFlightControllerTests(unittest.TestCase):
    def test_tilt_uses_body_forward_right_at_different_headings(self):
        for yaw in (0., math.pi / 2, math.pi, -math.pi / 2):
            for forward, right in ((2., 0.), (-2., 0.), (0., 2.), (0., -2.)):
                with self.subTest(yaw=yaw, forward=forward, right=right):
                    sim = vfc.Sim(45., -73.)
                    sim.yaw = yaw
                    sim.vn = forward * math.cos(yaw) - right * math.sin(yaw)
                    sim.ve = forward * math.sin(yaw) + right * math.cos(yaw)
                    payload = dict(sim.telemetry_payloads(0))[vfc.MSG_ATTITUDE]
                    _, roll, pitch, actual_yaw, *_ = struct.unpack("<Iffffff", payload)
                    self.assertAlmostEqual(roll, right * .06, places=6)
                    self.assertAlmostEqual(pitch, -forward * .06, places=6)
                    self.assertAlmostEqual(actual_yaw, yaw, places=6)

    def test_command_long_reposition_is_standard_id_and_degrees(self):
        params = (2.0, 1.0, 0.0, 0.0, 45.468, -73.758, 32.5)
        payload = struct.pack("<7fHBBB", *params, vfc.CMD_DO_REPOSITION, 1, 1, 0)
        parsed = vfc.parse_commands(mavlink_v2(76, 152, payload))
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].command, 192)
        self.assertAlmostEqual(parsed[0].params[4], 45.468, places=5)
        self.assertAlmostEqual(parsed[0].params[5], -73.758, places=5)

    def test_command_int_reposition_decodes_scaled_coordinates_and_executes(self):
        lat, lon = 45.468, -73.757
        payload = struct.pack("<4fiifHBBB", 2., 1., 0., 0., round(lat * 1e7),
                              round(lon * 1e7), 32.5, 192, 1, 1,
                              vfc.MAV_FRAME_GLOBAL_INT)
        parsed = vfc.parse_commands(mavlink_v2(75, 158, payload))
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].command, 192)
        self.assertAlmostEqual(parsed[0].target_lat, lat, places=7)
        sim = vfc.Sim(45.467115, -73.757831)
        accepted, _ = sim.command(parsed[0])
        self.assertTrue(accepted)
        for _ in range(100):
            sim.tick(.05)
        self.assertGreater(sim.north, 0)
        self.assertGreater(sim.east, 0)
        self.assertAlmostEqual(sim.alt, 2.5, delta=.25)
        self.assertTrue(sim.armed)

    def test_bad_crc_and_wrong_target_are_not_commands(self):
        payload = struct.pack("<7fHBBB", *(0.,) * 7, 400, 1, 1, 0)
        bad = bytearray(mavlink_v2(76, 152, payload))
        bad[-1] ^= 0x80
        self.assertEqual(vfc.parse_commands(bytes(bad)), [])
        wrong = struct.pack("<7fHBBB", 1., 21196., 0., 0., 0., 0., 0., 400, 42, 1, 0)
        self.assertEqual(vfc.parse_commands(mavlink_v2(76, 152, wrong)), [])

    def test_command_int_rejects_incomplete_payload(self):
        truncated = struct.pack("<4fiifHB", 2., 1., 0., 0., 454680000, -737570000,
                                32.5, 192, 1)
        self.assertLess(len(truncated), 33)
        self.assertEqual(vfc.parse_commands(mavlink_v2(75, 158, truncated)), [])

    def test_parameter_request_support_and_legacy_id_is_home_not_reposition(self):
        sim = vfc.Sim(45.0, -73.0)
        self.assertIsNotNone(sim.parameter_payload("MPC_XY_VEL_MAX"))
        self.assertIsNone(sim.parameter_payload("UNKNOWN_PARAM"))
        home = vfc.Command(179, (0., 0., 0., 0., 46., -74., 50.),
                           46., -74., 50., vfc.MAV_FRAME_GLOBAL_INT, 255, 190)
        accepted, _ = sim.command(home)
        self.assertTrue(accepted)
        self.assertEqual(sim.phase, "ground")
        self.assertEqual(sim.home_lat, 46.)
        self.assertEqual(sim.home_lon, -74.)

    def test_arm_stays_armed_and_takeoff_uses_amsl(self):
        sim = vfc.Sim(45., -73., 30.)
        sim.command(vfc.Command(400, (1., 0., 0., 0., 0., 0., 0.),
                                None, None, None, None, 255, 190))
        for _ in range(100):
            sim.tick(.05)
        self.assertTrue(sim.armed)
        sim.command(vfc.Command(22, (0., 0., 0., 0., 0., 0., 32.5),
                                None, None, None, None, 255, 190))
        self.assertEqual(sim.target_alt, 2.5)

    def test_standard_truncated_parameter_request(self):
        payload = struct.pack("<hBB16s", -1, 1, 1, b"MPC_XY_VEL_MAX").rstrip(b"\0")
        commands = vfc.parse_commands(mavlink_v2(20, 214, payload))
        self.assertEqual(len(commands), 1)
        self.assertEqual(commands[0].param_name, "MPC_XY_VEL_MAX")

    def test_mode_rtl_and_land_execute_and_repeated_takeoff_does_not_cancel(self):
        sim = vfc.Sim(45., -73., 30.)
        sim.restore({"armed": True, "rel_alt": 10., "x": 20., "y": 5.})
        mode_rtl = vfc.Command(176, (1., 4., 5., 0., 0., 0., 0.),
                               None, None, None, None, 255, 190)
        self.assertTrue(sim.command(mode_rtl)[0])
        self.assertEqual(sim.phase, "rtl")
        takeoff = vfc.Command(22, (0., 0., 0., 0., 0., 0., 40.),
                              None, None, None, None, 255, 190)
        self.assertTrue(sim.command(takeoff)[0])
        self.assertEqual(sim.phase, "rtl")
        for _ in range(100):
            sim.tick(.05)
        self.assertLess(sim.north, 20.)
        mode_land = vfc.Command(176, (1., 4., 6., 0., 0., 0., 0.),
                                None, None, None, None, 255, 190)
        self.assertTrue(sim.command(mode_land)[0])
        self.assertEqual(sim.phase, "land")
        old_alt = sim.alt
        sim.tick(.1)
        self.assertLess(sim.alt, old_alt)

    def test_reposition_yaw_is_degrees_and_persists_on_hold(self):
        sim = vfc.Sim(45., -73., 30.)
        sim.restore({"armed": True, "rel_alt": 3., "yaw": 0.})
        command = vfc.Command(192, (-1., 1., 0., 90., 45., -73., 33.),
                               45., -73., 33., vfc.MAV_FRAME_GLOBAL_INT, 255, 190)
        self.assertTrue(sim.command(command)[0])
        for _ in range(100):
            sim.tick(.01)
        self.assertAlmostEqual(sim.yaw, math.pi / 2)
        self.assertEqual((sim.north, sim.east), (0., 0.))

    def test_udp_control_ack_and_takeoff_land_telemetry(self):
        telemetry = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        telemetry.bind(("127.0.0.1", 0))
        telemetry.settimeout(1.0)
        reservation = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        reservation.bind(("127.0.0.1", 0))
        command_port = reservation.getsockname()[1]
        reservation.close()
        command = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        command.settimeout(1.0)
        proc = subprocess.Popen([
            sys.executable, str(Path(__file__).with_name("vfc.py")),
            "--to", f"127.0.0.1:{telemetry.getsockname()[1]}",
            "--bind", f"127.0.0.1:{command_port}",
            "--origin-lat", "45.467115", "--origin-lon", "-73.757831",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def receive_message(wanted_id, timeout=4.0, from_socket=None):
            from_socket = from_socket or telemetry
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                from_socket.settimeout(max(0.01, deadline - time.monotonic()))
                data, _ = from_socket.recvfrom(2048)
                if len(data) < 12 or data[0] != 0xfd:
                    continue
                length = data[1]
                msgid = int.from_bytes(data[7:10], "little")
                payload = data[10:10 + length]
                if msgid == wanted_id:
                    self.assertEqual(vfc.mavlink_crc(data[1:10 + length], vfc.CRC_EXTRA[msgid]),
                                     int.from_bytes(data[10 + length:12 + length], "little"))
                    return payload
            self.fail(f"timed out waiting for MAVLink msg {wanted_id}")

        def send_command(command_id, p7=0.0):
            params = [0.0] * 7
            params[0] = 1.0 if command_id == vfc.CMD_ARM_DISARM else 0.0
            params[1] = 21196.0 if command_id == vfc.CMD_ARM_DISARM else 0.0
            params[6] = p7
            payload = struct.pack("<7fHBBB", *params, command_id, 1, 1, 0)
            command.sendto(mavlink_v2(76, 152, payload), proc_address)
            ack = receive_message(vfc.MSG_COMMAND_ACK, from_socket=command)
            self.assertEqual(struct.unpack_from("<H", ack)[0], command_id)
            self.assertEqual(ack[2], vfc.MAV_RESULT_ACCEPTED)

        proc_address = ("127.0.0.1", command_port)
        try:
            # Wait for VFC to bind before first telemetry packet.
            heartbeat = receive_message(0)
            self.assertEqual(len(heartbeat), 9)
            send_command(vfc.CMD_ARM_DISARM)
            send_command(vfc.CMD_NAV_TAKEOFF, 32.5)
            deadline = time.monotonic() + 5.0
            rel_alt = 0.0
            while time.monotonic() < deadline and rel_alt < 0.5:
                payload = receive_message(vfc.MSG_GLOBAL_POSITION_INT, timeout=1.0)
                rel_alt = struct.unpack_from("<i", payload, 16)[0] / 1000.0
            self.assertGreaterEqual(rel_alt, 0.5)
            send_command(vfc.CMD_NAV_LAND)
            deadline = time.monotonic() + 7.0
            while time.monotonic() < deadline and rel_alt > 0.2:
                payload = receive_message(vfc.MSG_GLOBAL_POSITION_INT, timeout=1.0)
                rel_alt = struct.unpack_from("<i", payload, 16)[0] / 1000.0
            self.assertLessEqual(rel_alt, 0.2)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            telemetry.close()
            command.close()


if __name__ == "__main__":
    unittest.main()
