"""C2 goto frame regressions; sockets are replaced with an in-memory sink."""
import math
import sys
import struct
import unittest
from unittest.mock import patch

import c2link
import vfc


class FakeSocket:
    def __init__(self):
        self.packet = None
        self.destination = None

    def sendto(self, packet, destination):
        self.packet = packet
        self.destination = destination

    def close(self):
        pass


class C2GotoTests(unittest.TestCase):
    def test_goto_encodes_absolute_altitude_in_global_int_and_moves_vfc(self):
        fake = FakeSocket()
        lat = 45.0 + 5.0 / 111320.0
        lon = -73.0 + 5.0 / (111320.0 * math.cos(math.radians(45.0)))

        with patch.object(c2link.socket, "socket", return_value=fake):
            command, sent = c2link.send_action(
                "127.0.0.1", 14591, "goto", 3.0, lat, lon,
                home_alt=30.0, current_alt=2.5,
            )

        self.assertEqual(command, c2link.DO_REPOSITION)
        self.assertEqual(fake.destination, ("127.0.0.1", 14591))
        self.assertEqual(len(fake.packet), 45)  # 33-byte COMMAND_INT payload + MAVLink v2 overhead
        self.assertEqual(sent["frame"], c2link.GLOBAL_INT)
        self.assertEqual(sent["z"], 33.0)
        self.assertEqual(sent["alt_rel"], 3.0)

        parsed, = vfc.parse_commands(fake.packet)
        self.assertEqual(parsed.command, vfc.CMD_DO_REPOSITION)
        self.assertEqual(parsed.frame, vfc.MAV_FRAME_GLOBAL_INT)
        self.assertAlmostEqual(parsed.target_alt, 33.0)
        sim = vfc.Sim(45.0, -73.0, origin_alt=30.0)
        accepted, _ = sim.command(parsed)
        self.assertTrue(accepted)
        for _ in range(100):
            sim.tick(0.05)
        self.assertGreater(sim.north, 0.0)
        self.assertGreater(sim.east, 0.0)
        self.assertAlmostEqual(sim.alt, 3.0, delta=0.25)

    def test_takeoff_uses_nan_coordinates_for_current_position(self):
        fake = FakeSocket()
        with patch.object(c2link.socket, "socket", return_value=fake):
            command, sent = c2link.send_action(
                "127.0.0.1", 14591, "takeoff", 2.5, home_alt=32.4,
            )

        self.assertEqual(command, c2link.NAV_TAKEOFF)
        self.assertEqual(len(fake.packet), 45)
        values = struct.unpack("<7fHBBB", fake.packet[10:43])
        self.assertTrue(math.isnan(values[4]))
        self.assertTrue(math.isnan(values[5]))
        self.assertAlmostEqual(values[6], 34.9, places=4)
        self.assertNotIn("p5", sent)
        self.assertNotIn("p6", sent)
    def test_goto_requires_home_altitude(self):
        with patch.object(c2link.socket, "socket") as make_socket:
            with self.assertRaisesRegex(ValueError, "Home 海拔"):
                c2link.send_action(
                    "127.0.0.1", 14591, "goto", 3.0, 45.0, -73.0,
                    current_alt=2.5,
                )
        make_socket.assert_not_called()


if __name__ == "__main__":
    unittest.main()
