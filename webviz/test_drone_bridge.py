"""Command regressions: use a fake MAVLink transport, never send flight commands."""
import math
import struct
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import drone_bridge


class Commands(unittest.TestCase):
    def setUp(self):
        constants = SimpleNamespace(MAV_CMD_NAV_TAKEOFF=22, MAV_CMD_DO_REPOSITION=192,
                                    MAV_CMD_DO_SET_MODE=176, MAV_MODE_FLAG_CUSTOM_MODE_ENABLED=1,
                                    MAV_FRAME_GLOBAL_INT=5)
        self.patch = patch.object(drone_bridge, "mavutil", SimpleNamespace(mavlink=constants))
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.bridge = drone_bridge.DroneBridge("fake", lambda event: None)
        self.calls = []

        def send(*args):
            self.calls.append(args)
            self.bridge._on_msg(SimpleNamespace(get_type=lambda: "COMMAND_ACK",
                                                command=args[3] if len(args) == 13 else args[2], result=0))
        self.bridge.mav = SimpleNamespace(target_system=1, target_component=1,
                                         mav=SimpleNamespace(command_long_send=send, command_int_send=send))
        self.bridge.have_global_position = True
        self.bridge.state.update(armed=True, alt=32.25, rel_alt=0, t=time.time())
        values = (12, 3, 4, 10, 3, 1.5, 3, 1.5, 4, 3, .8)
        for name, value in zip(drone_bridge.LIMIT_PARAMS, values):
            self.bridge._on_msg(SimpleNamespace(get_type=lambda: "PARAM_VALUE",
                                                param_id=name, param_value=value))

    def test_takeoff_uses_home_amsl_and_current_coordinates(self):
        self.assertTrue(self.bridge.takeoff(2.5)["accepted"])
        args = self.calls[-1]
        self.assertEqual(args[-1], 34.75)
        self.assertTrue(math.isnan(args[-2]) and math.isnan(args[-3]))

    def test_reposition_precision_mode_flag_and_altitude(self):
        self.bridge.state.update(alt=34.75, rel_alt=2.5)
        self.assertTrue(self.bridge.goto(45.4671234, -73.7578123, 3)["accepted"])
        args = self.calls[-1]
        self.assertEqual(args[2:4], (5, 192))
        self.assertEqual(args[7], 1)
        self.assertEqual(args[-3:], (454671234, -737578123, 35.25))

    def test_disarmed_takeoff_and_ground_navigation_do_not_send(self):
        self.bridge.state["armed"] = False
        self.assertFalse(self.bridge.takeoff()["sent"])
        self.assertFalse(self.bridge.goto(45, -73)["sent"])
        self.assertEqual(self.calls, [])

    def test_invalid_height_is_rejected(self):
        for altitude in (float("nan"), -1, 31):
            with self.assertRaises(ValueError):
                self.bridge.takeoff(altitude)

    def test_rejected_ack_is_not_success(self):
        def reject(*args):
            self.bridge._on_msg(SimpleNamespace(get_type=lambda: "COMMAND_ACK", command=22, result=2))
        self.bridge.mav.mav.command_long_send = reject
        response = self.bridge.takeoff()
        self.assertTrue(response["sent"])
        self.assertFalse(response["accepted"])
        self.assertIn("拒绝", response["error"])

    def test_pilot_moves_relative_to_heading(self):
        self.bridge.state.update(lat=45, lon=-73, yaw=math.pi / 2, alt=35.25, rel_alt=3)
        with patch.object(self.bridge, "goto", return_value={"accepted": True}) as goto:
            self.bridge.pilot("forward", 2)
            lat, lon, alt, speed, yaw = goto.call_args.args
            self.assertAlmostEqual(lat, 45)
            distance = self.bridge._lookahead(2, 3, 4, 10)
            self.assertAlmostEqual(lon, -73 + distance / (111320 * math.cos(math.pi / 4)))
            self.assertEqual((alt, speed), (3, 2))
            self.bridge.pilot("strafe_left", 2)
            self.assertGreater(goto.call_args.args[0], 45)
            self.bridge.pilot("backward", 2)
            self.assertLess(goto.call_args.args[1], -73)

    def test_pilot_turn_and_hold_keep_position(self):
        self.bridge.state.update(lat=45, lon=-73, alt=35.25, rel_alt=3, yaw=0)
        with patch.object(self.bridge, "goto", return_value={"accepted": True}) as goto:
            self.bridge.pilot("turn_left")
            self.assertEqual(goto.call_args.args[:3], (45, -73, 3))
            self.assertAlmostEqual(goto.call_args.args[4], -math.radians(18))
            self.bridge.pilot("turn_right")
            self.assertAlmostEqual(goto.call_args.args[4], math.radians(18))
            self.bridge.pilot("hold")
            self.assertEqual(goto.call_args.args[:3], (45, -73, 3))

    def test_turn_and_hold_send_degrees_on_wire(self):
        self.bridge.state.update(lat=45, lon=-73, alt=35.25, rel_alt=3, yaw=math.pi / 2)
        self.assertTrue(self.bridge.pilot("turn_left")["accepted"])
        self.assertAlmostEqual(self.calls[-1][9], 72.0)
        self.assertTrue(self.bridge.pilot("turn_right")["accepted"])
        self.assertAlmostEqual(self.calls[-1][9], 108.0)
        self.assertTrue(self.bridge.pilot("hold")["accepted"])
        self.assertAlmostEqual(self.calls[-1][9], 90.0)

    def test_pilot_altitude_limits_and_speed_validation(self):
        with patch.object(self.bridge, "goto", return_value={"accepted": True}) as goto:
            self.bridge.state["rel_alt"] = 0.7
            self.bridge.pilot("down", 4)
            self.assertEqual(goto.call_args.args[2], 0.6)
            self.bridge.state["rel_alt"] = 29.8
            self.bridge.pilot("up", 4)
            self.assertEqual(goto.call_args.args[2], 30)
        for speed in (float("nan"), float("inf"), 0):
            with self.assertRaises(ValueError):
                self.bridge.pilot("forward", speed)

    def test_speed_uses_live_limit_and_has_room_to_accelerate(self):
        self.bridge.state.update(lat=45, lon=-73, rel_alt=3)
        with patch.object(self.bridge, "goto", return_value={"accepted": True}) as goto:
            result = self.bridge.pilot("forward", 50)
            self.assertEqual(goto.call_args.args[3], 12)
            self.assertEqual(result["speed"], 12)
            self.assertGreater(result["lookahead"], 12 * 2 + 12**2 / (2 * 3))
            self.bridge.flight_params["MPC_XY_VEL_MAX"] = 8
            self.assertEqual(self.bridge.pilot("forward", 12)["speed"], 8)

    def test_no_stale_limits_but_hold_still_brakes(self):
        self.bridge.state.update(lat=45, lon=-73, rel_alt=3)
        self.bridge.param_times["MPC_XY_VEL_MAX"] = time.monotonic() - 40
        with self.assertRaises(ValueError):
            self.bridge.pilot("forward", 12)
        self.assertTrue(self.bridge.pilot("hold")["accepted"])
        self.assertEqual(self.calls[-1][6], -1)

    def test_goto_speed_validation_and_clamping(self):
        self.bridge.state["rel_alt"] = 3
        with self.assertRaises(ValueError):
            self.bridge.goto(45, -73, speed=float("nan"))
        self.assertTrue(self.bridge.goto(45, -73, speed=50)["accepted"])
        self.assertEqual(self.calls[-1][6], 12)

    def test_invalid_parameter_cannot_raise_limit(self):
        self.bridge._on_msg(SimpleNamespace(get_type=lambda: "PARAM_VALUE",
                                            param_id=b"MPC_XY_VEL_MAX\x00", param_value=float("nan")))
        self.assertEqual(self.bridge.speed_limits()["horizontal"], 12)

    def test_missing_button_refresh_expires_to_hold(self):
        self.bridge.state.update(lat=45, lon=-73, rel_alt=3)
        with patch.object(self.bridge, "goto", return_value={"accepted": True}) as goto:
            self.bridge.pilot("forward", 12)
            self.assertGreater(self.bridge.pilot_deadline, time.monotonic())
            self.bridge.pilot_deadline = time.monotonic() - .1
            self.bridge._expire_pilot()
            self.assertEqual(goto.call_args.args[:4], (45, -73, 3, -1))
            self.assertEqual(self.bridge.pilot_deadline, 0)

    def test_sih_physical_limit_is_not_a_real_aircraft_rating(self):
        for name, value in zip(drone_bridge.SITL_PARAMS, (10040, 0, 1, 1, 45)):
            self.bridge._on_msg(SimpleNamespace(get_type=lambda: "PARAM_VALUE", param_id=name, param_value=value))
        self.assertAlmostEqual(self.bridge.speed_limits()["model_hold_speed"], 9.80665)
        self.bridge.flight_params["SYS_AUTOSTART"] = 4001
        self.assertNotIn("model_hold_speed", self.bridge.speed_limits())

    def test_px4_integer_parameter_is_bytewise_encoded(self):
        self.bridge._on_msg(SimpleNamespace(get_type=lambda: "PARAM_VALUE", param_id="SYS_AUTOSTART",
                                            param_type=6, param_value=struct.unpack("<f", struct.pack("<i", 10040))[0]))
        self.assertEqual(self.bridge.flight_params["SYS_AUTOSTART"], 10040)


if __name__ == "__main__":
    unittest.main()
