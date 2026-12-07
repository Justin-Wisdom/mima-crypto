import json
import threading
import time
import unittest
from unittest.mock import patch
import server


class C2AltitudeReference(unittest.TestCase):
    def setUp(self):
        self.hub = server.Hub.__new__(server.Hub)
        self.hub.lock = threading.Lock()
        self.hub.position = None
        self.hub.recent = []
        self.hub.state = {}
        self.hub.subs = []
        self.handler = server.Handler.__new__(server.Handler)
        self.handler.hub = self.hub
        self.handler.c2_target = ("127.0.0.1", 14550)
        self.responses = []
        self.handler._send = lambda code, body, ctype: self.responses.append((code, json.loads(body)))

    def test_position_log_is_used_for_takeoff_reference(self):
        self.hub.broadcast({"kind": "telemetry", "raw": "[gcs] GLOBAL_POSITION_INT lat=30 lon=114 alt=35.0m rel=2.5m hdg=0"})
        with patch.object(server.c2link, "send_action", return_value=(22, {"p7": 35.0})) as send:
            self.handler._handle_c2({"action": "takeoff", "params": {"alt": 2.5}})
            self.assertEqual(send.call_args.kwargs["home_alt"], 32.5)
            self.assertEqual(self.responses[-1][0], 200)
            self.assertIsNone(self.responses[-1][1]["accepted"])

    def test_stale_or_invalid_height_never_sends(self):
        self.hub.position = {"alt": 35., "rel_alt": 2.5, "received": time.monotonic() - 6}
        with patch.object(server.c2link, "send_action") as send:
            self.handler._handle_c2({"action": "goto", "params": {"lat": 30, "lon": 114}})
            self.assertEqual(self.responses[-1][0], 400)
            send.assert_not_called()
            self.handler._handle_c2({"action": "takeoff", "params": {"alt": "invalid"}})
            self.assertEqual(self.responses[-1][0], 400)
            send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
