"""A departure tells the remaining members whether the socket went silent.

A daemon whose address changes goes quiet on its old socket: the server's
pings to it time out, and the device comes back on a new socket under a new
sid, sometimes only after the old one's departure was announced. A member
holding a durable session to it must not take that departure for a killed
daemon (owner decision 1): the departure says "why": "silent", and the
member awaits the device's new presence. A socket that closed (a client that
left, a killed process) says nothing more, as before.

Run:  python -m unittest backend.tests.test_departure_why
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import signaling  # noqa: E402

C1 = "c" * 64


def _make():
    from flask import Flask
    from flask_socketio import SocketIO

    app = Flask(__name__)
    sio = SocketIO(app, async_mode="threading")
    reg = signaling._MemRegistry()
    signaling.register(sio, reg)
    return app, sio, reg


class DepartureWhy(unittest.TestCase):
    def test_only_a_ping_timeout_is_silent(self):
        self.assertEqual(signaling.departure_why("ping timeout"), "silent")
        for closed in ("client disconnect", "transport close", "transport error", "server disconnect", None):
            self.assertIsNone(signaling.departure_why(closed), closed)

    def test_a_closed_socket_departs_without_a_why(self):
        app, sio, reg = _make()
        a = sio.test_client(app)
        b = sio.test_client(app)
        a.emit("sync", {"room": "ra", "name": "laptop", "uid": "ua", "channels": [C1]}, callback=True)
        b.emit("sync", {"room": "rb", "name": "ipad", "uid": "ub", "channels": [C1]}, callback=True)
        a.get_received()
        b.disconnect()
        left = [ev["args"][0] for ev in a.get_received() if ev["name"] == "known-peer-left"]
        self.assertTrue(left, "the partner was not told the closed socket left")
        self.assertNotIn("why", left[0], "a closed socket was called silent")


    def test_a_session_superseded_by_its_own_reconnect_departs_as_replaced(self):
        # A daemon whose address changed reconnects under a new sid with its
        # session token; the server supersedes the old sid. Its departure is
        # the device coming back, never a killed daemon's: "why": "replaced".
        app, sio, reg = _make()
        watcher = sio.test_client(app)
        old = sio.test_client(app)
        watcher.emit("sync", {"room": "rw", "name": "m1", "uid": "uw", "channels": [C1]}, callback=True)
        ack = old.emit("sync", {"v": 1, "room": "ro", "name": "m2", "uid": "uo", "gen": "g1", "channels": [C1]}, callback=True)
        watcher.get_received()
        new = sio.test_client(app)
        new.emit("sync", {"v": 1, "room": "ro", "name": "m2", "uid": "uo", "gen": "g2", "token": ack["token"], "channels": [C1]}, callback=True)
        left = [ev["args"][0] for ev in watcher.get_received() if ev["name"] == "known-peer-left"]
        self.assertTrue(left, "the watcher was not told the old sid left")
        self.assertEqual(left[0].get("why"), "replaced", "a superseded session departed as a closed socket")


if __name__ == "__main__":
    unittest.main()
