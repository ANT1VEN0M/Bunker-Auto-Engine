import unittest
from unittest.mock import patch

from engine.probe_utils import wait_for_local_listeners


class FakeProcess:
    def __init__(self, returncode=None):
        self.returncode = returncode

    def poll(self):
        return self.returncode


class FakeConnection:
    def __init__(self):
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.closed = True
        return False


class DeepCheckReadinessTests(unittest.TestCase):
    def test_waits_until_all_listeners_accept_connections(self):
        first = FakeConnection()
        second = FakeConnection()
        attempts = {"count": 0}

        def connect(address, timeout):
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise OSError("not ready yet")
            return first if address[1] == 11000 else second

        with patch("engine.probe_utils.socket.create_connection", side_effect=connect), \
             patch("engine.probe_utils.time.sleep"):
            ready = wait_for_local_listeners(
                [11000, 11001], FakeProcess(), timeout=1.0, poll_interval=0.01
            )

        self.assertTrue(ready)
        self.assertTrue(first.closed)
        self.assertTrue(second.closed)

    def test_returns_false_when_child_exits(self):
        with patch("engine.probe_utils.socket.create_connection") as connect:
            ready = wait_for_local_listeners(
                [11000], FakeProcess(returncode=1), timeout=1.0
            )

        self.assertFalse(ready)
        connect.assert_not_called()

    def test_empty_listener_list_is_not_ready(self):
        self.assertFalse(wait_for_local_listeners([], FakeProcess()))


if __name__ == "__main__":
    unittest.main()
