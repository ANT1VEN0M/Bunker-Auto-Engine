import socket
import unittest
from unittest.mock import patch

from engine.socket_utils import tcp_connect


class FakeSocket:
    def __init__(self, error=None):
        self.error = error
        self.closed = False
        self.timeout = None
        self.address = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.closed = True
        return False

    def settimeout(self, value):
        self.timeout = value

    def connect(self, address):
        self.address = address
        if self.error:
            raise self.error


class PrecheckSocketCleanupTests(unittest.TestCase):
    def test_socket_is_closed_after_successful_connect(self):
        fake = FakeSocket()
        with patch("engine.socket_utils.socket.socket", return_value=fake):
            tcp_connect("203.0.113.10", 443, 0.7)

        self.assertTrue(fake.closed)
        self.assertEqual(fake.timeout, 0.7)
        self.assertEqual(fake.address, ("203.0.113.10", 443))

    def test_socket_is_closed_when_connect_times_out(self):
        fake = FakeSocket(error=socket.timeout("timed out"))
        with patch("engine.socket_utils.socket.socket", return_value=fake):
            with self.assertRaises(socket.timeout):
                tcp_connect("203.0.113.10", 443, 0.7)

        self.assertTrue(fake.closed)


if __name__ == "__main__":
    unittest.main()
