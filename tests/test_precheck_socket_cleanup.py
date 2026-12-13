import socket
import unittest
from unittest.mock import patch

from engine import checker


class FakeSocket:
    def __init__(self, error=None):
        self.error = error
        self.closed = False
        self.timeout = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.closed = True
        return False

    def settimeout(self, value):
        self.timeout = value

    def connect(self, address):
        if self.error:
            raise self.error


class PrecheckSocketCleanupTests(unittest.TestCase):
    def _patch_metadata(self):
        return (
            patch.object(checker, "resolve_host_to_ip", return_value="203.0.113.10"),
            patch.object(checker, "get_country_code", return_value="US"),
            patch.object(checker, "get_asn_info", return_value=(64500, "Example ASN")),
            patch.object(checker, "is_russian_wl_hosting", return_value=(False, None)),
        )

    def test_socket_is_closed_after_successful_connect(self):
        fake = FakeSocket()
        patches = self._patch_metadata()
        with patches[0], patches[1], patches[2], patches[3], patch.object(
            checker.socket, "socket", return_value=fake
        ):
            result = checker.check_single_node(
                {"host": "node.example", "port": 443, "proto": "vless"},
                timeout=0.7,
            )

        self.assertIsNotNone(result)
        self.assertTrue(fake.closed)
        self.assertEqual(fake.timeout, 0.7)

    def test_socket_is_closed_when_connect_times_out(self):
        fake = FakeSocket(error=socket.timeout("timed out"))
        patches = self._patch_metadata()
        with patches[0], patches[1], patches[2], patches[3], patch.object(
            checker.socket, "socket", return_value=fake
        ):
            result = checker.check_single_node(
                {"host": "node.example", "port": 443, "proto": "vless"},
                timeout=0.7,
            )

        self.assertIsNone(result)
        self.assertTrue(fake.closed)


if __name__ == "__main__":
    unittest.main()
