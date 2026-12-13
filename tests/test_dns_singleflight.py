import concurrent.futures
import threading
import time
import unittest
from unittest.mock import MagicMock, patch
import sys

# The DNS resolver tests do not need the optional GeoIP database reader.
sys.modules.setdefault("maxminddb", MagicMock())
from engine import geo


class DnsSingleFlightTests(unittest.TestCase):
    def setUp(self):
        with geo._lock:
            geo._dns_cache.clear()
            geo._dns_inflight.clear()

    def tearDown(self):
        with geo._lock:
            geo._dns_cache.clear()
            geo._dns_inflight.clear()

    def test_concurrent_same_hostname_is_resolved_once(self):
        calls = []
        calls_lock = threading.Lock()

        def fake_gethostbyname(host):
            with calls_lock:
                calls.append(host)
            time.sleep(0.05)
            return "203.0.113.10"

        with patch.object(geo.socket, "gethostbyname", side_effect=fake_gethostbyname):
            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as executor:
                results = list(executor.map(geo.resolve_host_to_ip, ["shared.example"] * 24))

        self.assertEqual(results, ["203.0.113.10"] * 24)
        self.assertEqual(calls, ["shared.example"])

    def test_failed_dns_result_is_shared_with_waiters(self):
        calls = []

        def fake_gethostbyname(host):
            calls.append(host)
            time.sleep(0.03)
            raise OSError("DNS unavailable")

        with patch.object(geo.socket, "gethostbyname", side_effect=fake_gethostbyname):
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
                results = list(executor.map(geo.resolve_host_to_ip, ["missing.example"] * 16))

        self.assertEqual(results, [None] * 16)
        self.assertEqual(calls, ["missing.example"])


if __name__ == "__main__":
    unittest.main()
