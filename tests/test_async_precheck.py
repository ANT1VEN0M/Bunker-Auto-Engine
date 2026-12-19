import socket
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.modules.setdefault("maxminddb", MagicMock())

from engine.checker import check_all_nodes


class FakeMetrics:
    def __init__(self):
        self.observations = []

    def observe(self, name, elapsed, failed=False, count=1):
        self.observations.append((name, failed))


class AsyncPrecheckTests(unittest.TestCase):
    def test_async_precheck_finds_open_tcp_and_keeps_udp_candidate(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(8)
        open_port = server.getsockname()[1]
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()
        configs = [
            {"host": "127.0.0.1", "port": open_port, "proto": "vless", "raw": "vless://a@127.0.0.1:1"},
            {"host": "127.0.0.1", "port": closed_port, "proto": "vless", "raw": "vless://b@127.0.0.1:2"},
            {"host": "127.0.0.1", "port": 443, "proto": "hy2", "raw": "hy2://p@127.0.0.1:443"},
        ]
        metrics = FakeMetrics()
        try:
            with patch("engine.checker.get_country_code", return_value="RU"), \
                 patch("engine.checker.get_asn_info", return_value=(123, "Org")), \
                 patch("engine.checker.is_russian_wl_hosting", return_value=(False, None)):
                alive = check_all_nodes(
                    configs, max_workers=8, timeout=0.5, metrics=metrics, concurrency=8
                )
        finally:
            server.close()

        self.assertEqual(len(alive), 2)
        tcp = [n for n in alive if n.get("precheck") != "udp_unconfirmed"]
        udp = [n for n in alive if n.get("precheck") == "udp_unconfirmed"]
        self.assertEqual(len(tcp), 1)
        self.assertEqual(tcp[0]["port"], open_port)
        self.assertGreaterEqual(tcp[0]["ping_ms"], 1)
        self.assertEqual(tcp[0]["country"], "RU")
        self.assertEqual(len(udp), 1)
        self.assertEqual(udp[0]["ping_ms"], 9999)
        self.assertTrue(any(name == "dns_resolution" for name, _ in metrics.observations))
        self.assertTrue(any(name == "tcp_connect" and failed for name, failed in metrics.observations))


if __name__ == "__main__":
    unittest.main()
