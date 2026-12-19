import unittest

from engine.selection import DEFAULT_MAX_CANDIDATES, select_balanced_nodes


class SelectionTests(unittest.TestCase):
    def test_default_limit_is_100k(self):
        self.assertEqual(DEFAULT_MAX_CANDIDATES, 100000)

    def test_shadowsocks_is_never_selected(self):
        configs = [
            {"proto": "ss", "raw": "ss://x", "fingerprint": "ss1"},
            {"proto": "shadowsocks", "raw": "ss://y", "fingerprint": "ss2"},
            {"proto": "vless", "raw": "vless://a?security=reality", "fingerprint": "v1"},
            {"proto": "hy2", "raw": "hy2://b", "fingerprint": "h1"},
        ]
        selected = select_balanced_nodes(configs, max_total=100000)
        protos = {node["proto"] for node in selected}
        self.assertEqual(protos, {"vless", "hy2"})
        self.assertEqual(len(selected), 2)

    def test_checks_more_than_3500_candidates(self):
        configs = [
            {"proto": "vless", "raw": f"vless://node{i}?security=reality", "fingerprint": f"f{i}"}
            for i in range(4000)
        ]
        selected = select_balanced_nodes(configs, max_total=100000)
        self.assertEqual(len(selected), 4000)

    def test_keeps_more_than_600_hy2_candidates(self):
        configs = [
            {"proto": "hy2", "raw": f"hy2://node{i}", "fingerprint": f"h{i}"}
            for i in range(1500)
        ] + [
            {"proto": "vless", "raw": f"vless://node{i}?security=reality", "fingerprint": f"v{i}"}
            for i in range(5000)
        ]
        selected = select_balanced_nodes(configs, max_total=100000)
        hy2_count = sum(1 for node in selected if node["proto"] == "hy2")
        self.assertEqual(hy2_count, 1500)
        self.assertEqual(len(selected), 6500)

    def test_round_robin_shares_small_budget_between_protocols(self):
        configs = [
            {"proto": "hy2", "raw": f"hy2://node{i}", "fingerprint": f"h{i}"}
            for i in range(100)
        ] + [
            {"proto": "vless", "raw": f"vless://node{i}?security=reality", "fingerprint": f"v{i}"}
            for i in range(1000)
        ]
        selected = select_balanced_nodes(configs, max_total=100)
        hy2_count = sum(1 for node in selected if node["proto"] == "hy2")
        self.assertEqual(len(selected), 100)
        self.assertGreaterEqual(hy2_count, 45)

    def test_default_budget_caps_at_100k(self):
        configs = [
            {"proto": "vless", "raw": f"vless://node{i}?security=reality", "fingerprint": f"v{i}"}
            for i in range(100001)
        ]
        selected = select_balanced_nodes(configs)
        self.assertEqual(len(selected), 100000)


if __name__ == "__main__":
    unittest.main()
