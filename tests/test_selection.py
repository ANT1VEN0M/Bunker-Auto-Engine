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


if __name__ == "__main__":
    unittest.main()
