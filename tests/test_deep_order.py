import unittest

from engine.deep_order import fair_xray_order


class DeepOrderTests(unittest.TestCase):
    def test_whitelist_first_then_protocols_interleaved_without_loss(self):
        nodes = [dict(proto="vless", number=i) for i in range(100)]
        nodes += [dict(proto="trojan"), dict(proto="vmess")]
        wl = dict(proto="vless", is_wl_hosting=True)
        ru = dict(proto="trojan", is_ru_verified=True)
        nodes += [wl, ru]
        result = fair_xray_order(nodes)
        self.assertEqual(result[:2], [wl, ru])
        self.assertEqual([n["proto"] for n in result[2:5]], ["vless", "trojan", "vmess"])
        self.assertEqual(sorted(map(id, nodes)), sorted(map(id, result)))

    def test_empty(self):
        self.assertEqual(fair_xray_order([]), [])
