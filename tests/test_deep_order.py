import unittest

from engine.deep_order import fair_xray_order, telegram_candidate


class DeepOrderTests(unittest.TestCase):
    def test_telegram_eligible_after_whitelist_before_general_candidates(self):
        general = {"proto": "trojan"}
        tg = {"proto": "vless", "country": "DE", "port": 443, "is_reality": True}
        wl = {"proto": "vless", "is_wl_hosting": True}
        self.assertEqual(fair_xray_order([general, tg, wl]), [wl, tg, general])
        self.assertTrue(telegram_candidate(tg))
        self.assertFalse(telegram_candidate(dict(tg, port=8443)))
        self.assertFalse(telegram_candidate(dict(tg, country="US")))
        self.assertFalse(telegram_candidate(dict(tg, is_reality=False)))

    def test_whitelist_first_then_protocols_interleaved_without_loss(self):
        nodes = [dict(proto="vless", number=i) for i in range(100)]
        nodes += [dict(proto="trojan"), dict(proto="vmess")]
        wl = dict(proto="vless", is_wl_hosting=True)
        ru = dict(proto="trojan", is_ru_verified=True)
        nodes += [wl, ru]
        result = fair_xray_order(nodes)
        self.assertEqual(result[:2], [ru, wl])
        self.assertEqual([n["proto"] for n in result[2:5]], ["vless", "trojan", "vmess"])
        self.assertEqual(sorted(map(id, nodes)), sorted(map(id, result)))

    def test_empty(self):
        self.assertEqual(fair_xray_order([]), [])

    def test_distinct_endpoints_precede_alternate_credentials(self):
        first = dict(proto="vmess", host="example.org", port=443, variant=1)
        alternate = dict(first, variant=2)
        other = dict(proto="vmess", host="other.example.org", port=443)
        result = fair_xray_order([first, alternate, other])
        self.assertEqual(result, [first, other, alternate])

    def test_previous_critical_alternate_keeps_priority(self):
        first = dict(proto="vless", host="example.org", port=443)
        previous = dict(first, previous_critical_candidate=True)
        self.assertEqual(fair_xray_order([first, previous]), [previous, first])

    def test_telegram_priority_is_bounded_to_preserve_protocol_fairness(self):
        telegram = [dict(proto="vless", country="DE", port=443, is_reality=True) for _ in range(300)]
        trojan = dict(proto="trojan")
        result = fair_xray_order(telegram + [trojan])
        self.assertLess(result.index(trojan), 163)
        self.assertEqual(len(result), 301)

    def test_large_whitelist_does_not_starve_telegram_or_other_protocols(self):
        wl = [dict(proto="vless", is_wl_hosting=True) for _ in range(3000)]
        tg = dict(proto="vless", country="DE", port=443, is_reality=True)
        trojan = dict(proto="trojan")
        previous = dict(proto="vless", previous_critical_candidate=True)
        nodes = wl + [tg, trojan, previous]
        result = fair_xray_order(nodes)
        self.assertIs(result[0], previous)
        self.assertEqual(result.index(tg), 161)
        self.assertLess(result.index(trojan), 165)
        self.assertEqual(sorted(map(id, nodes)), sorted(map(id, result)))
