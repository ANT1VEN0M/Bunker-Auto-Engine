import unittest

from engine.quality import build_quality_report, score_node


class QualityScoreTests(unittest.TestCase):
    def test_fast_ru_whitelist_node_scores_maximum(self):
        result = score_node({
            "ping_ms": 1,
            "is_ru_verified": True,
            "is_wl_hosting": True,
        })
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["latency_score"], 70)

    def test_slow_node_gets_no_latency_points(self):
        result = score_node({"ping_ms": 350})
        self.assertEqual(result["latency_score"], 0)
        self.assertEqual(result["score"], 0)

    def test_missing_ping_is_not_fabricated(self):
        result = score_node({})
        self.assertIsNone(result["ping_ms"])
        self.assertEqual(result["latency_score"], 0)

    def test_report_excludes_unverified_and_raw_credentials(self):
        report = build_quality_report([
            {
                "host": "edge.example",
                "port": 443,
                "proto": "vless",
                "country": "DE",
                "ping_ms": 45,
                "deep_verified": True,
                "raw": "vless://secret@example:443?security=tls",
            },
            {"host": "dead.example", "deep_verified": False},
        ])
        self.assertEqual(report["verified_node_count"], 1)
        self.assertEqual(len(report["nodes"]), 1)
        self.assertNotIn("raw", report["nodes"][0])
        self.assertNotIn("secret", str(report))


if __name__ == "__main__":
    unittest.main()
