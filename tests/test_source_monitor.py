import unittest

from engine.source_monitor import build_source_record, build_source_report


class SourceMonitorTests(unittest.TestCase):
    def test_record_does_not_expose_url_path_or_token(self):
        record = build_source_record(
            "https://feed.example/private/SECRET?token=TOPSECRET",
            "ok",
            12,
        )
        self.assertEqual(record["host"], "feed.example")
        self.assertEqual(record["configs"], 12)
        self.assertNotIn("SECRET", str(record))
        self.assertNotIn("TOPSECRET", str(record))
        self.assertEqual(len(record["source_id"]), 12)

    def test_report_counts_statuses(self):
        report = build_source_report([
            {"source_id": "a", "host": "a.example", "status": "ok", "configs": 4},
            {"source_id": "b", "host": "b.example", "status": "empty", "configs": 0},
            {"source_id": "c", "host": "c.example", "status": "error", "configs": 0},
        ])
        self.assertEqual(report["summary"], {"total": 3, "ok": 1, "empty": 1, "error": 1})


if __name__ == "__main__":
    unittest.main()
