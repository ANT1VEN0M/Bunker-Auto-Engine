import json
import tempfile
import unittest
from pathlib import Path

from engine.publication_guard import CORE_FEEDS
from engine.run_report import build_report


class RunReportTests(unittest.TestCase):
    def test_missing_or_invalid_baseline_still_allows_failure_diagnostics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = root / "missing.json"
            for contents in (None, "broken json", "[]", '{"bs.txt": "invalid"}'):
                if contents is not None:
                    baseline.write_text(contents)
                report = build_report(root, baseline, "skipped")
                self.assertFalse(report["baseline_available"])
                self.assertIsNone(report["feeds"]["bs.txt"]["delta"])

    def test_failed_run_and_missing_reports_are_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = root / "baseline.json"
            baseline.write_text(json.dumps(dict.fromkeys(CORE_FEEDS, 10)))
            (root / "bs.txt").write_text("vless://secret\n")
            (root / "quality_report.json").write_text(json.dumps({
                "verified_node_count": 1, "nodes": [{"raw": "secret"}]
            }))
            report = build_report(root, baseline, "failure")
            self.assertEqual(report["feeds"]["bs.txt"]["delta"], -9)
            self.assertEqual(report["pipeline_outcome"], "failure")
            self.assertFalse(report["reports"]["source_health"]["available"])
            self.assertNotIn("secret", json.dumps(report))
