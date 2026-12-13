import json
import os
import tempfile
import unittest

from engine.pipeline_metrics import PipelineMetrics
from engine.source_monitor import build_source_record


class PipelineMetricsTests(unittest.TestCase):
    def test_report_contains_stage_totals_and_no_private_identifiers(self):
        metrics = PipelineMetrics()
        metrics.stage("source_fetch_total", 2.5, 14)
        metrics.observe("dns_resolution", 0.02)
        metrics.observe("dns_resolution", 0.08, failed=True)
        metrics.observe("tcp_connect", 0.12)

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pipeline_timings.json")
            metrics.write(path, "success", 3.0)
            with open(path, encoding="utf-8") as handle:
                report = json.load(handle)

        self.assertEqual(report["status"], "success")
        self.assertEqual(report["stages"]["source_fetch_total"]["count"], 14)
        self.assertEqual(report["stages"]["dns_resolution"]["count"], 2)
        self.assertEqual(report["stages"]["dns_resolution"]["failures"], 1)
        self.assertAlmostEqual(report["stages"]["dns_resolution"]["total_seconds"], 0.1)
        self.assertNotIn("feed.example", str(report))
        self.assertNotIn("SECRET", str(report))
        self.assertNotIn("TOPSECRET", str(report))


class SourceTimingTests(unittest.TestCase):
    def test_source_record_includes_elapsed_seconds_without_url(self):
        record = build_source_record(
            "https://feed.example/private/TOKEN?key=SECRET",
            "ok",
            3,
            elapsed_seconds=1.23456,
        )
        self.assertEqual(record["elapsed_seconds"], 1.2346)
        self.assertNotIn("TOKEN", str(record))
        self.assertNotIn("SECRET", str(record))


if __name__ == "__main__":
    unittest.main()
