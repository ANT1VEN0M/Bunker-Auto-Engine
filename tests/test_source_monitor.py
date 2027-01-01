import unittest

from engine.source_monitor import build_source_record, build_source_report, classify_failure_category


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

    def test_attempt_diagnostics_are_safe_and_bounded(self):
        record = build_source_record(
            "https://feed.example/private/TOKEN?key=SECRET",
            "ok",
            5,
            attempts=[
                {"stage": "happ", "status": "error", "error_type": "TimeoutError"},
                {"stage": "standard", "status": "ok", "configs": 5},
            ],
        )
        self.assertEqual(record["attempts"][0]["stage"], "happ")
        self.assertEqual(record["attempts"][0]["error_type"], "TimeoutError")
        self.assertEqual(record["attempts"][1]["configs"], 5)
        self.assertNotIn("TOKEN", str(record))
        self.assertNotIn("SECRET", str(record))

    def test_classifies_total_transport_failure_as_error(self):
        from engine.source_monitor import classify_source_status

        self.assertEqual(
            classify_source_status(0, [
                {"status": "error"},
                {"status": "error"},
            ]),
            "error",
        )
        self.assertEqual(
            classify_source_status(0, [
                {"status": "error"},
                {"status": "empty"},
            ]),
            "empty",
        )
        self.assertEqual(
            classify_source_status(3, [
                {"status": "error"},
                {"status": "ok"},
            ]),
            "ok",
        )

    def test_report_counts_statuses(self):
        report = build_source_report([
            {"source_id": "a", "host": "a.example", "status": "ok", "configs": 4},
            {"source_id": "b", "host": "b.example", "status": "empty", "configs": 0},
            {"source_id": "c", "host": "c.example", "status": "error", "configs": 0},
        ])
        self.assertEqual(report["summary"]["total"], 3)
        self.assertEqual(report["schema_version"], 7)
        self.assertEqual(report["summary"]["ok"], 1)
        self.assertEqual(report["summary"]["empty"], 1)
        self.assertEqual(report["summary"]["error"], 1)

    def test_report_groups_hosts_without_merging_distinct_sources(self):
        previous = build_source_report([
            {"source_id": "url-a", "host": "shared.example", "status": "error", "configs": 0},
        ])
        previous = build_source_report([
            {"source_id": "url-a", "host": "shared.example", "status": "error", "configs": 0},
        ], previous)
        report = build_source_report([
            {"source_id": "url-a", "host": "shared.example", "status": "error", "configs": 0, "failure_category": "http_404"},
            {"source_id": "url-b", "host": "shared.example", "status": "ok", "configs": 5, "failure_category": "healthy"},
            {"source_id": "url-c", "host": "other.example", "status": "empty", "configs": 0},
        ], previous)
        self.assertEqual(report["summary"]["unique_hosts"], 2)
        self.assertEqual(report["summary"]["hosts_with_repeated_errors"], 1)
        shared = next(item for item in report["hosts"] if item["host"] == "shared.example")
        self.assertEqual(shared["sources"], 2)
        self.assertEqual(shared["ok"], 1)
        self.assertEqual(shared["error"], 1)
        self.assertEqual(shared["failure_categories"], {"healthy": 1, "http_404": 1})
        self.assertIn("конкретные URL", shared["recommended_action"])
        self.assertEqual(len(report["sources"]), 3)
        self.assertEqual({item["source_id"] for item in report["sources"]}, {"url-a", "url-b", "url-c"})

    def test_empty_streak_and_last_success_survive_runs(self):
        previous = build_source_report([
            {"source_id": "feed-a", "host": "a.example", "status": "ok", "configs": 17},
        ])
        second = build_source_report([
            {"source_id": "feed-a", "host": "a.example", "status": "empty", "configs": 0},
        ], previous)
        item = second["sources"][0]
        self.assertEqual(item["consecutive_empty_runs"], 1)
        self.assertEqual(item["last_success_configs"], 17)
        third = build_source_report([
            {"source_id": "feed-a", "host": "a.example", "status": "empty", "configs": 0},
        ], second)
        item = third["sources"][0]
        self.assertEqual(item["consecutive_empty_runs"], 2)
        self.assertEqual(third["summary"]["repeated_empty"], 1)
        self.assertEqual(item["last_success_configs"], 17)

    def test_attention_flags_repeated_failures_without_disabling_sources(self):
        previous = build_source_report([
            {"source_id": "bad-error", "host": "error.example", "status": "error", "configs": 0},
            {"source_id": "bad-empty", "host": "empty.example", "status": "empty", "configs": 0},
        ])
        previous = build_source_report([
            {"source_id": "bad-error", "host": "error.example", "status": "error", "configs": 0},
            {"source_id": "bad-empty", "host": "empty.example", "status": "empty", "configs": 0},
        ], previous)
        report = build_source_report([
            {"source_id": "bad-error", "host": "error.example", "status": "error", "configs": 0, "failure_category": "http_404"},
            {"source_id": "bad-empty", "host": "empty.example", "status": "empty", "configs": 0, "failure_category": "no_usable_configs"},
            {"source_id": "good", "host": "good.example", "status": "ok", "configs": 9, "failure_category": "healthy"},
        ], previous)
        self.assertEqual(report["schema_version"], 7)
        self.assertEqual(report["summary"]["attention_sources"], 2)
        self.assertIn("конкретные URL", next(item for item in report["hosts"] if item["host"] == "error.example")["recommended_action"])
        self.assertEqual([item["status"] for item in report["attention"]], ["repeated_error", "repeated_empty"])
        self.assertEqual(report["attention"][0]["failure_category"], "http_404")
        self.assertEqual(report["attention"][1]["failure_category"], "no_usable_configs")
        self.assertTrue(all("не отключать автоматически" in item["recommendation"] or "не считать сетевой ошибкой" in item["recommendation"] for item in report["attention"]))
        self.assertEqual(len(report["sources"]), 3)


    def test_failure_categories_use_safe_http_and_exception_metadata(self):
        self.assertEqual(
            classify_failure_category("error", [
                {"status": "error", "error_type": "HTTPError", "error_code": 403},
                {"status": "error", "error_type": "HTTPError", "error_code": 403},
            ]),
            "http_403",
        )
        self.assertEqual(
            classify_failure_category("error", [
                {"status": "error", "error_type": "TimeoutError"},
            ]),
            "timeout",
        )
        self.assertEqual(
            classify_failure_category("error", [
                {"status": "error", "error_type": "ValueError", "failure_reason": "dns_resolution_failed"},
            ]),
            "dns_resolution_failed",
        )
        self.assertEqual(
            classify_failure_category("error", [
                {"status": "error", "error_type": "ValueError", "failure_reason": "non_public_ip"},
            ]),
            "blocked_non_public_address",
        )
        self.assertEqual(classify_failure_category("empty", []), "no_usable_configs")
        # A failed first method followed by an empty fallback is still a
        # concrete HTTP failure, not merely an empty subscription.
        self.assertEqual(
            classify_failure_category("empty", [
                {"status": "error", "error_type": "HTTPError", "error_code": 403},
                {"status": "empty"},
            ]),
            "http_403",
        )
        self.assertEqual(
            classify_failure_category("empty", [
                {"status": "error", "error_type": "TimeoutError"},
                {"status": "empty"},
            ]),
            "timeout",
        )
        record = build_source_record(
            "https://feed.example/private/TOKEN?key=SECRET",
            "error",
            attempts=[{"stage": "standard", "status": "error", "error_type": "HTTPError", "error_code": 429}],
        )
        self.assertEqual(record["failure_category"], "rate_limited")
        self.assertNotIn("TOKEN", str(record))
        self.assertNotIn("SECRET", str(record))

    def test_success_resets_failure_streak(self):
        previous = {
            "generated_at": "2026-01-01T00:00:00+00:00",
            "sources": [{
                "source_id": "feed-a", "status": "error",
                "consecutive_error_runs": 3, "runs_seen": 4,
                "last_success_configs": 8, "last_success_at": "2025-12-30T00:00:00+00:00",
            }],
        }
        report = build_source_report([
            {"source_id": "feed-a", "host": "a.example", "status": "ok", "configs": 11},
        ], previous)
        item = report["sources"][0]
        self.assertEqual(item["consecutive_error_runs"], 0)
        self.assertEqual(item["consecutive_empty_runs"], 0)
        self.assertEqual(item["last_success_configs"], 11)
        self.assertEqual(item["runs_seen"], 5)


if __name__ == "__main__":
    unittest.main()
