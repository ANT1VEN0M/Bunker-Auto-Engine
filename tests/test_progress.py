import unittest

from engine.progress import PipelineProgress


def feed_all(progress, lines):
    for line in lines:
        progress.feed(line)
    return progress


class PipelineProgressTests(unittest.TestCase):
    def test_full_pipeline_progress_and_metrics(self):
        progress = feed_all(
            PipelineProgress(),
            [
                "2026-12-19 10:00:00,000 [INFO] === STARTING BUNKER AUTO-ENGINE PIPELINE ===",
                "2026-12-19 10:00:01,000 [INFO] Stage timing: scrape completed in 1.00s (100 raw configs).",
                "2026-12-19 10:00:01,000 [INFO] Parsing 100 raw configs...",
                "2026-12-19 10:00:02,000 [INFO] Successfully parsed 90 valid configs in 1.00s.",
                "2026-12-19 10:00:02,000 [INFO] Deduplicated down to 80 unique host:port servers in 0.10s.",
                "2026-12-19 10:00:02,000 [INFO] Selected 70 balanced nodes for health check.",
                "2026-12-19 10:00:02,000 [INFO] Selection breakdown: RU=5 Hy2=10 VLESS-Reality=20 Trojan=10 VLESS-TLS=10 VMess=10 SS=5 Other=0",
                "2026-12-19 10:00:02,000 [INFO] Starting health & ping check for 70 nodes (workers=160, timeout=2.0s)...",
                "2026-12-19 10:00:03,000 [INFO] Precheck progress: checked 35 / 70 (alive 20, tcp 18, udp 2)",
                "2026-12-19 10:00:04,000 [INFO] Precheck progress: checked 70 / 70 (alive 30, tcp 27, udp 3)",
                "2026-12-19 10:00:04,000 [INFO] Precheck completed: 27 TCP endpoints reachable; 3 UDP candidates queued for deep verification (not counted as alive); Russian WL Hostings: 4.",
                "2026-12-19 10:00:04,000 [INFO] Sorted 30 alive nodes by Russian bypass priority for deep verification.",
                "2026-12-19 10:00:04,000 [INFO] Starting DEEP verification on 30 nodes (Hy2: 3, Other: 27)...",
                "2026-12-19 10:00:05,000 [INFO] Testing 3 Hysteria 2 nodes with sing-box...",
                "2026-12-19 10:00:06,000 [INFO] Hy2 check progress: checked 3 / 3, active 2",
                "2026-12-19 10:00:06,000 [INFO] Hysteria 2 verification complete: 2 active nodes!",
                "2026-12-19 10:00:06,000 [INFO] Testing 27 VLESS/Trojan/VMess nodes with Xray-core...",
                "2026-12-19 10:00:07,000 [INFO] Deep check progress: verified 5 working nodes so far (checked 20 / 27)...",
                "2026-12-19 10:00:08,000 [INFO] DEEP VERIFICATION COMPLETE: 8 nodes passed the configured HTTP 204 proxy test.",
                "2026-12-19 10:00:08,000 [INFO] Generating subscription files from 8 deeply verified nodes...",
                "2026-12-19 10:00:09,000 [INFO] Stage timing: subscription generation completed in 1.00s.",
                "2026-12-19 10:00:09,000 [INFO] === PIPELINE FINISHED SUCCESSFULLY in 9.00s ===",
            ],
        )
        data = progress.to_dict()
        self.assertTrue(data["finished"])
        self.assertFalse(data["active"])
        self.assertEqual(data["percent"], 100.0)
        self.assertEqual(data["total_seconds"], 9.0)
        self.assertTrue(all(step["status"] == "done" for step in data["steps"]))
        metrics = data["metrics"]
        self.assertEqual(metrics["raw_configs"], 100)
        self.assertEqual(metrics["parsed"], 90)
        self.assertEqual(metrics["unique"], 80)
        self.assertEqual(metrics["selected"], 70)
        self.assertEqual(metrics["precheck_tcp"], 27)
        self.assertEqual(metrics["precheck_udp"], 3)
        self.assertEqual(metrics["precheck_wl"], 4)
        self.assertEqual(metrics["alive"], 30)
        self.assertEqual(metrics["hy2_verified"], 2)
        self.assertEqual(metrics["deep_verified"], 8)
        self.assertEqual(metrics["verified"], 8)
        self.assertEqual(
            metrics["selection"],
            {
                "RU": 5,
                "Hy2": 10,
                "Reality": 20,
                "Trojan": 10,
                "TLS": 10,
                "VMess": 10,
                "SS": 5,
                "Other": 0,
            },
        )

    def test_live_percent_grows_during_precheck(self):
        progress = feed_all(
            PipelineProgress(),
            [
                "=== STARTING BUNKER AUTO-ENGINE PIPELINE ===",
                "Stage timing: scrape completed in 1.00s (10 raw configs).",
                "Parsing 10 raw configs...",
                "Successfully parsed 10 valid configs in 0.10s.",
                "Deduplicated down to 10 unique host:port servers in 0.01s.",
                "Selected 10 balanced nodes for health check.",
                "Starting health & ping check for 10 nodes (workers=8, timeout=2.0s)...",
                "Precheck progress: checked 5 / 10 (alive 3, tcp 3, udp 0)",
            ],
        )
        data = progress.to_dict()
        self.assertTrue(data["active"])
        self.assertEqual(data["current"]["id"], "precheck")
        precheck = next(step for step in data["steps"] if step["id"] == "precheck")
        self.assertEqual(precheck["status"], "active")
        self.assertEqual(precheck["progress"], 0.5)
        self.assertGreater(data["percent"], 50.0)
        self.assertLess(data["percent"], 100.0)

    def test_abort_marks_failed_step(self):
        progress = feed_all(
            PipelineProgress(),
            [
                "=== STARTING BUNKER AUTO-ENGINE PIPELINE ===",
                "Stage timing: scrape completed in 1.00s (0 raw configs).",
                "No configs scraped! Aborting pipeline.",
            ],
        )
        data = progress.to_dict()
        self.assertTrue(data["failed"])
        self.assertFalse(data["active"])
        self.assertEqual(data["current"]["id"], "scrape")
        self.assertIn("конфиг", data["current"]["detail"])

    def test_reset_on_new_pipeline_run(self):
        progress = PipelineProgress()
        progress.feed("=== STARTING BUNKER AUTO-ENGINE PIPELINE ===")
        progress.fail("x")
        progress.feed("=== STARTING BUNKER AUTO-ENGINE PIPELINE ===")
        data = progress.to_dict()
        self.assertTrue(data["active"])
        self.assertFalse(data["failed"])
        self.assertEqual(data["steps"][0]["status"], "active")


if __name__ == "__main__":
    unittest.main()
