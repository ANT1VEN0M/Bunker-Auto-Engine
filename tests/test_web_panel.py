import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch
from pathlib import Path

from engine import web_panel


class WebPanelDataTests(unittest.TestCase):
    def make_fixture(self, root: Path) -> tuple[Path, Path]:
        sub = root / "sub"
        (sub / "protocols").mkdir(parents=True)
        (sub / "gold.txt").write_text("vless://one\n", encoding="utf-8")
        (sub / "protocols" / "vless.txt").write_text("vless://two\n", encoding="utf-8")
        (sub / "feed_manifest.json").write_text(
            json.dumps(
                {
                    "generated_at": "2026-01-01T00:00:00+00:00",
                    "total": 12,
                    "feeds": {"gold": {"count": 5}, "mix": {"count": 7}},
                }
            ),
            encoding="utf-8",
        )
        (sub / "pipeline_timings.json").write_text(
            json.dumps(
                {
                    "generated_at": "2026-01-01T00:00:00+00:00",
                    "status": "success",
                    "total_seconds": 10.5,
                    "stages": {
                        "parsing": {"count": 20, "total_seconds": 2.0, "max_seconds": 2.0, "failures": 0},
                        "precheck_wall": {"count": 5, "total_seconds": 7.0, "max_seconds": 7.0, "failures": 0},
                    },
                }
            ),
            encoding="utf-8",
        )
        (sub / "quality_report.json").write_text(
            json.dumps({"generated_at": "2026-01-01T00:00:00+00:00", "verified_node_count": 42}),
            encoding="utf-8",
        )
        (sub / "source_health.json").write_text(
            json.dumps(
                {
                    "generated_at": "2026-01-01T00:00:00+00:00",
                    "summary": {"total": 10, "ok": 6, "empty": 3, "error": 1},
                }
            ),
            encoding="utf-8",
        )
        (sub / "feed_history.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "entries": [
                        {
                            "generated_at": "2026-01-01T00:00:00+00:00",
                            "counts": {"gold": 5, "mix": 7},
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        return sub, root

    def test_list_sub_files_is_sorted_and_relative(self):
        with tempfile.TemporaryDirectory() as tmp:
            sub, _ = self.make_fixture(Path(tmp))
            files = web_panel.list_sub_files(sub)
            paths = [item["path"] for item in files]
            self.assertEqual(paths, sorted(paths))
            self.assertIn("protocols/vless.txt", paths)
            self.assertIn("gold.txt", paths)

    def test_resolve_under_rejects_path_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            sub, root = self.make_fixture(Path(tmp))
            (root / "README.md").write_text("secret", encoding="utf-8")
            self.assertIsNotNone(web_panel.resolve_under(sub, "gold.txt"))
            self.assertIsNotNone(web_panel.resolve_under(sub, "protocols/vless.txt"))
            self.assertIsNone(web_panel.resolve_under(sub, "../README.md"))
            self.assertIsNone(web_panel.resolve_under(sub, "/etc/passwd"))
            self.assertIsNone(web_panel.resolve_under(sub, "missing.txt"))

    def test_build_overview_reads_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub, _ = self.make_fixture(root)
            overview = web_panel.build_overview(root, sub)
            self.assertEqual(overview["manifest"]["total"], 12)
            self.assertEqual(
                overview["manifest"]["feeds"],
                [{"name": "gold", "count": 5}, {"name": "mix", "count": 7}],
            )
            self.assertEqual(overview["quality"]["verified_node_count"], 42)
            self.assertEqual(overview["source_health"]["summary"]["ok"], 6)
            self.assertEqual(overview["timings"]["stages"][0]["name"], "precheck_wall")
            self.assertEqual(overview["history"]["entries"][-1]["total"], 12)
            self.assertIn("dependencies", overview)
            self.assertIn("xray", overview["cores"])


class TaskManagerTests(unittest.TestCase):
    def wait_for_status(self, manager, statuses, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            snapshot = manager.snapshot()
            if snapshot["status"] in statuses:
                return snapshot
            time.sleep(0.02)
        self.fail(f"Task did not reach {statuses}; last={manager.snapshot()}")

    def test_runs_command_and_streams_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            command = [
                sys.executable,
                "-u",
                "-c",
                "print('hello from task'); print('done')",
            ]
            manager = web_panel.TaskManager(Path(tmp), Path(tmp) / ".runtime", {"pipeline": command})
            ok, _ = manager.start("pipeline")
            self.assertTrue(ok)
            snapshot = self.wait_for_status(manager, {"success"})
            self.assertEqual(snapshot["returncode"], 0)
            texts = [entry["text"] for entry in snapshot["logs"]]
            self.assertTrue(any("hello from task" in line for line in texts))
            self.assertTrue(any("done" in line for line in texts))

    def test_tracks_pipeline_progress_in_snapshot(self):
        lines = [
            "=== STARTING BUNKER AUTO-ENGINE PIPELINE ===",
            "Stage timing: scrape completed in 1.00s (50 raw configs).",
            "Parsing 50 raw configs...",
            "Successfully parsed 40 valid configs in 0.20s.",
            "Deduplicated down to 30 unique host:port servers in 0.10s.",
            "Selected 20 balanced nodes for health check.",
            "Selection breakdown: RU=2 Hy2=4 VLESS-Reality=6 Trojan=4 VLESS-TLS=4 VMess=0 Other=0",
            "Starting health & ping check for 20 nodes (workers=4, timeout=2.0s)...",
            "Precheck progress: checked 10 / 20 (alive 6, tcp 5, udp 1)",
            "Precheck completed: 5 TCP endpoints reachable; 1 UDP candidates queued for deep verification (not counted as alive); Russian WL Hostings: 1.",
            "Sorted 6 alive nodes by Russian bypass priority for deep verification.",
            "Starting DEEP verification on 6 nodes (Hy2: 1, Other: 5)...",
            "Testing 5 VLESS/Trojan/VMess nodes with Xray-core...",
            "Deep check progress: verified 2 working nodes so far (checked 5 / 5)...",
            "DEEP VERIFICATION COMPLETE: 2 nodes passed the configured HTTP 204 proxy test.",
            "Generating subscription files from 2 deeply verified nodes...",
            "Stage timing: subscription generation completed in 0.30s.",
            "=== PIPELINE FINISHED SUCCESSFULLY in 2.50s ===",
        ]
        script = "; ".join(f"print({line!r}, flush=True)" for line in lines)
        with tempfile.TemporaryDirectory() as tmp:
            manager = web_panel.TaskManager(
                Path(tmp),
                Path(tmp) / ".runtime",
                {"pipeline": [sys.executable, "-u", "-c", script]},
            )
            self.assertTrue(manager.start("pipeline")[0])
            snapshot = self.wait_for_status(manager, {"success"})
            progress = snapshot["progress"]
            self.assertIsNotNone(progress)
            self.assertTrue(progress["finished"])
            self.assertEqual(progress["percent"], 100.0)
            self.assertEqual(progress["metrics"]["selected"], 20)
            self.assertEqual(progress["metrics"]["verified"], 2)
            self.assertEqual(progress["metrics"]["selection"]["Hy2"], 4)

    def test_reserves_task_slot_while_process_is_starting(self):
        with tempfile.TemporaryDirectory() as tmp:
            command = [sys.executable, "-u", "-c", "print('started')"]
            manager = web_panel.TaskManager(Path(tmp), Path(tmp) / ".runtime", {"pipeline": command})
            entered = threading.Event()
            release = threading.Event()
            original_popen = web_panel.subprocess.Popen

            def delayed_popen(*args, **kwargs):
                entered.set()
                if not release.wait(timeout=5):
                    raise RuntimeError("test timed out waiting to release Popen")
                return original_popen(*args, **kwargs)

            result = []
            with patch.object(web_panel.subprocess, "Popen", side_effect=delayed_popen):
                starter = threading.Thread(target=lambda: result.append(manager.start("pipeline")))
                starter.start()
                self.assertTrue(entered.wait(timeout=2))
                snapshot = manager.snapshot()
                self.assertTrue(snapshot["starting"])
                self.assertTrue(snapshot["running"])
                self.assertFalse(manager.start("pipeline")[0])
                release.set()
                starter.join(timeout=3)

            self.assertFalse(starter.is_alive())
            self.assertEqual(result, [(True, "started")])
            self.wait_for_status(manager, {"success"})

    def test_rejects_second_task_and_can_stop_running_task(self):
        with tempfile.TemporaryDirectory() as tmp:
            command = [sys.executable, "-u", "-c", "import time; print('sleeping'); time.sleep(30)"]
            manager = web_panel.TaskManager(Path(tmp), Path(tmp) / ".runtime", {"pipeline": command})
            self.assertTrue(manager.start("pipeline")[0])
            time.sleep(0.15)
            self.assertFalse(manager.start("pipeline")[0])
            self.assertTrue(manager.stop()[0])
            snapshot = self.wait_for_status(manager, {"stopped"}, timeout=8.0)
            self.assertEqual(snapshot["status"], "stopped")


class WebPanelHttpTests(unittest.TestCase):
    def start_server(self, root: Path, token=None):
        sub = root / "sub"
        sub.mkdir(parents=True)
        (sub / "gold.txt").write_text("vless://one\n", encoding="utf-8")
        web = root / "web"
        web.mkdir()
        (web / "index.html").write_text("<h1>panel</h1>", encoding="utf-8")
        manager = web_panel.TaskManager(
            root,
            root / ".runtime",
            {"pipeline": [sys.executable, "-u", "-c", "print('ok')"]},
        )
        server = web_panel.create_server(
            host="127.0.0.1",
            port=0,
            base_dir=root,
            sub_dir=sub,
            runtime_dir=root / ".runtime",
            token=token,
            manager=manager,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        return server

    def request(self, server, path, method="GET", headers=None):
        url = f"http://127.0.0.1:{server.server_address[1]}{path}"
        request = urllib.request.Request(url, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    def test_serves_panel_api_and_blocks_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            server = self.start_server(root)
            status, body = self.request(server, "/")
            self.assertEqual(status, 200)
            self.assertIn(b"panel", body)

            status, body = self.request(server, "/api/overview")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["files"][0]["path"], "gold.txt")

            status, body = self.request(server, "/files/gold.txt")
            self.assertEqual(status, 200)
            self.assertEqual(body, b"vless://one\n")

            status, _ = self.request(server, "/files/../README.md")
            self.assertEqual(status, 404)

            # POST without the custom protection header is rejected.
            status, _ = self.request(server, "/api/run", method="POST")
            self.assertEqual(status, 403)

            status, body = self.request(
                server, "/api/run", method="POST", headers={"X-Bunker-Panel": "1"}
            )
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(body)["ok"])

    def test_token_is_required_when_configured(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            server = self.start_server(root, token="secret-token")
            status, _ = self.request(server, "/api/overview")
            self.assertEqual(status, 401)
            status, _ = self.request(server, "/api/overview?token=wrong")
            self.assertEqual(status, 401)
            status, _ = self.request(server, "/api/overview?token=secret-token")
            self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
