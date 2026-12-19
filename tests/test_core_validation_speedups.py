import io
import logging
import os
import shutil
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.modules.setdefault("maxminddb", MagicMock())

from engine import cores, xray_checker


def _make_singbox_tar(path: Path, script: str) -> None:
    payload = script.encode("utf-8")
    with tarfile.open(path, "w:gz") as tf:
        info = tarfile.TarInfo("sing-box-1.11.4-linux-amd64/sing-box")
        info.size = len(payload)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(payload))


class CoreBinaryValidationTests(unittest.TestCase):
    def test_binary_works_rejects_failing_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "sing-box"
            bad.write_text("#!/bin/sh\necho broken >&2\nexit 1\n")
            bad.chmod(0o755)
            ok, reason = cores.binary_works(str(bad))
        self.assertFalse(ok)
        self.assertIn("exit code 1", reason)

    def test_ensure_singbox_falls_back_to_working_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_archive = root / "android.tar.gz"
            good_archive = root / "linux.tar.gz"
            _make_singbox_tar(bad_archive, "#!/bin/sh\nexit 1\n")
            _make_singbox_tar(good_archive, "#!/bin/sh\nexit 0\n")
            destination = root / "bin" / "sing-box"
            urls = [
                "https://example/sing-box-1.11.4-android-arm64.tar.gz",
                "https://example/sing-box-1.11.4-linux-arm64.tar.gz",
            ]

            def fake_download(url, dest):
                source = bad_archive if "android" in url else good_archive
                shutil.copyfile(source, dest)

            with patch.object(cores, "SINGBOX_BIN", str(destination)), \
                 patch.object(cores, "_find_existing", return_value=None), \
                 patch.object(cores, "_singbox_candidate_urls", return_value=urls), \
                 patch.object(cores, "_download", side_effect=fake_download):
                self.assertTrue(cores.ensure_singbox())

            ok, _ = cores.binary_works(str(destination))
            self.assertTrue(ok)

    def test_ensure_singbox_replaces_non_runnable_existing_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good_archive = root / "linux.tar.gz"
            _make_singbox_tar(good_archive, "#!/bin/sh\nexit 0\n")
            destination = root / "bin" / "sing-box"
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text("#!/bin/sh\nexit 1\n")
            destination.chmod(0o755)
            urls = ["https://example/sing-box-1.11.4-linux-arm64.tar.gz"]

            def fake_download(url, dest):
                shutil.copyfile(good_archive, dest)

            with patch.object(cores, "SINGBOX_BIN", str(destination)), \
                 patch.object(cores, "_find_existing", return_value=None), \
                 patch.object(cores, "_singbox_candidate_urls", return_value=urls), \
                 patch.object(cores, "_download", side_effect=fake_download):
                self.assertTrue(cores.ensure_singbox())

            ok, _ = cores.binary_works(str(destination))
            self.assertTrue(ok)


class SingboxStartupDiagnosticsTests(unittest.TestCase):
    def test_failed_start_logs_stderr_and_does_not_retry_recursively(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "sing-box"
            counter = Path(tmp) / "runs.txt"
            script.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "version" ]; then exit 0; fi\n'
                'if [ "$1" = "check" ]; then exit 0; fi\n'
                f'echo run >> "{counter}"\n'
                'echo "fatal: bind failed" >&2\n'
                "exit 1\n"
            )
            script.chmod(0o755)
            batch = [
                {"proto": "hy2", "raw": "hy2://pwd@example.com:443?sni=example.com"}
                for _ in range(3)
            ]
            with patch.object(xray_checker, "SINGBOX_BIN", str(script)), \
                 patch.object(xray_checker, "ensure_singbox", return_value=True):
                with self.assertLogs(level="WARNING") as logs:
                    result = xray_checker.test_singbox_batch(batch, base_port=12500)

            self.assertEqual(result, [])
            self.assertEqual(len(counter.read_text().splitlines()), 1)
            self.assertTrue(any("fatal: bind failed" in line for line in logs.output))


class DeepCheckConcurrencyTests(unittest.TestCase):
    def test_hy2_batches_run_concurrently_with_unique_port_ranges(self):
        nodes = [
            {"proto": "hy2", "raw": f"hy2://pwd@host{i}.example:443"}
            for i in range(10)
        ]
        calls = []
        lock = threading.Lock()

        def fake_batch(batch, base_port=None):
            with lock:
                calls.append((len(batch), base_port))
            time.sleep(0.01)
            return []

        with patch.dict(os.environ, {"BUNKER_DEEP_CONCURRENCY": "2"}), \
             patch.object(xray_checker, "ensure_singbox", return_value=True), \
             patch.object(xray_checker, "ensure_xray") as ensure_xray, \
             patch.object(xray_checker, "test_singbox_batch", side_effect=fake_batch):
            result = xray_checker.deep_check_nodes(nodes, batch_size=2, max_verified=350)

        self.assertEqual(result, [])
        self.assertEqual(len(calls), 5)
        ensure_xray.assert_not_called()
        ports = [port for _, port in calls]
        self.assertEqual(len(set(ports)), len(ports))
        self.assertTrue(all(12000 <= port < 62000 for port in ports))

    def test_hy2_max_verified_stops_early(self):
        nodes = [
            {"proto": "hy2", "raw": f"hy2://pwd@host{i}.example:443"}
            for i in range(6)
        ]
        calls = []

        def fake_batch(batch, base_port=None):
            calls.append(batch)
            return [dict(batch[0], deep_verified=True)]

        with patch.dict(
            os.environ,
            {"BUNKER_DEEP_CONCURRENCY": "1", "BUNKER_MAX_HY2_VERIFIED": "1"},
        ), \
             patch.object(xray_checker, "ensure_singbox", return_value=True), \
             patch.object(xray_checker, "ensure_xray"), \
             patch.object(xray_checker, "test_singbox_batch", side_effect=fake_batch):
            result = xray_checker.deep_check_nodes(nodes, batch_size=2, max_verified=350)

        self.assertEqual(len(result), 1)
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
