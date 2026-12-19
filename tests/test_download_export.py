import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from engine.download_export import _is_android_like, detect_download_dir, export_subscriptions


class DownloadExportTests(unittest.TestCase):
    def test_export_copies_feeds_and_protocols(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub = root / "sub"
            (sub / "protocols").mkdir(parents=True)
            (sub / "gold.txt").write_text("vless://example\n", encoding="utf-8")
            (sub / "gold_b64.txt").write_text("dmxlc3M6Ly9leGFtcGxlCg==\n", encoding="utf-8")
            (sub / "protocols" / "hy2.txt").write_text("hy2://example\n", encoding="utf-8")
            dest = root / "Download"
            result = export_subscriptions(sub, dest)
            self.assertEqual(result, dest)
            self.assertEqual((dest / "gold.txt").read_text(encoding="utf-8"), "vless://example\n")
            self.assertTrue((dest / "gold_b64.txt").is_file())
            self.assertEqual(
                (dest / "protocols" / "hy2.txt").read_text(encoding="utf-8"),
                "hy2://example\n",
            )

    def test_detect_download_dir_uses_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "custom_dl"
            with patch.dict("os.environ", {"BUNKER_DOWNLOAD_DIR": str(target)}, clear=True):
                self.assertEqual(detect_download_dir(), target.resolve())

    def test_detect_download_dir_skips_regular_linux(self):
        with patch("engine.download_export._is_android_like", return_value=False), \
             patch.dict("os.environ", {}, clear=True):
            self.assertIsNone(detect_download_dir())

    def test_android_like_detection(self):
        self.assertTrue(_is_android_like({"TERMUX_VERSION": "0.118"}))
        self.assertTrue(_is_android_like({"PROOT_TMP_DIR": "/tmp"}))
        self.assertFalse(_is_android_like({}))


if __name__ == "__main__":
    unittest.main()
