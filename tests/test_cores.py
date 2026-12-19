import io
import os
import shutil
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from engine import cores


class CoreAssetTests(unittest.TestCase):
    def test_assets_follow_cpu_architecture(self):
        self.assertIn("Xray-linux-64.zip", cores.xray_url("x86_64"))
        self.assertIn("Xray-linux-arm64-v8a.zip", cores.xray_url("aarch64"))
        self.assertIn("sing-box-1.11.4-linux-amd64.tar.gz", cores.singbox_url("x86_64"))
        self.assertIn("sing-box-1.11.4-linux-arm64.tar.gz", cores.singbox_url("aarch64"))
        self.assertIn("sing-box-1.11.4-linux-armv7.tar.gz", cores.singbox_url("armv7l"))

    def test_termux_uses_android_singbox_assets(self):
        self.assertIn(
            "sing-box-1.11.4-android-arm64.tar.gz",
            cores.singbox_asset("aarch64", termux=True),
        )
        self.assertIn(
            "sing-box-1.11.4-android-armv7.tar.gz",
            cores.singbox_asset("armv7l", termux=True),
        )
        self.assertIn(
            "sing-box-1.11.4-android-amd64.tar.gz",
            cores.singbox_asset("x86_64", termux=True),
        )
        self.assertIn(
            "sing-box-1.11.4-linux-arm64.tar.gz",
            cores.singbox_asset("aarch64", termux=False),
        )

    def test_termux_environment_detection(self):
        with patch.dict(os.environ, {"TERMUX_VERSION": "0.118.0"}, clear=False):
            self.assertTrue(cores._is_termux())
        with patch.dict(os.environ, {"TERMUX_VERSION": "", "PREFIX": "/data/data/com.termux/files/usr"}, clear=False):
            self.assertTrue(cores._is_termux())
        with patch.dict(os.environ, {"TERMUX_VERSION": "", "PREFIX": "/usr"}, clear=False):
            self.assertFalse(cores._is_termux())

    def test_unknown_architecture_is_rejected(self):
        with self.assertRaises(ValueError):
            cores.xray_url("mips-unknown")
        with self.assertRaises(ValueError):
            cores.singbox_url("mips-unknown")

    def test_core_dir_override_and_tmpdir_fallback(self):
        with patch.dict(os.environ, {"BUNKER_CORE_DIR": "/custom/cores"}):
            self.assertEqual(cores._default_core_dir(), "/custom/cores")
        with patch.dict(os.environ, {"BUNKER_CORE_DIR": ""}):
            with patch.object(cores.tempfile, "gettempdir", return_value="/data/tmp"):
                self.assertEqual(cores._default_core_dir(), "/data/tmp")

    def test_url_overrides_are_supported(self):
        with patch.dict(os.environ, {"BUNKER_XRAY_URL": "https://mirror.example/xray.zip"}):
            self.assertEqual(cores.xray_url("aarch64"), "https://mirror.example/xray.zip")
        with patch.dict(os.environ, {"BUNKER_SINGBOX_URL": "https://mirror.example/sb.tar.gz"}):
            self.assertEqual(cores.singbox_url("aarch64"), "https://mirror.example/sb.tar.gz")


class CoreInstallTests(unittest.TestCase):
    def test_ensure_xray_installs_from_zip_without_external_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "xray.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("xray", "#!/bin/sh\nexit 0\n")
            destination = root / "bin" / "xray"

            def fake_download(url, dest):
                shutil.copyfile(archive, dest)

            with patch.object(cores, "XRAY_BIN", str(destination)), \
                 patch.object(cores, "_download", side_effect=fake_download):
                self.assertTrue(cores.ensure_xray())

            self.assertTrue(destination.is_file())
            self.assertTrue(os.access(destination, os.X_OK))

    def test_ensure_xray_reuses_existing_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            existing = root / "system-xray"
            existing.write_text("#!/bin/sh\nexit 0\n")
            existing.chmod(0o755)
            destination = root / "bin" / "xray"
            with patch.object(cores, "XRAY_BIN", str(destination)), \
                 patch.object(cores, "_find_existing", return_value=str(existing)), \
                 patch.object(cores, "_download", side_effect=AssertionError("no download expected")):
                self.assertTrue(cores.ensure_xray())
            self.assertTrue(destination.is_file())
            self.assertTrue(os.access(destination, os.X_OK))

    def test_ensure_singbox_reuses_existing_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            existing = root / "system-sing-box"
            existing.write_text("#!/bin/sh\nexit 0\n")
            existing.chmod(0o755)
            destination = root / "bin" / "sing-box"
            with patch.object(cores, "SINGBOX_BIN", str(destination)), \
                 patch.object(cores, "_find_existing", return_value=str(existing)), \
                 patch.object(cores, "_download", side_effect=AssertionError("no download expected")):
                self.assertTrue(cores.ensure_singbox())
            self.assertTrue(destination.is_file())
            self.assertTrue(os.access(destination, os.X_OK))

    def test_ensure_singbox_installs_from_tar_without_external_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "sing-box.tar.gz"
            payload = b"#!/bin/sh\nexit 0\n"
            with tarfile.open(archive, "w:gz") as tf:
                info = tarfile.TarInfo("sing-box-1.11.4-linux-amd64/sing-box")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            destination = root / "bin" / "sing-box"

            def fake_download(url, dest):
                shutil.copyfile(archive, dest)

            with patch.object(cores, "SINGBOX_BIN", str(destination)), \
                 patch.object(cores, "_download", side_effect=fake_download):
                self.assertTrue(cores.ensure_singbox())

            self.assertTrue(destination.is_file())
            self.assertTrue(os.access(destination, os.X_OK))


if __name__ == "__main__":
    unittest.main()
