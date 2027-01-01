import tempfile
import unittest
from pathlib import Path

from engine.previous_candidates import load_previous_candidates


class PreviousCandidatesTests(unittest.TestCase):
    def test_only_supported_critical_candidates_deduplicated(self):
        with tempfile.TemporaryDirectory() as tmp:
            sub = Path(tmp)
            (sub / "bs.txt").write_text("vless://one\nss://unsupported\n# comment\n")
            (sub / "tg.txt").write_text("vless://one\ntrojan://two\n")
            (sub / "mix.txt").write_text("vmess://not-critical\n")
            self.assertEqual(load_previous_candidates(sub), ["vless://one", "trojan://two"])

    def test_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(load_previous_candidates(Path(tmp)), [])
