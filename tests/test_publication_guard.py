import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from engine import publication_guard


class PublicationGuardTests(unittest.TestCase):
    def test_strict_mode_blocks_even_small_feeds_and_single_node_loss(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sub").mkdir()
            baseline = root / "baseline.json"
            baseline.write_text(json.dumps(dict.fromkeys(publication_guard.CORE_FEEDS, 2)))
            for name in publication_guard.CORE_FEEDS:
                (root / "sub" / name).write_text("vless://one\nvless://two\n")
            with patch.object(publication_guard, "ROOT", root):
                self.assertEqual(publication_guard.validate(baseline, no_regression=True), (True, []))
                (root / "sub" / "tg.txt").write_text("vless://one\n")
                ok, problems = publication_guard.validate(baseline, no_regression=True)
                self.assertFalse(ok)
                self.assertEqual(len(problems), 1)
                self.assertIn("tg.txt", problems[0])

    def test_snapshot_counts_only_proxy_uris(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sub").mkdir()
            (root / "sub" / "gold.txt").write_text(
                "vless://one\n# comment\nvmess://two\n\n", encoding="utf-8"
            )
            with patch.object(publication_guard, "ROOT", root):
                output = root / "baseline.json"
                result = publication_guard.snapshot(output)
            self.assertEqual(result["gold.txt"], 2)
            self.assertEqual(json.loads(output.read_text())["gold.txt"], 2)

    def test_count_configs_ignores_shadowsocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "feed.txt"
            path.write_text(
                "vless://one\nss://legacy\nSS://upper\nhy2://fast\n",
                encoding="utf-8",
            )
            self.assertEqual(publication_guard.count_configs(path), 2)

    def test_count_configs_handles_missing_and_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing.txt"
            self.assertEqual(publication_guard.count_configs(path), 0)
            path.write_text("", encoding="utf-8")
            self.assertEqual(publication_guard.count_configs(path), 0)

    def test_blocks_catastrophic_drop_and_allows_small_variation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sub").mkdir()
            baseline = {name: 0 for name in publication_guard.CORE_FEEDS}
            baseline["gold.txt"] = 20
            baseline_path = root / "baseline.json"
            baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
            (root / "sub" / "gold.txt").write_text(
                "vless://one\nvmess://two\n", encoding="utf-8"
            )
            with patch.object(publication_guard, "ROOT", root):
                ok, problems = publication_guard.validate(baseline_path)
            self.assertFalse(ok)
            self.assertTrue(any("gold.txt" in item for item in problems))

            (root / "sub" / "gold.txt").write_text(
                "".join(f"vless://node-{i}\n" for i in range(10)), encoding="utf-8"
            )
            with patch.object(publication_guard, "ROOT", root):
                ok, problems = publication_guard.validate(baseline_path)
            self.assertTrue(ok)
            self.assertEqual(problems, [])


    def test_discord_feed_is_protected_from_catastrophic_drop(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sub").mkdir()
            baseline = {name: 0 for name in publication_guard.CORE_FEEDS}
            baseline["discord.txt"] = 12
            baseline_path = root / "baseline.json"
            baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
            (root / "sub" / "discord.txt").write_text(
                "vless://one\n", encoding="utf-8"
            )
            with patch.object(publication_guard, "ROOT", root):
                ok, problems = publication_guard.validate(baseline_path)
            self.assertFalse(ok)
            self.assertTrue(any("discord.txt" in item for item in problems))


if __name__ == "__main__":
    unittest.main()
