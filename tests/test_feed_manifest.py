import json
import tempfile
import unittest
from pathlib import Path

from engine import feed_manifest


class FeedManifestTests(unittest.TestCase):
    def test_build_manifest_sorts_feeds_and_counts_total(self):
        manifest = feed_manifest.build_manifest(
            {"mix": 7, "gold": 3, "protocols/vless": 2},
            generated_at="2026-12-18T00:00:00+00:00",
        )
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["generated_at"], "2026-12-18T00:00:00+00:00")
        self.assertEqual(manifest["total"], 12)
        self.assertEqual(list(manifest["feeds"]), ["gold", "mix", "protocols/vless"])
        self.assertEqual(manifest["feeds"]["gold"], {"count": 3})

    def test_build_manifest_generates_utc_timestamp(self):
        manifest = feed_manifest.build_manifest({"gold": 1})
        self.assertTrue(manifest["generated_at"].endswith("+00:00"))

    def test_write_manifest_creates_parent_and_valid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "feed_manifest.json"
            result = feed_manifest.write_manifest(
                path,
                {"gold": 2, "mix": 4},
                generated_at="2026-12-18T00:00:00+00:00",
            )
            stored = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(stored, result)
        self.assertEqual(stored["total"], 6)


if __name__ == "__main__":
    unittest.main()
