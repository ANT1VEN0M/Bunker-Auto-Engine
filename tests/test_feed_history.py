import json
import tempfile
import unittest
from pathlib import Path

from engine import feed_history


class FeedHistoryTests(unittest.TestCase):
    def test_update_history_appends_and_keeps_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "feed_history.json"
            for index in range(4):
                result = feed_history.update_history(
                    path,
                    {"gold": index, "mix": index * 2},
                    generated_at=f"2026-12-18T00:0{index}:00+00:00",
                    max_entries=3,
                )
            self.assertEqual(result["schema_version"], 1)
            self.assertEqual(len(result["entries"]), 3)
            self.assertEqual(result["entries"][0]["counts"]["gold"], 1)
            self.assertEqual(result["entries"][-1]["counts"]["mix"], 6)

    def test_update_history_recovers_from_corrupt_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "feed_history.json"
            path.write_text("not-json", encoding="utf-8")
            result = feed_history.update_history(
                path,
                {"gold": 5},
                generated_at="2026-12-18T00:00:00+00:00",
            )
            self.assertEqual(len(result["entries"]), 1)
            self.assertEqual(result["entries"][0]["counts"], {"gold": 5})
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), result)


if __name__ == "__main__":
    unittest.main()
