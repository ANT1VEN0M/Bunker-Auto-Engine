import unittest
from unittest.mock import patch

from engine.scraper import fetch_nested_subscriptions


class NestedTelegramFetchTests(unittest.TestCase):
    def test_duplicate_urls_are_fetched_once_and_results_are_retained(self):
        def fake_fetch(url):
            return [f"node://{url.rsplit('/', 1)[-1]}"]

        with patch("engine.scraper.fetch_single_source", side_effect=fake_fetch) as mocked:
            result = fetch_nested_subscriptions([
                "https://feed.example/a",
                "https://feed.example/b",
                "https://feed.example/a",
            ])

        self.assertEqual(mocked.call_count, 2)
        self.assertEqual(result, ["node://a", "node://b"])

    def test_bad_nested_feed_does_not_discard_other_results(self):
        def fake_fetch(url):
            if url.endswith("/broken"):
                raise TimeoutError("temporary failure")
            return ["node://good"]

        with patch("engine.scraper.fetch_single_source", side_effect=fake_fetch):
            result = fetch_nested_subscriptions([
                "https://feed.example/broken",
                "https://feed.example/good",
            ])

        self.assertEqual(result, ["node://good"])

    def test_empty_and_non_http_values_are_ignored(self):
        with patch("engine.scraper.fetch_single_source") as mocked:
            result = fetch_nested_subscriptions(["", "vless://inline", "  "])
        self.assertEqual(result, [])
        mocked.assert_not_called()


if __name__ == "__main__":
    unittest.main()
