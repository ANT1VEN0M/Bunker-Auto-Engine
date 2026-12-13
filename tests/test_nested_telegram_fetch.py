import unittest

from engine.fetch_utils import fetch_unique_http_urls


class NestedTelegramFetchTests(unittest.TestCase):
    def test_duplicate_urls_are_fetched_once_and_results_are_retained(self):
        calls = []

        def fake_fetch(url):
            calls.append(url)
            return [f"node://{url.rsplit('/', 1)[-1]}"]

        result = fetch_unique_http_urls([
            "https://feed.example/a",
            "https://feed.example/b",
            "https://feed.example/a",
        ], fake_fetch)

        self.assertCountEqual(calls, [
            "https://feed.example/a",
            "https://feed.example/b",
        ])
        self.assertEqual(result, ["node://a", "node://b"])

    def test_bad_nested_feed_does_not_discard_other_results(self):
        def fake_fetch(url):
            if url.endswith("/broken"):
                raise TimeoutError("temporary failure")
            return ["node://good"]

        result = fetch_unique_http_urls([
            "https://feed.example/broken",
            "https://feed.example/good",
        ], fake_fetch)

        self.assertEqual(result, ["node://good"])

    def test_empty_and_non_http_values_are_ignored(self):
        calls = []
        result = fetch_unique_http_urls(
            ["", "vless://inline", "  "],
            lambda url: calls.append(url) or ["unexpected"],
        )
        self.assertEqual(result, [])
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
