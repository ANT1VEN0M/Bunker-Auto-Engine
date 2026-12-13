import unittest

from engine.fetch_utils import source_fetch_order


class SourceFetchOrderTests(unittest.TestCase):
    def test_public_static_hosts_use_standard_client_first(self):
        urls = [
            "https://raw.githubusercontent.com/user/repo/main/sub.txt",
            "https://gist.githubusercontent.com/user/id/raw/sub.txt",
            "https://cdn.jsdelivr.net/gh/user/repo@main/sub.txt",
            "https://fastly.jsdelivr.net/gh/user/repo@main/sub.txt",
            "https://github.com/user/repo/raw/main/sub.txt",
        ]
        for url in urls:
            with self.subTest(url=url):
                self.assertEqual(source_fetch_order(url), ("standard", "happ"))

    def test_unknown_and_gated_hosts_keep_happ_first(self):
        urls = [
            "https://panel.example/sub/secret",
            "https://api.example.net/subscription",
            "https://www.googleapis.com/drive/v3/files/id?alt=media",
        ]
        for url in urls:
            with self.subTest(url=url):
                self.assertEqual(source_fetch_order(url), ("happ", "standard"))

    def test_malformed_url_falls_back_to_original_order(self):
        self.assertEqual(source_fetch_order("not a url"), ("happ", "standard"))


if __name__ == "__main__":
    unittest.main()
