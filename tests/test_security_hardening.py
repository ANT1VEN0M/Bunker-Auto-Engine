import socket
import base64
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from engine import download_export, fetch_utils, geo, scraper, web_panel, xray_checker
from engine.selection import select_balanced_nodes
from engine.sub_files import is_public_sub_path


class WebPanelHardeningTests(unittest.TestCase):
    def test_empty_host_is_not_loopback(self):
        self.assertFalse(web_panel._is_loopback_host(""))
        self.assertFalse(web_panel._is_loopback_host("   "))
        self.assertFalse(web_panel._is_loopback_host("0.0.0.0"))
        self.assertFalse(web_panel._is_loopback_host("example.com"))
        self.assertTrue(web_panel._is_loopback_host("127.0.0.1"))
        self.assertTrue(web_panel._is_loopback_host("::1"))
        self.assertTrue(web_panel._is_loopback_host("localhost"))

    def test_log_redacts_token_query(self):
        message = 'GET /api/overview?token=supersecret&x=1 HTTP/1.1'
        redacted = web_panel._TOKEN_QUERY_RE.sub(r"\1***", message)
        self.assertNotIn("supersecret", redacted)
        self.assertIn("token=***", redacted)

    def test_allowlist_hides_internal_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub = root / "sub"
            (sub / "protocols").mkdir(parents=True)
            (sub / "gold.txt").write_text("vless://one\n", encoding="utf-8")
            (sub / "protocols" / "vless.txt").write_text("vless://two\n", encoding="utf-8")
            (sub / "source_health.json").write_text("{}", encoding="utf-8")
            (sub / "quality_report.json").write_text("{}", encoding="utf-8")
            (sub / "feed_manifest.json").write_text("{}", encoding="utf-8")
            (sub / "pipeline_timings.json").write_text("{}", encoding="utf-8")
            (sub / "feed_history.json").write_text("{}", encoding="utf-8")
            (sub / "private.txt").write_text("secret", encoding="utf-8")

            paths = [item["path"] for item in web_panel.list_sub_files(sub)]
            self.assertEqual(paths, ["gold.txt", "protocols/vless.txt"])
            self.assertIsNotNone(web_panel.resolve_under(sub, "gold.txt"))
            self.assertIsNotNone(web_panel.resolve_under(sub, "protocols/vless.txt"))
            for hidden in (
                "source_health.json",
                "quality_report.json",
                "feed_manifest.json",
                "pipeline_timings.json",
                "feed_history.json",
                "private.txt",
            ):
                self.assertIsNone(web_panel.resolve_under(sub, hidden), hidden)
            self.assertIsNone(web_panel.resolve_under(sub, "protocols/../gold.txt"))

    def test_build_overview_tolerates_bad_numeric_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub = root / "sub"
            sub.mkdir()
            (sub / "feed_manifest.json").write_text(
                json.dumps({
                    "total": "not-a-number",
                    "feeds": {"gold": {"count": "oops"}, "mix": {"count": 3}},
                }),
                encoding="utf-8",
            )
            (sub / "pipeline_timings.json").write_text(
                json.dumps({
                    "stages": {
                        "parsing": {
                            "total_seconds": "bad",
                            "max_seconds": None,
                            "failures": "bad",
                        }
                    }
                }),
                encoding="utf-8",
            )
            (sub / "quality_report.json").write_text(
                json.dumps({"verified_node_count": "bad"}),
                encoding="utf-8",
            )
            overview = web_panel.build_overview(root, sub)
            self.assertEqual(overview["manifest"]["total"], 0)
            self.assertEqual(
                overview["manifest"]["feeds"],
                [{"name": "gold", "count": 0}, {"name": "mix", "count": 3}],
            )
            self.assertEqual(overview["timings"]["stages"][0]["total_seconds"], 0.0)
            self.assertEqual(overview["quality"]["verified_node_count"], 0)


class SubAllowlistTests(unittest.TestCase):
    def test_allowlist_rules(self):
        self.assertTrue(is_public_sub_path("gold.txt"))
        self.assertTrue(is_public_sub_path("protocols/vless_b64.txt"))
        self.assertFalse(is_public_sub_path("../gold.txt"))
        self.assertFalse(is_public_sub_path("source_health.json"))
        self.assertFalse(is_public_sub_path("protocols/../gold.txt"))
        self.assertFalse(is_public_sub_path("unknown.txt"))
        self.assertFalse(is_public_sub_path("protocols/ss.txt"))
        self.assertFalse(is_public_sub_path(""))

    def test_download_export_skips_internal_files_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub = root / "sub"
            (sub / "protocols").mkdir(parents=True)
            (sub / "gold.txt").write_text("vless://example\n", encoding="utf-8")
            (sub / "protocols" / "hy2.txt").write_text("hy2://example\n", encoding="utf-8")
            (sub / "source_health.json").write_text("{}", encoding="utf-8")
            (sub / "private.txt").write_text("secret", encoding="utf-8")
            (sub / "protocols" / "ss.txt").write_text("ss://hidden\n", encoding="utf-8")
            outside = root / "outside.txt"
            outside.write_text("outside", encoding="utf-8")
            try:
                (sub / "mix.txt").symlink_to(outside)
            except OSError:
                pass
            dest = root / "Download"
            result = download_export.export_subscriptions(sub, dest)
            self.assertEqual(result, dest)
            self.assertTrue((dest / "gold.txt").is_file())
            self.assertTrue((dest / "protocols" / "hy2.txt").is_file())
            self.assertFalse((dest / "source_health.json").exists())
            self.assertFalse((dest / "private.txt").exists())
            self.assertFalse((dest / "protocols" / "ss.txt").exists())
            self.assertFalse((dest / "mix.txt").exists())


class UnsupportedProtocolFilterTests(unittest.TestCase):
    def test_shadowsocks_is_removed_from_plain_and_base64_subscriptions(self):
        raw = "\n".join([
            "vless://uuid@example.com:443?security=tls#ok",
            "ss://YWVzLTI1Ni1nY206cGFzcw==@example.com:8388#no",
            "shadowsocks://YWVzLTI1Ni1nY206cGFzcw==@example.com:8388#no2",
        ])
        encoded = base64.b64encode(raw.encode()).decode()
        result = scraper.extract_configs_from_content(encoded)
        self.assertEqual(len(result), 1)
        self.assertTrue(result[0].startswith("vless://"))
        self.assertFalse(any(item.lower().startswith(("ss://", "shadowsocks://")) for item in result))

    def test_shadowsocks_is_removed_from_clash_yaml(self):
        content = """
proxies:
  - name: keep
    type: vless
    server: example.com
    port: 443
    uuid: 00000000-0000-0000-0000-000000000000
    tls: true
  - name: drop
    type: ss
    server: example.com
    port: 8388
    cipher: aes-128-gcm
    password: secret
"""
        result = scraper.extract_configs_from_content(content)
        self.assertTrue(result)
        self.assertFalse(any(item.lower().startswith(("ss://", "shadowsocks://")) for item in result))


class FetchHardeningTests(unittest.TestCase):
    def test_private_and_invalid_urls_are_rejected(self):
        for url in (
            "http://127.0.0.1/",
            "http://10.0.0.1/sub",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://localhost/",
            "http://foo.local/",
            "file:///etc/passwd",
            "ftp://example.com/file",
            "http://user:pass@example.com/",
            "not a url",
            "",
        ):
            with self.subTest(url=url):
                self.assertFalse(fetch_utils.is_public_http_url(url))

    def test_validation_reason_distinguishes_dns_and_private_ip(self):
        with patch("engine.fetch_utils.socket.getaddrinfo", side_effect=socket.gaierror("no name")):
            self.assertEqual(
                fetch_utils.public_http_url_rejection_reason("https://p.kfwl.lol/feed"),
                "dns_resolution_failed",
            )
        private = [(2, 1, 6, "", ("10.0.0.8", 443))]
        with patch("engine.fetch_utils.socket.getaddrinfo", return_value=private):
            self.assertEqual(
                fetch_utils.public_http_url_rejection_reason("https://example.com/feed"),
                "non_public_ip",
            )
            self.assertFalse(fetch_utils.is_public_http_url("https://example.com/feed"))

    def test_public_url_is_accepted(self):
        fake = [(2, 1, 6, "", ("93.184.216.34", 443))]
        with patch("engine.fetch_utils.socket.getaddrinfo", return_value=fake):
            self.assertTrue(fetch_utils.is_public_http_url("https://example.com/feed.txt"))
        mixed = [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("127.0.0.1", 443)),
        ]
        with patch("engine.fetch_utils.socket.getaddrinfo", return_value=mixed):
            self.assertFalse(fetch_utils.is_public_http_url("https://example.com/feed.txt"))

    def test_scraper_rejects_localhost_without_network(self):
        attempts = []
        with self.assertLogs("root", level="WARNING") as logs:
            result = scraper.fetch_single_source("http://127.0.0.1/private?token=secret", attempts)
        self.assertEqual(result, [])
        self.assertTrue(attempts)
        self.assertEqual(attempts[0]["stage"], "validate")
        self.assertNotIn("secret", "\n".join(logs.output))

    def test_source_label_hides_path_and_query(self):
        label = scraper._source_label("https://example.com/sub/secret-token?token=abc")
        self.assertEqual(label, "example.com")
        self.assertNotIn("secret", label)

    def test_fetch_url_content_blocks_private_host(self):
        with self.assertRaises(ValueError):
            scraper.fetch_url_content("http://127.0.0.1/", headers={})


class GoogleDriveKeyHardeningTests(unittest.TestCase):
    DRIVE_URL = (
        "https://www.googleapis.com/drive/v3/files/demo?alt=media"
        "&key=LEAKED_VALUE_1234567890#?providerid=x"
    )

    def test_embedded_key_is_replaced_with_environment_key(self):
        with patch.object(scraper, "_GOOGLE_DRIVE_API_KEY", "env-key"):
            result = scraper.sanitize_google_drive_url(self.DRIVE_URL)
        self.assertNotIn("LEAKED_VALUE", result)
        self.assertIn("alt=media", result)
        self.assertIn("key=env-key", result)
        self.assertTrue(result.endswith("#?providerid=x"))

    def test_embedded_key_is_stripped_without_environment_key(self):
        with patch.object(scraper, "_GOOGLE_DRIVE_API_KEY", ""):
            result = scraper.sanitize_google_drive_url(self.DRIVE_URL)
        self.assertEqual(
            result,
            "https://drive.usercontent.google.com/download"
            "?id=demo&export=download&confirm=t#?providerid=x",
        )
        self.assertNotIn("LEAKED_VALUE", result)

    def test_drive_media_url_uses_public_fallback_without_key(self):
        with patch.object(scraper, "_GOOGLE_DRIVE_API_KEY", ""):
            result = scraper._google_drive_media_url("demo")
        self.assertEqual(
            result,
            "https://drive.usercontent.google.com/download"
            "?id=demo&export=download&confirm=t",
        )

    def test_non_drive_urls_are_not_rewritten(self):
        url = "https://example.com/feed?key=keep"
        with patch.object(scraper, "_GOOGLE_DRIVE_API_KEY", "env-key"):
            self.assertEqual(scraper.sanitize_google_drive_url(url), url)

    def test_tracked_source_files_do_not_contain_google_api_keys(self):
        root = Path(__file__).resolve().parent.parent
        key_pattern = re.compile(r"AIza[0-9A-Za-z_-]{30,}")
        for rel in ("engine/community_sources.txt", "sources/sources.txt"):
            content = (root / rel).read_text(encoding="utf-8", errors="ignore")
            self.assertIsNone(
                key_pattern.search(content),
                f"{rel} contains an embedded Google API key",
            )


class GeoHardeningTests(unittest.TestCase):
    def test_corrupt_mmdb_is_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Country.mmdb"
            path.write_bytes(b"not a database")
            with patch.object(geo.maxminddb, "open_database", side_effect=ValueError("bad db")):
                self.assertIsNone(geo._open_mmdb(str(path)))
            self.assertFalse(path.exists())

    def test_download_rejects_plain_http(self):
        self.assertFalse(geo._download_atomic("http://example.com/x", "/tmp/unused", 10))


class XrayOutboundHardeningTests(unittest.TestCase):
    def setUp(self):
        xray_checker._is_safe_outbound_host.cache_clear()

    def tearDown(self):
        xray_checker._is_safe_outbound_host.cache_clear()

    def test_private_hosts_are_rejected_before_core_start(self):
        vmess = base64.b64encode(json.dumps({
            "v": "2", "ps": "x", "add": "10.0.0.5", "port": "443",
            "id": "00000000-0000-0000-0000-000000000000", "aid": "0",
            "net": "ws", "type": "none", "host": "", "path": "/", "tls": "",
        }).encode()).decode()
        ss = base64.urlsafe_b64encode(b"aes-256-gcm:pass@192.168.1.10:8388").decode()
        for uri in (
            "vless://uuid@127.0.0.1:443?security=tls#a",
            "vless://uuid@[::1]:443?security=tls#a",
            "trojan://pass@169.254.169.254:443#a",
            "trojan://pass@localhost:443#a",
            f"vmess://{vmess}",
            f"ss://{ss}",
            "vless://uuid@0.0.0.0:443?security=tls#a",
        ):
            with self.subTest(uri=uri[:32]):
                self.assertIsNone(xray_checker.uri_to_outbound(uri, "out"))
        self.assertEqual(
            xray_checker._build_singbox_batch_config([
                (13000, {"raw": "hy2://pwd@127.0.0.1:443?sni=x"}),
                (13001, {"raw": "hy2://pwd@169.254.169.254:443?sni=x"}),
            ]),
            (None, []),
        )

    def test_domain_resolving_to_private_is_rejected(self):
        fake = [(2, 1, 6, "", ("127.0.0.1", 443))]
        with patch("engine.xray_checker.socket.getaddrinfo", return_value=fake):
            self.assertIsNone(xray_checker.uri_to_outbound(
                "vless://uuid@rebind.example:443?security=tls#a", "out"
            ))

    def test_public_host_is_accepted(self):
        fake = [(2, 1, 6, "", ("93.184.216.34", 443))]
        with patch("engine.xray_checker.socket.getaddrinfo", return_value=fake):
            outbound = xray_checker.uri_to_outbound(
                "vless://uuid@example.com:443?security=tls#a", "out"
            )
        self.assertIsNotNone(outbound)
        self.assertEqual(outbound["settings"]["vnext"][0]["address"], "example.com")


class SelectionHardeningTests(unittest.TestCase):
    def test_negative_budget_returns_empty(self):
        configs = [{"proto": "vless", "raw": "vless://a", "fingerprint": "a"}]
        self.assertEqual(select_balanced_nodes(configs, max_total=-5), [])
        self.assertEqual(select_balanced_nodes(configs, max_total="bad"), [])


if __name__ == "__main__":
    unittest.main()
