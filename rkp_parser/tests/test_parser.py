import asyncio
import base64
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main


class ParserTests(unittest.TestCase):
    def test_vless(self):
        node = main.parse_uri("vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls#test")
        self.assertIsNotNone(node)
        self.assertEqual(node.protocol, "vless")
        self.assertEqual(node.host, "example.com")

    def test_hy2_alias(self):
        node = main.parse_uri("hy2://password@example.com:443?sni=example.com")
        self.assertEqual(node.protocol, "hysteria2")

    def test_shadowsocks_is_removed(self):
        self.assertIsNone(main.parse_uri("ss://YWVzLTI1Ni1nY206cGFzcw@example.com:443"))

    def test_vmess(self):
        payload = base64.b64encode(json.dumps({"add":"example.com","port":"443","id":"00000000-0000-0000-0000-000000000001","ps":"demo"}).encode()).decode()
        node = main.parse_uri("vmess://" + payload)
        self.assertIsNotNone(node)
        self.assertEqual(node.port, 443)

    def test_dedup_ignores_fragment(self):
        a = main.parse_uri("vless://id@example.com:443?type=tcp#one")
        b = main.parse_uri("vless://id@example.com:443?type=tcp#two")
        self.assertEqual(a.key, b.key)

    def test_base64_subscription(self):
        raw = "vless://id@example.com:443?type=tcp"
        encoded = base64.b64encode(raw.encode()).decode()
        self.assertIn("vless://", main.decode_text(encoded.encode()))

    def test_decode_text_accepts_string(self):
        self.assertEqual(main.decode_text("vless://id@example.com:443"), "vless://id@example.com:443")

    def test_public_telegram_channel(self):
        self.assertEqual(main.telegram_preview_url("@RKP_channel"), "https://t.me/s/RKP_channel")

    def test_extract_nodes_from_text(self):
        nodes = main.extract_nodes("vless://id@example.com:443?type=tcp\nss://ignored", "unit")
        self.assertEqual(len(nodes), 1)

    def test_extract_hysteria2_from_clash_yaml(self):
        source = """proxies:
  - name: hy2-test
    type: hysteria2
    server: example.com
    port: 443
    password: secret
"""
        nodes = main.extract_nodes(source, "yaml")
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0].protocol, "hysteria2")

    def test_telegram_link_format(self):
        self.assertEqual(main.telegram_preview_url("https://t.me/s/RKP_channel/12"), "https://t.me/s/RKP_channel")


    def test_xray_batch_config_routes_each_inbound_to_own_proxy(self):
        nodes = [
            main.parse_uri("vless://00000000-0000-0000-0000-000000000001@one.example:443?security=tls"),
            main.parse_uri("trojan://secret@two.example:443?sni=two.example"),
        ]
        config, ports = main.build_xray_batch_config(nodes, 18000)
        self.assertEqual(ports, [18000, 18001])
        self.assertEqual(len(config["inbounds"]), 2)
        self.assertEqual(config["routing"]["rules"][0]["outboundTag"], "proxy-0")
        self.assertEqual(config["routing"]["rules"][1]["outboundTag"], "proxy-1")
        self.assertEqual(config["outbounds"][1]["tag"], "proxy-0")
        self.assertEqual(config["outbounds"][2]["tag"], "proxy-1")

    def test_mihomo_batch_config_contains_all_nodes(self):
        nodes = [
            main.parse_uri("vless://00000000-0000-0000-0000-000000000001@one.example:443?security=tls"),
            main.parse_uri("hysteria2://secret@two.example:443?sni=two.example"),
        ]
        config, names = main.build_mihomo_batch_config(nodes, 17891)
        self.assertEqual(names, ["bkr-0", "bkr-1"])
        self.assertEqual(len(config["proxies"]), 2)
        self.assertEqual(config["proxies"][0]["name"], "bkr-0")
        self.assertEqual(config["proxies"][1]["name"], "bkr-1")

    def test_hysteria2_survives_tcp_prefilter(self):
        node = main.parse_uri("hysteria2://pass@example.com:443")
        result = asyncio.run(main.tcp_filter([node], 1, 0.1))
        self.assertEqual(len(result), 1)


if __name__ == "__main__":
    unittest.main()
