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


if __name__ == "__main__":
    unittest.main()
