import unittest

from engine.cleaner import Node, node_fingerprint


class NodeFingerprintTests(unittest.TestCase):
    def make_node(self):
        node = Node("vless")
        node.host = "edge.example.net"
        node.port = 443
        node.uuid = "11111111-2222-3333-4444-555555555555"
        node.net = "tcp"
        node.sec = "reality"
        node.sni = "www.example.net"
        node.pbk = "public-key-a"
        node.sid = "abcd1234"
        return node

    def test_different_reality_sni_is_not_deduplicated(self):
        first = self.make_node()
        second = self.make_node()
        second.sni = "cdn.example.net"
        self.assertNotEqual(
            node_fingerprint(first, "full"),
            node_fingerprint(second, "full"),
        )

    def test_different_reality_public_key_is_not_deduplicated(self):
        first = self.make_node()
        second = self.make_node()
        second.pbk = "public-key-b"
        self.assertNotEqual(
            node_fingerprint(first, "full"),
            node_fingerprint(second, "full"),
        )

    def test_different_transport_options_are_not_deduplicated(self):
        first = self.make_node()
        second = self.make_node()
        second.alpn = ["h2"]
        self.assertNotEqual(
            node_fingerprint(first, "full"),
            node_fingerprint(second, "full"),
        )

    def test_display_name_does_not_change_fingerprint(self):
        first = self.make_node()
        second = self.make_node()
        first.remark = "Node A"
        second.remark = "Node B"
        self.assertEqual(
            node_fingerprint(first, "full"),
            node_fingerprint(second, "full"),
        )


if __name__ == "__main__":
    unittest.main()
