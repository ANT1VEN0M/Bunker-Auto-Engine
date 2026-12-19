import unittest

from engine import warp_generator


class OryvexReferenceTests(unittest.TestCase):
    def test_wireguard_pool_merges_reference_seeds_and_ports(self):
        endpoints = warp_generator.wireguard_endpoints()
        self.assertIn("162.159.192.1", endpoints)
        self.assertIn("188.114.99.1", endpoints)
        self.assertEqual(len(endpoints), len(set(endpoints)))
        ports = warp_generator.wireguard_ports()
        self.assertTrue({880, 2408, 443}.issubset(set(ports)))
        for port in ports:
            self.assertGreater(port, 0)
            self.assertLessEqual(port, 65535)

    def test_masque_pool_contains_defaults_and_reference_gateways(self):
        snis = warp_generator.masque_sni_list()
        self.assertEqual(snis[0], warp_generator.MASQUE_SNI_ZT)
        self.assertIn(warp_generator.MASQUE_SNI_CONSUMER, snis)
        gateways = warp_generator.masque_gateways()
        self.assertGreater(len(gateways), 100)
        self.assertIn("162.159.198.183", gateways)

    def test_probe_and_sni_lists_are_valid(self):
        self.assertIsNotNone(warp_generator.scan_sni_list())
        self.assertGreater(len(warp_generator.scan_sni_list()), 10)
        probe = warp_generator.reference_probe_urls()
        self.assertTrue(probe["connectivity"]["probe_urls"])
        self.assertGreater(probe["real_ping"]["timeout_ms"], 0)


if __name__ == "__main__":
    unittest.main()
