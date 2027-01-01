import unittest
from unittest.mock import patch

from engine import xray_checker


class CriticalProbeRetryTests(unittest.TestCase):
    def test_critical_candidate_retried_but_must_pass_real_probe(self):
        count = len(xray_checker._PROBE_URLS)
        cfg = {"proto": "vless", "previous_critical_candidate": True}
        with patch.object(xray_checker, "is_http_204", side_effect=[False] * count + [True]) as probe:
            result = xray_checker._probe_local_proxy((11000, cfg), timeout=1.5)
        self.assertTrue(result["deep_verified"])
        self.assertEqual(probe.call_count, count + 1)
        self.assertEqual(probe.call_args.kwargs["timeout"], 4.5)
        self.assertNotIn("deep_verified", cfg)

    def test_failure_is_never_promoted(self):
        for critical in (False, True):
            with patch.object(xray_checker, "is_http_204", return_value=False) as probe:
                result = xray_checker._probe_local_proxy((11000, {"previous_critical_candidate": critical}))
            self.assertIsNone(result)
            self.assertEqual(probe.call_count, len(xray_checker._PROBE_URLS) * (2 if critical else 1))
