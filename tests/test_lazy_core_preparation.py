import unittest
from unittest.mock import patch

from engine import xray_checker


class LazyCorePreparationTests(unittest.TestCase):
    @patch("engine.xray_checker.test_xray_batch", return_value=[])
    @patch("engine.xray_checker.ensure_singbox")
    @patch("engine.xray_checker.ensure_xray", return_value=True)
    def test_vless_candidates_do_not_prepare_singbox(self, ensure_xray, ensure_singbox, test_batch):
        result = xray_checker.deep_check_nodes([{"proto": "vless"}])
        self.assertEqual(result, [])
        ensure_xray.assert_called_once_with()
        ensure_singbox.assert_not_called()
        test_batch.assert_called_once()

    @patch("engine.xray_checker.test_singbox_batch", return_value=[])
    @patch("engine.xray_checker.ensure_xray")
    @patch("engine.xray_checker.ensure_singbox", return_value=True)
    def test_hy2_candidates_do_not_prepare_xray(self, ensure_singbox, ensure_xray, test_batch):
        result = xray_checker.deep_check_nodes([{"proto": "hy2"}])
        self.assertEqual(result, [])
        ensure_singbox.assert_called_once_with()
        ensure_xray.assert_not_called()
        test_batch.assert_called_once()

    @patch("engine.xray_checker.ensure_singbox")
    @patch("engine.xray_checker.ensure_xray")
    def test_empty_candidates_prepare_no_cores(self, ensure_xray, ensure_singbox):
        self.assertEqual(xray_checker.deep_check_nodes([]), [])
        ensure_xray.assert_not_called()
        ensure_singbox.assert_not_called()


if __name__ == "__main__":
    unittest.main()
