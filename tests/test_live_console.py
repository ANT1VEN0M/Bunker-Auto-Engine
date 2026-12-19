import io
import os
import unittest
from unittest import mock

from engine.live_console import (
    LiveConsole,
    LiveConsoleHandler,
    display_width,
    format_elapsed,
    is_live_supported,
    truncate_display,
)


class FakeTTY(io.StringIO):
    def isatty(self):
        return True


def full_pipeline_lines():
    return [
        "2026-12-19 10:00:00,000 [INFO] === STARTING BUNKER AUTO-ENGINE PIPELINE ===",
        "2026-12-19 10:00:01,000 [INFO] Stage timing: scrape completed in 1.00s (100 raw configs).",
        "2026-12-19 10:00:01,000 [INFO] Parsing 100 raw configs...",
        "2026-12-19 10:00:02,000 [INFO] Successfully parsed 90 valid configs in 1.00s.",
        "2026-12-19 10:00:02,000 [INFO] Deduplicated down to 80 unique host:port servers in 0.10s.",
        "2026-12-19 10:00:02,000 [INFO] Selected 70 balanced nodes for health check.",
        "2026-12-19 10:00:02,000 [INFO] Starting health & ping check for 70 nodes (workers=160, timeout=2.0s)...",
        "2026-12-19 10:00:03,000 [INFO] Precheck progress: checked 35 / 70 (alive 20, tcp 18, udp 2)",
        "2026-12-19 10:00:04,000 [INFO] Precheck completed: 27 TCP endpoints reachable; 3 UDP candidates queued for deep verification (not counted as alive); Russian WL Hostings: 4.",
        "2026-12-19 10:00:04,000 [INFO] Sorted 30 alive nodes by Russian bypass priority for deep verification.",
        "2026-12-19 10:00:04,000 [INFO] Starting DEEP verification on 30 nodes (Hy2: 3, Other: 27)...",
        "2026-12-19 10:00:05,000 [INFO] Testing 3 Hysteria 2 nodes with sing-box...",
        "2026-12-19 10:00:06,000 [INFO] Hy2 check progress: checked 3 / 3, active 2",
        "2026-12-19 10:00:06,000 [INFO] Testing 27 VLESS/Trojan/VMess nodes with Xray-core...",
        "2026-12-19 10:00:07,000 [INFO] Deep check progress: verified 5 working nodes so far (checked 20 / 27)...",
        "2026-12-19 10:00:08,000 [INFO] DEEP VERIFICATION COMPLETE: 8 nodes passed the configured HTTP 204 proxy test.",
        "2026-12-19 10:00:08,000 [INFO] Generating subscription files from 8 deeply verified nodes...",
        "2026-12-19 10:00:09,000 [INFO] Stage timing: subscription generation completed in 1.00s.",
        "2026-12-19 10:00:09,000 [INFO] === PIPELINE FINISHED SUCCESSFULLY in 9.00s ===",
    ]


class LiveConsoleTests(unittest.TestCase):
    def test_is_live_supported_respects_tty_and_env(self):
        tty = FakeTTY()
        pipe = io.StringIO()
        self.assertTrue(is_live_supported(tty, env={"TERM": "xterm-256color"}))
        self.assertFalse(is_live_supported(pipe, env={"TERM": "xterm-256color"}))
        self.assertFalse(is_live_supported(tty, env={"TERM": "dumb"}))
        self.assertFalse(is_live_supported(tty, env={"BUNKER_LIVE_CONSOLE": "0"}))
        self.assertTrue(is_live_supported(pipe, env={"BUNKER_LIVE_CONSOLE": "1"}))

    def test_display_helpers(self):
        self.assertEqual(format_elapsed(9.4), "00:09")
        self.assertEqual(format_elapsed(3661), "1:01:01")
        self.assertEqual(truncate_display("abcdef", 4), "abcd")
        self.assertLessEqual(display_width(truncate_display("📡 Сбор источников", 8)), 8)

    def test_live_panel_updates_and_finishes(self):
        stream = FakeTTY()
        with mock.patch(
            "engine.live_console.shutil.get_terminal_size",
            return_value=os.terminal_size((110, 30)),
        ):
            console = LiveConsole(stream=stream, color=False, refresh_interval=0.05)
            try:
                for line in full_pipeline_lines():
                    console.emit_log(line, level=20)
                output = stream.getvalue()
                self.assertIn("BUNKER AUTO-ENGINE", output)
                self.assertIn("Быстрая проверка", output)
                self.assertIn("Глубокая проверка", output)
                self.assertIn("Готово за 9.00s", output)
                self.assertIn("рабочих узлов: 8", output)
                self.assertIn("=== PIPELINE FINISHED SUCCESSFULLY in 9.00s ===", output)
                self.assertIn("\x1b[", output)
                # Panel is redrawn above the final line without leaving stray newlines.
                self.assertTrue(output.endswith("рабочих узлов: 8"))
            finally:
                console.close()
        self.assertTrue(stream.getvalue().endswith("\n"))

    def test_close_while_active_marks_stopped(self):
        stream = FakeTTY()
        with mock.patch(
            "engine.live_console.shutil.get_terminal_size",
            return_value=os.terminal_size((100, 30)),
        ):
            console = LiveConsole(stream=stream, color=False, refresh_interval=0.05)
            console.emit_log("=== STARTING BUNKER AUTO-ENGINE PIPELINE ===", level=20)
            console.emit_log("Starting health & ping check for 70 nodes (workers=160, timeout=2.0s)...", level=20)
            console.close()
        output = stream.getvalue()
        self.assertIn("Остановлено", output)
        self.assertTrue(output.endswith("\n"))

    def test_handler_formats_record_for_console(self):
        stream = FakeTTY()
        with mock.patch(
            "engine.live_console.shutil.get_terminal_size",
            return_value=os.terminal_size((100, 30)),
        ):
            console = LiveConsole(stream=stream, color=False, refresh_interval=0.05)
            handler = LiveConsoleHandler(console)
            try:
                import logging

                record = logging.LogRecord(
                    "engine.main", logging.INFO, __file__, 1,
                    "=== STARTING BUNKER AUTO-ENGINE PIPELINE ===", None, None,
                )
                handler.emit(record)
            finally:
                console.close()
        output = stream.getvalue()
        self.assertIn("=== STARTING BUNKER AUTO-ENGINE PIPELINE ===", output)
        self.assertIn("Сбор источников", output)


if __name__ == "__main__":
    unittest.main()
