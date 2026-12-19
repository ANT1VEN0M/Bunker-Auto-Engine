"""Live terminal dashboard for ``python3 -m engine.main``.

On an interactive TTY (Termux, desktop terminal) the engine keeps a compact
status panel pinned at the bottom of the screen while regular log lines scroll
above it.  When stdout is not a TTY (web panel subprocess, CI, pipes) the
engine falls back to the original plain log stream.

Set ``BUNKER_LIVE_CONSOLE=0`` to disable the live panel explicitly.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import sys
import threading
import time
import unicodedata

from .progress import PipelineProgress

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(message)s"

_ANSI_RESET = "\x1b[0m"
_ANSI_BOLD = "\x1b[1m"
_ANSI_DIM = "\x1b[2m"
_ANSI_RED = "\x1b[31m"
_ANSI_GREEN = "\x1b[32m"
_ANSI_YELLOW = "\x1b[33m"
_ANSI_CYAN = "\x1b[36m"

_SPINNER_FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
_STATUS_STYLES = {
    "done": _ANSI_GREEN,
    "active": _ANSI_YELLOW,
    "error": _ANSI_RED,
    "pending": _ANSI_DIM,
}

_COMPACT_TITLES = {
    "Сбор источников": "Сбор",
    "Парсинг": "Парсинг",
    "Дедупликация": "Дедуп",
    "Отбор кандидатов": "Отбор",
    "Быстрая проверка": "Precheck",
    "Глубокая проверка": "Deep",
    "Генерация подписок": "Генерация",
}

_COMPACT_DETAIL_RULES = (
    (r"^(\d+) сырых конфигов$", r"\1 сырых"),
    (r"^валидных конфигов: (\d+)$", r"валидных: \1"),
    (r"^уникальных серверов: (\d+)$", r"уникальных: \1"),
    (r"^отобрано (\d+) кандидатов$", r"отобрано \1"),
    (r"^Разбор (\d+) строк…$", r"разбор \1"),
    (r"^Уникальных серверов: (\d+)$", r"уникальных: \1"),
    (r"^Балансировка по протоколам…$", "балансировка…"),
    (r"^Проверка (\d+) узлов…$", r"проверка \1…"),
    (r"^Проверено (\d+) / (\d+) · живых (\d+)$", r"\1/\2 · живых \3"),
    (r"^TCP: (\d+) · UDP: (\d+) · WL: (\d+)$", r"TCP \1 · UDP \2 · WL \3"),
    (r"^Глубокая проверка (\d+) узлов…$", r"проверка \1…"),
    (r"^Hysteria 2: проверка (\d+) узлов…$", r"Hy2: проверка \1…"),
    (r"^Hysteria 2: (\d+) / (\d+) · рабочих (\d+)$", r"Hy2 \1/\2 · рабочих \3"),
    (r"^Xray-core: проверка (\d+) узлов…$", r"Xray: проверка \1…"),
    (r"^Xray-core: проверено (\d+) / (\d+) · рабочих (\d+)$", r"Xray \1/\2 · рабочих \3"),
    (r"^прошли проверку: (\d+)$", r"рабочих: \1"),
    (r"^Файлы подписок из (\d+) узлов…$", r"файлы: \1 узлов"),
    (r"^Достигнута цель: (\d+) рабочих узлов$", r"цель: \1 узлов"),
    (r"^подписки сформированы$", "готово"),
)


def _compact_detail(detail: str) -> str:
    for pattern, replacement in _COMPACT_DETAIL_RULES:
        if re.match(pattern, detail):
            return re.sub(pattern, replacement, detail)
    return detail


def _char_width(char: str) -> int:
    if char in ("\u200d", "\ufe0e", "\ufe0f"):
        return 0
    if unicodedata.combining(char):
        return 0
    return 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1


def display_width(text: str) -> int:
    return sum(_char_width(char) for char in text)


def truncate_display(text: str, max_width: int) -> str:
    """Trim *text* so its estimated terminal width does not exceed max_width."""
    if max_width <= 0:
        return ""
    result: list[str] = []
    used = 0
    for char in text:
        width = _char_width(char)
        if used + width > max_width:
            break
        result.append(char)
        used += width
    return "".join(result)


def format_elapsed(seconds: float) -> str:
    seconds = max(0, int(seconds))
    hours, remainder = divmod(seconds, 3600)
    minutes, secs = divmod(remainder, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def is_live_supported(stream=None, env: dict | None = None) -> bool:
    """Return True when the live console should be used for *stream*."""
    values = os.environ if env is None else env
    setting = str(values.get("BUNKER_LIVE_CONSOLE", "auto")).strip().lower()
    if setting in {"0", "false", "no", "off", "never"}:
        return False
    if setting in {"1", "true", "yes", "on", "always"}:
        return True
    if str(values.get("TERM", "")).strip().lower() == "dumb":
        return False
    target = sys.stdout if stream is None else stream
    try:
        return bool(target.isatty())
    except (AttributeError, OSError, ValueError):
        return False


class LiveConsole:
    """Render the pipeline progress panel and keep it pinned at the bottom."""

    def __init__(
        self,
        stream=None,
        progress: PipelineProgress | None = None,
        refresh_interval: float = 0.25,
        color: bool | None = None,
    ) -> None:
        self.stream = sys.stdout if stream is None else stream
        self.progress = progress or PipelineProgress()
        self.refresh_interval = max(0.05, float(refresh_interval))
        if color is None:
            color = bool(
                getattr(self.stream, "isatty", lambda: False)()
                and not os.environ.get("NO_COLOR")
                and str(os.environ.get("TERM", "")).strip().lower() != "dumb"
            )
        self.use_color = bool(color)
        self._lock = threading.RLock()
        self._closed = False
        self._drawn_lines = 0
        self._run_started: float | None = None
        self._final_elapsed: float | None = None
        self._stop_event = threading.Event()
        self._thread = threading.Thread(
            target=self._tick_loop,
            name="bunker-live-console",
            daemon=True,
        )
        self._thread.start()

    # -- public API -------------------------------------------------------
    def emit_log(self, line: str, level: int | None = None) -> None:
        """Print a log line above the panel and refresh the panel."""
        with self._lock:
            if self._closed:
                return
            if "=== STARTING BUNKER AUTO-ENGINE PIPELINE ===" in line:
                self._run_started = time.monotonic()
                self._final_elapsed = None
            was_active = self.progress.active
            self.progress.feed(line)
            if was_active and not self.progress.active and self._final_elapsed is None:
                self._final_elapsed = self._elapsed_from_clock()
            display_line = self._colorize_log_line(line, level)
            self._render_locked(log_line=display_line)

    def close(self) -> None:
        """Stop refreshing and move the cursor below the final panel."""
        with self._lock:
            if self._closed:
                return
        self._stop_event.set()
        if self._thread.is_alive() and self._thread is not threading.current_thread():
            self._thread.join(timeout=1.0)
        with self._lock:
            if self._closed:
                return
            if self.progress.active:
                self._final_elapsed = self._elapsed_from_clock()
                self.progress.stop()
                self._render_locked()
            if self._drawn_lines:
                self.stream.write("\n")
                try:
                    self.stream.flush()
                except (AttributeError, OSError, ValueError):
                    pass
                self._drawn_lines = 0
            self._closed = True

    # -- rendering --------------------------------------------------------
    def _colorize_log_line(self, line: str, level: int | None) -> str:
        if not self.use_color or level is None:
            return line
        if level >= logging.ERROR:
            return f"{_ANSI_RED}{line}{_ANSI_RESET}"
        if level >= logging.WARNING:
            return f"{_ANSI_YELLOW}{line}{_ANSI_RESET}"
        return line

    def _elapsed_from_clock(self) -> float:
        if self._run_started is None:
            return 0.0
        return max(0.0, time.monotonic() - self._run_started)

    def _elapsed_seconds(self, data: dict) -> float:
        if data.get("finished") and data.get("total_seconds") is not None:
            return float(data["total_seconds"])
        if self._final_elapsed is not None:
            return self._final_elapsed
        if data.get("active"):
            return self._elapsed_from_clock()
        return 0.0

    def _paint(self, text: str, style: str) -> str:
        if not self.use_color or not style:
            return text
        return f"{style}{text}{_ANSI_RESET}"

    def _build_panel(self, columns: int) -> list[str]:
        data = self.progress.to_dict()
        width = max(16, columns - 2)
        elapsed = self._elapsed_seconds(data)
        percent = float(data.get("percent") or 0.0)
        if not (data.get("active") or data.get("finished") or data.get("failed") or data.get("stopped")):
            percent = 0.0

        # Header: title + progress bar + timer + percent.
        title = "🐈‍⬛ BUNKER AUTO-ENGINE"
        timer = f"⏱ {format_elapsed(elapsed)}"
        pct = f"{percent:3.0f}%"
        bar_width = width - display_width(title) - display_width(timer) - display_width(pct) - 6
        if bar_width < 6:
            title = "🐈‍⬛ BUNKER"
            bar_width = width - display_width(title) - display_width(timer) - display_width(pct) - 6
        bar_width = max(4, min(18, bar_width))
        filled = int(round(bar_width * max(0.0, min(100.0, percent)) / 100.0))
        bar = "█" * filled + "░" * (bar_width - filled)
        header = truncate_display(f"{title}  {bar} {timer} {pct}", width)
        lines = [self._paint(header, _ANSI_BOLD)]

        spinner = _SPINNER_FRAMES[int(time.monotonic() * 8) % len(_SPINNER_FRAMES)]
        compact = width < 72
        steps = data.get("steps", [])
        active_index = None
        for index, step in enumerate(steps, start=1):
            status = step.get("status", "pending")
            icon = step.get("icon", "")
            title_text = step.get("title", "")
            if compact:
                title_text = _COMPACT_TITLES.get(title_text, title_text)
            detail = step.get("detail") or ""
            if compact and detail:
                detail = _compact_detail(detail)
            elapsed_text = step.get("elapsed")
            if status == "done":
                symbol = "✓"
                body = f"{icon} {title_text}"
                if elapsed_text is not None:
                    body += f" · {float(elapsed_text):.1f}s"
                if detail:
                    body += f" · {detail}"
            elif status == "active":
                symbol = spinner
                active_index = index
                body = f"{icon} {title_text}"
                if detail:
                    body += f" · {detail}"
            elif status == "error":
                symbol = "✗"
                body = f"{icon} {title_text}"
                if detail:
                    body += f" · {detail}"
            else:
                symbol = "·"
                body = f"{icon} {title_text}"
            body = truncate_display(body, max(1, width - 2))
            symbol_style = _STATUS_STYLES.get(status, "")
            lines.append(f"{self._paint(symbol, symbol_style)} {body}")

        # Footer: current activity / final result.
        metrics = data.get("metrics") or {}
        current = data.get("current") or {}
        if data.get("finished"):
            total = data.get("total_seconds")
            total_text = f"{float(total):.2f}s" if total is not None else f"{elapsed:.2f}s"
            verified = metrics.get("verified")
            footer = f"✓ Готово за {total_text}"
            if verified is not None:
                footer += f" · рабочих узлов: {verified}"
            footer = self._paint(truncate_display(footer, width), _ANSI_GREEN)
        elif data.get("failed"):
            reason = current.get("detail") or "прервано"
            footer = self._paint(
                truncate_display(f"✗ Ошибка: {reason}", width),
                _ANSI_RED,
            )
        elif data.get("stopped"):
            footer = self._paint(truncate_display("■ Остановлено", width), _ANSI_YELLOW)
        elif data.get("active"):
            title_text = current.get("title") or ""
            if compact:
                title_text = _COMPACT_TITLES.get(title_text, title_text)
            step_number = active_index or len(steps)
            text = f"⚡ Этап {step_number}/{len(steps)} · {title_text}"
            footer = self._paint(truncate_display(text, width), _ANSI_CYAN)
        else:
            footer = self._paint(truncate_display("⏳ Ожидание запуска…", width), _ANSI_DIM)
        lines.append(footer)
        return lines

    def _render_locked(self, log_line: str | None = None) -> None:
        if self._closed:
            return
        try:
            columns = shutil.get_terminal_size((80, 24)).columns
        except (AttributeError, OSError, ValueError):
            columns = 80
        panel = self._build_panel(columns)
        parts: list[str] = []
        if self._drawn_lines:
            parts.append("\r")
            if self._drawn_lines > 1:
                parts.append(f"\x1b[{self._drawn_lines - 1}A")
            parts.append("\x1b[J")
        if log_line is not None:
            parts.append(log_line)
            parts.append("\n")
        parts.append("\n".join(panel))
        try:
            self.stream.write("".join(parts))
            self.stream.flush()
        except (AttributeError, OSError, ValueError):
            return
        self._drawn_lines = len(panel)

    def _tick_loop(self) -> None:
        while not self._stop_event.wait(self.refresh_interval):
            with self._lock:
                if self._closed:
                    return
                if self.progress.active:
                    self._render_locked()


class LiveConsoleHandler(logging.Handler):
    """Logging handler that feeds the live console instead of plain stdout."""

    def __init__(self, console: LiveConsole | None = None) -> None:
        super().__init__(level=logging.INFO)
        self.console = console or LiveConsole()
        self.setFormatter(logging.Formatter(LOG_FORMAT))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = self.format(record)
            self.console.emit_log(message, level=record.levelno)
        except Exception:  # pragma: no cover - logging must never crash pipeline
            self.handleError(record)
