#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
BUNKER_CHECKER.py — монолит: массовая проверка share-ссылок через Xray-core.

Возможности:

* читает входной файл построчно (никогда не загружает его целиком);
* убирает дубликаты по BLAKE2b-128 без хранения самих ссылок;
* разбирает VLESS/VMess/Trojan/SS/Hysteria2 и отправляет неподдерживаемые
  конструкции в отчёт, а не в тишину;
* запускает асинхронный пул воркеров, каждый из которых проверяет батч
  (10–200 конфигов) одним процессом Xray через локальные SOCKS5-порты;
* кэш живых конфигов (temp/BUNKER_CHECKER/cache.txt) — память между прогонами:
  живой не проверяется заново без нужды, транзиентные смерти кэш не трогают;
* skip-лист стабильно мёртвых (temp/BUNKER_CHECKER/dead.txt) — работает в
  циклических режимах (--pipe, --watch): N циклов подряд с одной и той же
  устойчивой причиной — конфиг архивируется; таймауты и сетевые сбои
  счётчик не двигают;
* конвейер (--pipe): фаза A проверяет вход, фаза B «отдых» следит за
  новыми строками и проверяет ВСЕ, сколько бы их ни пришло, — таймер
  отдыха не дедлайн;
* гео-украшение pass.txt: страна выхода (ip-api через сам прокси, затем
  Cloudflare), каскад, флаг-эмодзи; pass.txt пишется ТОЛЬКО после того,
  как страна определена и имя добавлено;
* отчёты по умолчанию выключены (reports_enabled), лог всегда ведётся в
  logs/BUNKER_CHECKER/checker.log;
* при завершении убивает дочерние процессы и удаляет временные JSON.

Режимы: --once (один прогон), --watch (слежение за файлом), --pipe
(конвейер 24/7), без аргументов — интерактивное меню, --parse-only.

Таймаут ``timeout`` (по умолчанию 8 с) действует только на сетевую часть:
SOCKS5 CONNECT -> HTTP-ответ. Запуск Xray, ожидание портов и парсинг в него
не входят (для старта ядра есть отдельный startup_timeout).

Пример::

    python BUNKER_CHECKER.py --input temp/prefilter.txt --output temp/pass.txt
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import copy
import ctypes
import hashlib
import http.client
import io
import ipaddress
import json
import logging
import math
import os
import platform
import random
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import textwrap
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from array import array
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Sequence
from urllib.parse import quote, unquote, unquote_plus, urlsplit

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

# ══════════════════════════════════════════════════════════════════════════════
# 1. ИМПОРТЫ И КОНСТАНТЫ
# ══════════════════════════════════════════════════════════════════════════════

BASE_DIR = Path(__file__).resolve().parent
TEMP_DIR = BASE_DIR / "temp"
APP_DIR = TEMP_DIR / "BUNKER_CHECKER"
LEGACY_APP_DIR = TEMP_DIR / "Xray_Checker"
SETTINGS_FILE = APP_DIR / "checker_settings.json"
CACHE_FILE = APP_DIR / "cache.txt"
DEAD_FILE = APP_DIR / "dead.txt"
DEAD_META_FILE = APP_DIR / "dead_meta.json"
LOG_DIR = BASE_DIR / "logs" / "BUNKER_CHECKER"
LOG_FILE = LOG_DIR / "checker.log"

PROGRAM_NAME = "BUNKER CHECKER"
PROGRAM_VERSION = "1.1.0"

DEFAULT_TARGET_URL = "http://cp.cloudflare.com/generate_204"

LATEST_URL = "https://github.com/XTLS/Xray-core/releases/latest"
DOWNLOAD_URL = "https://github.com/XTLS/Xray-core/releases/download/{tag}/{asset}"
def _platform_asset() -> str:
    machine = platform.machine().lower()
    if os.name == "nt":
        return "Xray-windows-64.zip"
    if sys.platform.startswith("android") or "ANDROID_ROOT" in os.environ:
        if machine in {"aarch64", "arm64"}:
            return "Xray-android-arm64-v8a.zip"
        if machine in {"x86_64", "amd64"}:
            return "Xray-android-amd64.zip"
        raise RuntimeError(f"Архитектура Android не поддерживается: {machine}")
    if sys.platform.startswith("linux"):
        return "Xray-linux-64.zip" if machine in {"x86_64", "amd64"} else "Xray-linux-arm64-v8a.zip"
    raise RuntimeError(f"Платформа не поддерживается: {sys.platform}/{machine}")

ASSET_NAME = _platform_asset()
XRAY_BINARY = "xray.exe" if os.name == "nt" else "xray"
USER_AGENT = "BUNKER-CHECKER/1.1 (+https://t.me/BUNKER_KOTA)"

if os.name == "nt":
    CREATE_NO_WINDOW = 0x08000000
    CREATE_NEW_PROCESS_GROUP = 0x00000200
else:  # pragma: no cover - проект рассчитан на Windows
    CREATE_NO_WINDOW = 0
    CREATE_NEW_PROCESS_GROUP = 0

_VERSION_RE = re.compile(r"\bXray\s+(\d+\.\d+\.\d+)\b", re.IGNORECASE)
_TAG_RE = re.compile(r"/releases/tag/(v?\d+\.\d+\.\d+)")
_SHA256_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")

log = logging.getLogger("xray_checker")


def ensure_dirs() -> None:
    """Создаёт служебные каталоги (temp, temp/BUNKER_CHECKER)."""
    for d in (TEMP_DIR, APP_DIR):
        try:
            d.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
    # One-time, non-destructive migration: preserve old settings/cache/deadlist.
    try:
        if LEGACY_APP_DIR.is_dir():
            for old in LEGACY_APP_DIR.iterdir():
                new = APP_DIR / old.name
                if old.is_file() and not new.exists():
                    shutil.copy2(old, new)
    except OSError as exc:
        log.warning("не удалось полностью перенести старые данные: %s", exc)


# ══════════════════════════════════════════════════════════════════════════════
# 2. ЛОГИРОВАНИЕ И CONSOLE
# ══════════════════════════════════════════════════════════════════════════════

def setup_logging(log_path: Path, verbose: bool) -> None:
    """Лог в файл (всегда) + WARNING-дубли на консоль.

    Экран обслуживает Console (баннер, прогресс, итоги), поэтому логгер
    выводит на консоль только предупреждения и ошибки — они не должны
    теряться даже в тихом режиме. Файл ведётся в дозапись: история 24/7
    сессий сохраняется.
    """
    log_path.parent.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    for handler in list(root.handlers):
        root.removeHandler(handler)
    formatter = logging.Formatter(
        "%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        "%Y-%m-%d %H:%M:%S",
    )
    console = logging.StreamHandler(stream=sys.stdout)
    console.setFormatter(formatter)
    console.setLevel(logging.WARNING)
    root.addHandler(console)

    file_handler = logging.FileHandler(log_path, mode="a", encoding="utf-8")
    file_handler.setFormatter(formatter)
    file_handler.setLevel(logging.DEBUG)
    root.addHandler(file_handler)


def _configure_stdio() -> None:
    """Делает перенаправленный вывод UTF-8 (консоль Windows не трогаем).

    При запуске из PowerShell с ``> file`` Python использует cp1251, из-за
    чего русские сообщения в логах и отчётах выглядят как мусор. Файлы мы
    всегда пишем в UTF-8, поэтому и перенаправленный stdout должен быть UTF-8.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            if not stream.isatty():
                stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass


LEVELS = {"quiet": 0, "normal": 1, "verbose": 2}
COLOR_CODES = {"cyan": "\033[96m", "green": "\033[92m", "yellow": "\033[93m",
               "red": "\033[91m", "blue": "\033[94m", "magenta": "\033[95m",
               "white": "\033[97m", "gray": "\033[90m"}
RESET = "\033[0m"
BOLD = "\033[1m"
CLEAR_LINE = "\r\033[2K"

_DEFAULT_LOGO = r"""
╔══════════════════════════════════════════════╗
║          🐈‍⬛  Б У Н К Е Р  К О Т А           ║
║          VPN • PROXY TG  |  CHECKER           ║
╚══════════════════════════════════════════════╝
        BUNKER CHECKER 1.1.0
"""
_LOGO_ANIMATE = True
_GLYPHS = "01<>*+=#$%&@?/\\|"


def _load_logo():
    b = BASE_DIR / "banner.txt"
    try:
        if b.exists():
            t = b.read_text(encoding="utf-8-sig", errors="replace").rstrip("\r\n")
            if t.strip(): return t
    except OSError: pass
    return _DEFAULT_LOGO.rstrip("\n")


LOGO = _load_logo()


def _logo_codes(accent):
    bright = COLOR_CODES.get(accent, COLOR_CODES["blue"])
    dim = "\033[" + str(int(bright[2:-1]) - 60) + "m"
    return BOLD + bright, dim


def _logo_anim(console, text):
    on, dim = _logo_codes(console._accent)
    lines = text.split("\n")
    out = sys.stdout
    trail = max(len(l) for l in lines) // 2
    with console._lock:
        try:
            out.write("\033[?25l")
            for t in range(len(lines) + trail + 2):
                if t:
                    time.sleep(0.02)
                    out.write(f"\033[{len(lines)}A")
                buf = []
                for r, line in enumerate(lines):
                    row = []
                    for c, ch in enumerate(line):
                        if ch == " ": row.append(" ")
                        elif t >= r + c // 2: row.append(on + ch)
                        else: row.append(dim + random.choice(_GLYPHS))
                    buf.append("".join(row) + RESET + "\033[K")
                out.write("\n".join(buf) + "\n")
                out.flush()
        finally:
            out.write("\033[?25h")
            out.flush()


class Console:
    def __init__(self, level="normal", colors=True, accent="cyan"):
        if os.name == "nt": os.system("")
        self._lock = threading.Lock()
        self._level = LEVELS.get(level, 1)
        self._accent = accent if accent in COLOR_CODES else "cyan"
        self.use_colors = colors and sys.stdout.isatty()
        self._progress = None

    def _paint(self, text, color=None, bold=False):
        if not self.use_colors: return text
        pre = (BOLD if bold else "") + (COLOR_CODES.get(color, "") if color else "")
        return f"{pre}{text}{RESET}" if pre else text

    def paint(self, t, c=None, b=False): return self._paint(t, c, b)

    def bar(self, done, total, width=20):
        f = 1.0 if total <= 0 else min(1.0, max(0.0, done / total))
        n = int(round(f * width))
        return (self._paint("|", "gray") + self._paint("█" * n, "blue")
                + self._paint("░" * (width - n), "gray") + self._paint("|", "gray"))

    def _wp(self):
        if self._progress is not None:
            sys.stdout.write(CLEAR_LINE + self._progress + "\033[K")
            sys.stdout.flush()

    def _emit(self, text, color=None, min_level=1, bold=False):
        with self._lock:
            if self._level < min_level: return
            had = self._progress is not None
            if had: sys.stdout.write(CLEAR_LINE)
            sys.stdout.write(self._paint(text, color, bold) + "\n")
            if had: self._wp()
            else: sys.stdout.flush()

    def always(self, t="", bold=False): self._emit(t, None, 0, bold)
    def error(self, t): self._emit("[ОШИБКА] " + t, "red", 0, True)
    def warn(self, t): self._emit("[!] " + t, "yellow", 1)
    def info(self, t): self._emit(t, None, 1)
    def ok(self, t): self._emit("[OK] " + t, "green", 1)
    def verbose(self, t, ok=False): self._emit(t, "green" if ok else "gray", 2)
    def header(self, t): self._emit(t, self._accent, 0, True)

    def banner(self, text):
        global _LOGO_ANIMATE
        if _LOGO_ANIMATE and self.use_colors:
            _LOGO_ANIMATE = False
            try: _logo_anim(self, text); return
            except Exception: pass
        self._emit(text, self._accent, 0, True)

    def progress(self, t):
        with self._lock:
            if self._level < 1: return
            self._progress = t
            self._wp()

    def clear_progress(self):
        with self._lock:
            if self._progress is not None:
                sys.stdout.write(CLEAR_LINE); sys.stdout.flush()
                self._progress = None

    def set_level(self, l): self._level = LEVELS.get(l, 1)
    def set_colors(self, f): self.use_colors = f and sys.stdout.isatty()
    def set_accent(self, n): self._accent = n if n in COLOR_CODES else "cyan"

    def clear_screen(self):
        with self._lock:
            self._progress = None
            if os.name == "nt": os.system("cls")
            sys.stdout.write("\033[2J\033[3J\033[H"); sys.stdout.flush()

    @property
    def accent(self): return self._accent


def get_rss_mb():
    """ОЗУ программы вместе с запущенными ядрами Xray, МБ.

    Ядра - главные потребители памяти, поэтому без них цифра вводит в
    заблуждение. psutil первичен. ctypes-фолбэк обязан объявлять argtypes:
    без них GetCurrentProcess() передаётся как 32-битный c_int, хэндл
    выходит битым и GetProcessMemoryInfo молча возвращает нули ('0 МБ').
    """
    try:
        import psutil
        me = psutil.Process()
        total = me.memory_info().rss
        try:
            for ch in me.children(recursive=False):
                try: total += ch.memory_info().rss
                except psutil.Error: pass
        except psutil.Error: pass
        return total / (1024 * 1024)
    except Exception: pass
    try:
        if sys.platform == "win32":
            class PMC(ctypes.Structure):
                _fields_ = [("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong),
                            ("PeakWorkingSetSize", ctypes.c_size_t),
                            ("WorkingSetSize", ctypes.c_size_t),
                            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                            ("PagefileUsage", ctypes.c_size_t),
                            ("PeakPagefileUsage", ctypes.c_size_t)]
            m = PMC(); m.cb = ctypes.sizeof(PMC)
            psapi = ctypes.windll.psapi
            psapi.GetProcessMemoryInfo.argtypes = (
                ctypes.c_void_p, ctypes.POINTER(PMC), ctypes.c_ulong)
            psapi.GetProcessMemoryInfo.restype = ctypes.c_int
            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            if psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(),
                                          ctypes.byref(m), m.cb):
                return m.WorkingSetSize / (1024 * 1024)
        with open("/proc/self/status", encoding="ascii", errors="ignore") as f:
            for ln in f:
                if ln.startswith("VmRSS:"): return int(ln.split()[1]) / 1024.0
    except Exception: pass
    return 0.0


# ══════════════════════════════════════════════════════════════════════════════
# 3. SETTINGS, PARAM, CATEGORY
# ══════════════════════════════════════════════════════════════════════════════

TRUE_SET = {"1", "да", "д", "true", "yes", "y", "on", "вкл", "+"}
FALSE_SET = {"0", "нет", "н", "false", "no", "n", "off", "выкл", "-"}


class Param:
    __slots__ = ("key", "title", "kind", "min", "max", "choices", "labels", "hint")
    def __init__(self, key, title, kind, mn=None, mx=None, choices=None, labels=None, hint=None):
        self.key = key; self.title = title; self.kind = kind
        self.min = mn; self.max = mx
        self.choices = choices; self.labels = labels; self.hint = hint


class Category:
    __slots__ = ("title", "params")
    def __init__(self, title, params): self.title = title; self.params = params


CATEGORIES = (
    Category("Пути и файлы", (
        Param("in_path", "Входной файл", "str",
              hint="Файл со ссылками на проверку (vless://, ss://, trojan:// …), "
                   "по одной в строке. Сюда же смотрят конвейер и слежение; "
                   "обычно сюда пишет Prefilter/Cleaner."),
        Param("out_path", "Выходной файл (pass.txt)", "str",
              hint="Куда пишутся ЖИВЫЕ конфиги. Внимание: при включённом "
                   "'Очищать выход при старте' файл затирается в начале "
                   "каждого прогона. Записывается только после определения "
                   "страны (если гео включено)."),
        Param("core_path", "Путь к Xray (пусто — bin/)", "str",
              hint="Путь к своему xray.exe. Пусто — ядро берётся из bin\\ "
                   "рядом со скриптом и при необходимости скачивается/"
                   "обновляется автоматически."),
    )),
    Category("Ядро Xray", (
        Param("auto_update_core", "Автообновление ядра", "bool",
              hint="Сверять версию Xray с GitHub и автоматически скачивать "
                   "более новую (сверка кэшируется на 24 часа). Выключите, "
                   "если ядро своё (задан 'Путь к xray.exe') или интернет "
                   "ограничен."),
    )),
    Category("Производительность", (
        Param("workers", "Воркеров", "int", 1, 16,
              hint="Сколько процессов Xray работают одновременно, каждый "
                   "проверяет свой батч. Для слабого CPU (2 ядра) — 2-3, "
                   "8-поточному — 6-12. Больше не значит быстрее: перегруз "
                   "даёт ложные таймауты."),
        Param("batch_size", "Конфигов в батче", "int", 10, 200,
              hint="Сколько конфигов проверяет один процесс Xray за раз. "
                   "Меньше — чаще перезапуск ядра (медленнее, но легче для "
                   "машины); больше — быстрее, но дольше бисекция при сбое."),
        Param("timeout", "Таймаут теста, сек", "float", 3.0, 60.0,
              hint="СТРОГО сетевая часть: SOCKS5 CONNECT -> HTTP-ответ. "
                   "Запуск Xray и ожидание портов в это время не входят "
                   "(у них свой 'Ожидание старта ядра'). 8 с хватает даже "
                   "медленным живым."),
        Param("startup_timeout", "Ожидание старта ядра, сек", "int", 5, 120,
              hint="Сколько секунд ждать, пока Xray поднимет свои локальные "
                   "порты перед проверкой батча. 20 с хватает всегда."),
        Param("target_url", "URL теста", "str",
              hint="URL, который открывается через каждый прокси для проверки "
                   "живости. /generate_204 отдаёт пустой ответ 204 — идеальный "
                   "маркер. Принимается любой ответ 2xx-3xx."),
    )),
    Category("Вывод и интерфейс", (
        Param("log_level", "Логирование", "choice",
              choices=("verbose", "normal", "quiet"),
              labels=("Подробный", "Обычный", "Тихий"),
              hint="Подробный — технические детали. Обычный — прогресс и "
                   "итоги. Тихий — только ошибки и финал."),
        Param("use_colors", "Цвета", "bool",
              hint="Цвета в консоли. Выключите, если вывод пишется в файл "
                   "или отображается мусором."),
        Param("accent_color", "Акцентный цвет", "choice",
              choices=("cyan", "green", "yellow", "red", "blue", "magenta", "white"),
              labels=("Голубой", "Зелёный", "Жёлтый", "Красный",
                      "Синий", "Пурпурный", "Белый"),
              hint="Цвет заголовков, логотипа и статистики протоколов в "
                   "прогресс-баре."),
        Param("clear_screen", "Очищать консоль", "bool",
              hint="Очищать экран перед меню и прогонами. Выключите, если "
                   "нужна история прошлых прогонов."),
        Param("show_banner", "Логотип", "bool",
              hint="Логотип при старте. Свой рисунок можно положить в файл "
                   "banner.txt рядом со скриптом."),
        Param("bar_width", "Ширина бара", "int", 10, 60,
              hint="Ширина полосы прогресса в символах."),
        Param("show_bar", "Прогресс-бар", "bool",
              hint="Показывать полосу прогресса |████░░░░| в строке статуса."),
        Param("show_percent", "Проценты", "bool",
              hint="Показывать процент выполнения."),
        Param("show_counts", "Живых/мёртвых", "bool",
              hint="Показывать счётчики: ОК (живые, зелёным) и FAIL "
                   "(мёртвые, красным)."),
        Param("show_batches", "Батчи", "bool",
              hint="Показывать счётчик 'готово/всего' батчей."),
        Param("show_rate", "Скорость", "bool",
              hint="Показывать скорость проверки (конфигов в секунду)."),
        Param("show_eta", "ETA", "bool",
              hint="Показывать оценку оставшегося времени."),
        Param("show_memory", "Память", "bool",
              hint="Показывать потребление памяти программой вместе с "
                   "запущенными ядрами Xray (МБ)."),
        Param("show_protocol_stats", "Статистика протоколов", "bool",
              hint="Показывать в прогресс-баре и итогах разбивку живых по "
                   "протоколам: VLESS, SS, Trojan, Hy2, VMess."),
    )),
    Category("Поведение и результаты", (
        Param("sort_passed", "Сортировать по протоколам", "bool",
              hint="Сортировать живые в выходном файле по протоколам: "
                   "vless, vmess, trojan, ss, hysteria2. Сортировка выполняется "
                   "в конце прогона/цикла."),
        Param("overwrite_out", "Очищать выход при старте", "bool",
              hint="Затирать выходной файл в начале прогона. Выключите, "
                   "чтобы дописывать новые живые к прошлым результатам."),
        Param("stall_warn_seconds", "«Воркеры молчат», сек", "int", 30, 3600,
              hint="Если результатов нет столько секунд подряд — подсказка "
                   "на экране (часто это выделенный мышью текст в консоли, "
                   "он замораживает вывод)."),
        Param("rate_window", "Окно скорости, сек", "int", 10, 300,
              hint="За сколько секунд считать скорость 'к/с'. Больше — "
                   "стабильнее цифра, но медленнее реакция на рывки."),
        Param("progress_refresh", "Интервал перерисовки, сек", "float", 0.2, 10.0,
              hint="Как часто перерисовывать строку прогресса. 0,5-1 — "
                   "нормально; чаще — лишняя нагрузка на консоль."),
    )),
    Category("Кэш живых", (
        Param("cache_save", "Пополнять кэш живыми", "bool",
              hint="Пополнять кэш (temp/BUNKER_CHECKER/cache.txt) живыми "
                   "конфигами: кэш — память о ранее живых между прогонами "
                   "и рестартами. Мёртвые с устойчивой причиной снимаются "
                   "с кэша; таймауты и сетевые сбои кэш не трогают."),
        Param("cache_recheck", "Перепроверять кэш перед стартом", "bool",
              hint="Перед стартом перепроверять конфиги из кэша, даже если "
                   "их нет во входном файле (кэш идёт в очередь первым). "
                   "Строки входа, уже имеющиеся в кэше, из него исключаются — "
                   "каждый конфиг проверяется один раз. Выключение быстрее, "
                   "но может пропустить «умерший» конфиг навсегда. "
                   "В конвейере кэш перепроверяется в начале каждого цикла."),
    )),
    Category("Список смерти (пропуск мёртвых)", (
        Param("deadlist_enabled", "Пропускать стабильно мёртвые", "bool",
              hint="Пропускать в следующих циклах (--pipe, --watch) конфиги, "
                   "которые стабильно умирают с одной и той же устойчивой "
                   "причиной: соединение отклонено, битая ссылка, отказ TLS. "
                   "Таймауты и сетевые сбои счётчик НЕ двигают, поэтому "
                   "временно перегруженный сервер не потеряется. "
                   "В одиночном прогоне (--once) список не используется."),
        Param("deadlist_min_cycles", "Циклов до архива", "int", 2, 12,
              hint="Сколько циклов подряд конфиг должен умирать с одной и "
                   "той же устойчивой причиной, чтобы уйти в dead.txt и "
                   "больше не проверяться. 4 — проверенное значение."),
    )),
    Category("Страна выхода", (
        Param("geo_enabled", "Определять страну", "bool",
              hint="Определять страну выхода живого прокси (ip-api.com через "
                   "сам прокси, затем Cloudflare) и подписывать ссылку: "
                   "🇩🇪 Германия [#РКП]. Живые пишутся в pass.txt только "
                   "после этого шага; если гео-сервис недоступен — ссылка "
                   "пойдёт с пометкой «Неизвестный» или без страны."),
        Param("geo_cascade", "Помечать каскад", "bool",
              hint="Дополнительно определять страну входа; если вход и выход "
                   "в разных странах — пометка '🔗 Каскад'."),
        Param("geo_suffix", "Приписка", "str",
              hint="Приписка в конце имени конфига, например [#РКП]. "
                   "Пусто — без приписки."),
        Param("geo_timeout", "Таймаут гео, сек", "float", 3.0, 20.0,
              hint="Сколько секунд ждать гео-сервис. На живость не влияет: "
                   "не успели — ссылка просто без страны."),
    )),
    Category("Отчёты", (
        Param("reports_enabled", "Писать отчёты", "bool",
              hint="report.json, results.jsonl, rejected.txt пишутся в папку "
                   "'Папка отчётов' ТОЛЬКО при включённой опции. pass.txt и "
                   "dead.txt — не отчёты, они пишутся всегда. Лог "
                   "checker.log пишется всегда независимо от этой опции."),
        Param("reports_dir", "Папка отчётов", "str",
              hint="Куда класть report.json/results.jsonl/rejected.txt при "
                   "включённых отчётах. По умолчанию logs/BUNKER_CHECKER рядом "
                   "со скриптом."),
    )),
    Category("Конвейер", (
        Param("pipe_rest_minutes", "Отдых, мин", "float", 0.0, 1440.0,
              hint="Фаза отдыха конвейера: сколько минут следить за новыми "
                   "строками после опустения файла. 0 — завершать цикл сразу "
                   "после проверки. Отдых — таймер, а НЕ дедлайн: если во "
                   "время отдыха пришёл большой наплыв, он будет проверен "
                   "целиком, даже если таймер истёк."),
        Param("pipe_watch_poll", "Опрос файла при отдыхе, сек", "float", 1.0, 600.0,
              hint="Как часто во время отдыха проверять файл на новые "
                   "строки."),
        Param("pipe_clear_pass", "Очищать pass.txt после отдыха", "bool",
              hint="Очищать pass.txt в начале КАЖДОГО цикла конвейера: в нём "
                   "остаются живые только текущего цикла. Выключите, чтобы "
                   "копить за все циклы."),
    )),
    Category("Слежение", (
        Param("watch_run_on_start", "Проверять при входе", "bool",
              hint="Проверять файл сразу при входе в режим слежения, не "
                   "дожидаясь первого изменения."),
        Param("watch_poll", "Опрос, сек", "float", 0.2, 60.0,
              hint="Как часто опрашивать файл на изменения."),
        Param("watch_debounce", "Дебаунс, сек", "float", 0.0, 300.0,
              hint="Столько секунд ждать после последнего изменения файла "
                   "перед стартом проверки — файл мог ещё дописываться."),
        Param("watch_pause_after", "Пауза после прогона, сек", "float", 0.0, 600.0,
              hint="Пауза после прогона перед возвратом к слежению."),
        Param("watch_hash_check", "MD5 сверка", "bool",
              hint="Сверять MD5: если размер/дата изменились, а содержимое "
                   "то же — проверку не перезапускать. На гигантских файлах "
                   "чуть медленнее."),
    )),
)

ALL_PARAMS = {p.key: p for cat in CATEGORIES for p in cat.params}

DEFAULT_SETTINGS = {
    "in_path": "temp/prefilter.txt", "out_path": "temp/pass.txt",
    "core_path": "",
    "auto_update_core": True,
    "workers": 3, "batch_size": 200, "timeout": 8.0, "startup_timeout": 20,
    "target_url": DEFAULT_TARGET_URL,
    "log_level": "normal", "use_colors": True, "accent_color": "blue",
    "clear_screen": True, "show_banner": True, "bar_width": 20,
    "show_bar": True, "show_percent": True, "show_counts": True,
    "show_batches": True, "show_rate": True, "show_eta": True,
    "show_memory": False, "show_protocol_stats": True,
    "sort_passed": True, "overwrite_out": True,
    "stall_warn_seconds": 45, "rate_window": 30, "progress_refresh": 1.0,
    "cache_save": True, "cache_recheck": True,
    "deadlist_enabled": True, "deadlist_min_cycles": 4,
    "geo_enabled": True, "geo_cascade": True,
    "geo_suffix": "[#BUNKER]", "geo_timeout": 8.0,
    "reports_enabled": False, "reports_dir": "logs/BUNKER_CHECKER",
    "pipe_rest_minutes": 60.0, "pipe_watch_poll": 3.0, "pipe_clear_pass": True,
    "watch_run_on_start": True, "watch_poll": 2.0, "watch_debounce": 5.0,
    "watch_pause_after": 2.0, "watch_hash_check": True,
    # служебное (в меню не показывается): лимит строк входа, ставится --limit
    "limit": None,
}


class Settings:
    def __init__(self, data=None):
        object.__setattr__(self, "_data", dict(DEFAULT_SETTINGS))
        if data:
            for k, v in data.items():
                if k in DEFAULT_SETTINGS: self._data[k] = v
        self._coerce()

    def _coerce(self):
        for key, spec in ALL_PARAMS.items():
            v = self._data.get(key, DEFAULT_SETTINGS[key])
            try:
                if spec.kind == "bool":
                    v = bool(v) if not isinstance(v, str) else v.strip().lower() in TRUE_SET
                elif spec.kind == "int":
                    v = int(float(v))
                    if spec.min is not None: v = max(int(spec.min), v)
                    if spec.max is not None: v = min(int(spec.max), v)
                elif spec.kind == "float":
                    v = float(str(v).replace(",", "."))
                    if spec.min is not None: v = max(float(spec.min), v)
                    if spec.max is not None: v = min(float(spec.max), v)
                elif spec.kind == "str": v = str(v)
                elif spec.kind == "choice":
                    v = str(v)
                    if v not in (spec.choices or ()): v = str(DEFAULT_SETTINGS[key])
            except (TypeError, ValueError):
                v = DEFAULT_SETTINGS[key]
            self._data[key] = v

    def __getattr__(self, k):
        try: return object.__getattribute__(self, "_data")[k]
        except KeyError: raise AttributeError(k)

    def __setattr__(self, k, v):
        if k in DEFAULT_SETTINGS: self._data[k] = v
        else: object.__setattr__(self, k, v)

    def to_dict(self): return dict(self._data)
    def reset(self): object.__setattr__(self, "_data", dict(DEFAULT_SETTINGS))


def load_settings(path=SETTINGS_FILE):
    try:
        if path.exists():
            d = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(d, dict): return Settings(d)
    except (OSError, ValueError): pass
    return Settings()


def save_settings(s, path=SETTINGS_FILE):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(s.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


# ══════════════════════════════════════════════════════════════════════════════
# 4. SIGINT (Ctrl+C)
# ══════════════════════════════════════════════════════════════════════════════
# Первый ^C запускает штатную остановку. Пока идёт остановка, повторные ^C
# ГЛОТЯТСЯ: иначе второй ^C прилетает внутрь сохранения результатов и рвёт
# его с трассировкой.
_SIGINT_SAVED = None


def _sigint_swallow(sig, frm):
    pass


def sigint_ignore():
    global _SIGINT_SAVED
    if _SIGINT_SAVED is None:
        try:
            _SIGINT_SAVED = signal.signal(signal.SIGINT, _sigint_swallow)
        except (ValueError, OSError):
            _SIGINT_SAVED = False


def sigint_restore():
    global _SIGINT_SAVED
    if _SIGINT_SAVED is not None:
        h = signal.SIG_DFL if _SIGINT_SAVED is False else _SIGINT_SAVED
        try:
            signal.signal(signal.SIGINT, h)
        except (ValueError, OSError):
            pass
        _SIGINT_SAVED = None


# ══════════════════════════════════════════════════════════════════════════════
# 5. ПАРСЕР share-ссылок (бывший proxy_parser.py — перенесён без изменений)
# ══════════════════════════════════════════════════════════════════════════════
# Разбор не выполняет сетевых операций и не зависит от asyncio. Каждая
# функция parse_* возвращает ParsedConfig с готовым outbound для JSON-конфига
# Xray. Поддерживаются схемы: vless, vmess, trojan, ss, hysteria2/hy2.
# Неподдерживаемые конструкции (TUIC, SIP003-плагины Shadowsocks, удалённый из
# Xray 26 HTTP/2-транспорт, шифр none) помечаются UnsupportedConfig, а не
# молча пропускаются.

# Транспорты, которые умеет Xray 26.x. Старое имя "tcp" маппится в "raw".
_TRANSPORTS = {
    "": "raw",
    "tcp": "raw",
    "raw": "raw",
    "none": "raw",
    "ws": "websocket",
    "websocket": "websocket",
    "grpc": "grpc",
    "httpupgrade": "httpupgrade",
    "xhttp": "xhttp",
    "kcp": "mkcp",
    "mkcp": "mkcp",
}

# HTTP/2-транспорт удалён в Xray 26 и заменён на XHTTP stream-one. Старые
# h2-ссылки нельзя корректно проверить через XHTTP, поэтому честно помечаем их.
_REMOVED_TRANSPORTS = {"http", "h2", "h2c", "quic"}

# Xray принимает эти uTLS-отпечатки. Неизвестный отпечаток роняет загрузку
# конфига, поэтому валидируем заранее.
_FINGERPRINTS = {
    "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq",
    "random", "randomized", "unsafe",
}

# Методы Shadowsocks, которые поддерживает Xray 26.x.
_SS_METHODS = {
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-poly1305",
    "chacha20-ietf-poly1305",
    "xchacha20-poly1305",
    "xchacha20-ietf-poly1305",
}

# Длины PSK для Shadowsocks 2022.
_SS_2022_KEYLEN = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}

_VMESS_SECURITY = {"auto", "aes-128-gcm", "chacha20-poly1305", "none"}


class ConfigError(ValueError):
    """Ссылка синтаксически корректна, но не может быть собрана в outbound."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(reason if not detail else f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


class UnsupportedConfig(ConfigError):
    """Конструкция не поддерживается выбранным ядром Xray."""


@dataclass(slots=True)
class ParsedConfig:
    """Результат разбора одной share-ссылки."""

    scheme: str
    outbound: dict[str, Any]
    host: str
    port: int


# ---------------------------------------------------------------------------
# Общие утилиты
# ---------------------------------------------------------------------------

def b64decode_any(value: str) -> bytes:
    """Декодирует base64/base64url с любым padding и без него.

    Share-ссылки массово генерируются разными клиентами: одни используют
    ``+``/``/``, другие ``-``/``_``, третьи обрезают ``=``. Принимаем всё.
    """
    text = unquote(value).strip()
    text = "".join(text.split())
    if not text:
        raise ConfigError("empty_base64")
    text = text.replace("-", "+").replace("_", "/")
    text += "=" * (-len(text) % 4)
    try:
        return base64.b64decode(text, validate=False)
    except (ValueError, binascii.Error) as exc:
        raise ConfigError("bad_base64") from exc


def parse_query(raw_query: str) -> dict[str, str]:
    """Разбирает query-строку без превращения ``+`` в пробел.

    ``urllib.parse.parse_qsl`` считает ``+`` пробелом, что портит пути и
    пароли. Здесь используется ``unquote``; ключи приводятся к нижнему
    регистру, потому что разные генераторы пишут ``serviceName`` и
    ``servicename``.
    """
    result: dict[str, str] = {}
    if not raw_query:
        return result
    for part in raw_query.split("&"):
        if not part:
            continue
        key, _, value = part.partition("=")
        key = unquote(key, errors="replace").lower().strip()
        if key:
            result[key] = unquote(value, errors="replace")
    return result


def qbool(value: str | None, default: bool = False) -> bool:
    """Интерпретирует булевы значения, встречающиеся в share-ссылках."""
    if value is None or value == "":
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _raw_userinfo(split_result) -> str:
    """Возвращает userinfo до последнего ``@`` без percent-декодирования.

    ``urlsplit`` делит userinfo на username/password по первому ``:``, что
    неверно для Trojan (пароль целиком) и Hysteria2 (auth может быть
    ``user:pass``). Поэтому берём сырой кусок netloc.
    """
    netloc = split_result.netloc
    if "@" not in netloc:
        return ""
    return netloc.rsplit("@", 1)[0]


def _is_ip(host: str) -> bool:
    """True, если host — IPv4/IPv6-литерал (без квадратных скобок)."""
    candidate = host.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _host_port(split_result, *, default_port: int | None = None) -> tuple[str, int]:
    """Извлекает host/port и валидирует диапазон."""
    host = split_result.hostname
    if not host:
        raise ConfigError("missing_host")
    try:
        port = split_result.port
    except ValueError as exc:
        raise ConfigError("bad_port") from exc
    if port is None:
        if default_port is None:
            raise ConfigError("missing_port")
        port = default_port
    if not 1 <= port <= 65535:
        raise ConfigError("bad_port")
    return host, port


def _split_host_port(value: str, *, default_port: int | None = None) -> tuple[str, int]:
    """Разбирает ``host:port``, включая ``[IPv6]:port`` (для legacy SS)."""
    value = value.strip()
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            raise ConfigError("bad_ipv6")
        host = value[1:end]
        rest = value[end + 1 :]
        if rest.startswith(":"):
            rest = rest[1:]
        port_text = rest
    else:
        host, sep, port_text = value.rpartition(":")
        if not sep:
            host, port_text = value, ""
    if not host:
        raise ConfigError("missing_host")
    if port_text == "":
        if default_port is None:
            raise ConfigError("missing_port")
        port = default_port
    else:
        try:
            port = int(port_text)
        except ValueError as exc:
            raise ConfigError("bad_port") from exc
    if not 1 <= port <= 65535:
        raise ConfigError("bad_port")
    return host, port


def _normalize_fingerprint(value: str | None, *, required: bool = False) -> str:
    """Проверяет uTLS-отпечаток; неизвестный отпечаток ломает конфиг Xray.

    Обрезанные копипастой отпечатки (``firefo``, ``chrom…``) дополняются до
    единственного известного значения с таким префиксом. Отпечаток —
    клиентская подсказка, сервер его не проверяет, поэтому ошибка тут не
    может дать ложного «живого» конфига. Неоднозначный префикс
    (``rand`` → random/randomized) не дополняется.
    """
    fp = (value or "").strip()
    if not fp:
        return "chrome" if required else ""
    low = fp.lower().rstrip("…")
    if low in _FINGERPRINTS or fp.startswith("Hello"):
        return fp
    matches = [name for name in _FINGERPRINTS if name.startswith(low)]
    if len(matches) == 1:
        return matches[0]
    raise ConfigError("unknown_fingerprint", fp)


def _split_alpn(value: str | None) -> list[str]:
    """Разбивает ``h2,http/1.1`` в список, убирая пустые элементы."""
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


_XHTTP_BOOL_KEYS = {"nogrpcheader", "nossheader", "xpaddingobfsmode"}


def _normalize_json_numbers(value: Any) -> Any:
    """Нормализует ``extra`` XHTTP под строгие Go-типы Xray.

    Генераторы подписок часто сериализуют числа как ``1000000.0``, а булевы
    поля — как строки ``"true"``. Go-тип ``IntRange`` принимает только целое
    число или строку ``"1-2"``, а ``bool`` — только JSON-булево. Без этой
    нормализации Xray падает на загрузке конфига.
    """
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ConfigError("bad_xhttp_extra")
        if value.is_integer():
            return int(value)
        return value
    if isinstance(value, list):
        return [_normalize_json_numbers(item) for item in value]
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if key.lower() in _XHTTP_BOOL_KEYS and isinstance(item, str):
                lowered = item.strip().lower()
                if lowered in {"true", "false"}:
                    item = lowered == "true"
                elif lowered in {"1", "0"}:
                    item = lowered == "1"
            result[key] = _normalize_json_numbers(item)
        return result
    return value


def _pseudo_string(text: str, pos: int) -> tuple[str, int]:
    """Читает строку в кавычках (одинарных или двойных) с backslash-экранами."""
    quote = text[pos]
    pos += 1
    out: list[str] = []
    while pos < len(text):
        ch = text[pos]
        if ch == "\\" and pos + 1 < len(text):
            nxt = text[pos + 1]
            out.append({"n": "\n", "t": "\t", "r": "\r"}.get(nxt, nxt))
            pos += 2
            continue
        if ch == quote:
            return "".join(out), pos + 1
        out.append(ch)
        pos += 1
    raise ValueError("unterminated string")


def _pseudo_token_value(token: str) -> Any:
    """Интерпретирует «голый» токен питоновского словаря.

    ``True``/``False``/``None`` — литералы Python; ``30.0`` и ``0.0`` — числа
    (дробные с нулевой дробной частью Xray не принимает, их чинит
    :func:`_normalize_json_numbers`); ``64-128`` и ``100-1000`` — диапазоны,
    которые Xray ждёт именно строками.
    """
    lowered = token.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered in {"none", "null"}:
        return None
    if re.fullmatch(r"[+-]?\d+", token):
        return int(token)
    if re.fullmatch(r"[+-]?\d+\.\d*", token):
        return float(token)
    return token


def _pseudo_skip_ws(text: str, pos: int) -> int:
    while pos < len(text) and text[pos] in " \t\r\n":
        pos += 1
    return pos


def _pseudo_expr(text: str, pos: int) -> tuple[Any, int]:
    """Разбирает одно значение псевдо-JSON с позиции ``pos``."""
    pos = _pseudo_skip_ws(text, pos)
    if pos >= len(text):
        raise ValueError("unexpected end")
    ch = text[pos]

    if ch in "'\"":
        return _pseudo_string(text, pos)

    if ch == "{":
        obj: dict[str, Any] = {}
        pos += 1
        while True:
            pos = _pseudo_skip_ws(text, pos)
            if pos < len(text) and text[pos] == "}":
                return obj, pos + 1
            if pos >= len(text):
                raise ValueError("unterminated object")

            # ключ: строка в кавычках либо «голый» токен до ``=``/``:``
            if text[pos] in "'\"":
                key, pos = _pseudo_string(text, pos)
            else:
                start = pos
                while pos < len(text) and text[pos] not in "=:,}":
                    pos += 1
                key = text[start:pos].strip()
            if not key:
                raise ValueError("empty key")

            pos = _pseudo_skip_ws(text, pos)
            if pos >= len(text) or text[pos] not in "=:":
                raise ValueError("expected = or :")
            value, pos = _pseudo_expr(text, pos + 1)
            obj[key] = value

            pos = _pseudo_skip_ws(text, pos)
            if pos < len(text) and text[pos] == ",":
                pos += 1
                continue
            if pos < len(text) and text[pos] == "}":
                return obj, pos + 1
            raise ValueError("expected , or }")

    if ch == "[":
        items: list[Any] = []
        pos += 1
        while True:
            pos = _pseudo_skip_ws(text, pos)
            if pos < len(text) and text[pos] == "]":
                return items, pos + 1
            item, pos = _pseudo_expr(text, pos)
            items.append(item)
            pos = _pseudo_skip_ws(text, pos)
            if pos < len(text) and text[pos] == ",":
                pos += 1
                continue
            if pos < len(text) and text[pos] == "]":
                return items, pos + 1
            raise ValueError("expected , or ]")

    # «Голый» токен: до разделителя элемента или конца вложенности.
    start = pos
    while pos < len(text) and text[pos] not in ",}]":
        pos += 1
    token = text[start:pos].rstrip()
    if not token:
        raise ValueError("empty token")
    return _pseudo_token_value(token), pos


def _coerce_pseudo_object(text: str) -> dict[str, Any] | None:
    """Превращает питоновский словарь ``{a=1, b={c='x'}, d=True}`` в JSON-объект.

    Часть генераторов подписок пишет ``extra`` как ``repr(dict)`` или
    Clash-подобный ``{mode=stream-up, xmux={...}}`` вместо JSON. Значения
    при этом совпадают с JSON по смыслу, отличается только синтаксис.
    Возвращает ``None``, если текст не похож на такой словарь целиком.

    ``{...}`` (многоточие-плейсхолдер усечённого значения) осознанно не
    разбирается: это не словарь, а признак обрезанной ссылки.
    """
    value = text.strip()
    if len(value) < 2 or value[0] != "{" or value[-1] != "}":
        return None
    if "..." in value:
        return None
    try:
        parsed, pos = _pseudo_expr(value, 0)
    except ValueError:
        return None
    if not isinstance(parsed, dict) or value[pos:].strip():
        return None
    return parsed


def _parse_extra(value: str | None) -> dict[str, Any] | None:
    """Разбирает URL-encoded JSON из параметра XHTTP ``extra``.

    Генераторы иногда пишут ``extra=null`` — это эквивалент отсутствия
    параметра, а не ошибка. Кроме валидного JSON принимаются:

    * ``extra={`` — пустой объект (обрезанный генератором);
    * двойное URL-кодирование (``%257B...`` после первого ``unquote``);
    * ``+`` вместо пробела внутри JSON (``{"a":+1}``);
    * питоновский словарь ``{mode=stream-up, xmux={...}}`` и ``repr``-форма
      ``{'headers':{}, 'noGRPCHeader':True}``.

    Всё, что после этого не разобралось (усечённый JSON, ``{...}``),
    честно бракуется как ``bad_xhttp_extra``.
    """
    if not value or value.strip().lower() == "null":
        return None
    stripped = value.strip()
    if stripped == "{":
        return {}

    candidates = [stripped]
    if "%" in stripped:
        once = unquote(stripped)
        if once != stripped:
            candidates.append(once)
            twice = unquote(once)
            if twice != once:
                candidates.append(twice)
    plus_form = unquote_plus(stripped)
    if plus_form != stripped:
        candidates.append(plus_form)

    parsed: Any = None
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
            break
        except json.JSONDecodeError:
            continue

    if parsed is None:
        # Псевдо-словарь генератора: сначала пробуем форму, где ``+`` уже
        # превращён в пробел (разделяет элементы ровно так, как задумано).
        for candidate in ([plus_form] if plus_form != stripped else []) + candidates:
            parsed = _coerce_pseudo_object(candidate)
            if parsed is not None:
                break
    if not isinstance(parsed, dict):
        raise ConfigError("bad_xhttp_extra")
    normalized = _normalize_json_numbers(parsed)
    assert isinstance(normalized, dict)
    return normalized


def _effective_sni(sni: str, host: str, address: str) -> str:
    """Выбирает SNI: явный sni -> Host -> доменное имя сервера."""
    if sni:
        return sni
    if host and not _is_ip(host):
        return host
    if address and not _is_ip(address):
        return address
    return ""


# ---------------------------------------------------------------------------
# Построение streamSettings
# ---------------------------------------------------------------------------

def build_stream_settings(
    *,
    transport: str,
    security: str,
    address: str,
    host: str = "",
    path: str = "",
    service_name: str = "",
    mode: str = "",
    header_type: str = "",
    sni: str = "",
    fingerprint: str = "",
    alpn: str = "",
    allow_insecure: bool = False,
    reality_pbk: str = "",
    reality_sid: str = "",
    reality_spx: str = "",
    xhttp_extra: dict[str, Any] | None = None,
    ech: str = "",
    pin_sha256: str = "",
) -> dict[str, Any]:
    """Собирает ``streamSettings`` из нормализованных параметров URI.

    Здесь сосредоточена вся логика соответствия «параметр ссылки -> поле Xray»,
    чтобы VLESS/Trojan/VMess не дублировали её с расхождениями.
    """
    transport_key = (transport or "").strip().lower()
    if transport_key in _REMOVED_TRANSPORTS:
        raise UnsupportedConfig("transport_removed_in_xray26", transport_key)
    method = _TRANSPORTS.get(transport_key)
    if method is None:
        raise UnsupportedConfig("unknown_transport", transport_key)

    stream: dict[str, Any] = {"method": method}

    if method == "websocket":
        ws_path = path or "/"
        if not ws_path.startswith("/"):
            ws_path = "/" + ws_path
        ws: dict[str, Any] = {"path": ws_path}
        if host:
            ws["host"] = host
        stream["wsSettings"] = ws
    elif method == "httpupgrade":
        hu_path = path or "/"
        if not hu_path.startswith("/"):
            hu_path = "/" + hu_path
        hu: dict[str, Any] = {"path": hu_path}
        if host:
            hu["host"] = host
        stream["httpupgradeSettings"] = hu
    elif method == "grpc":
        service = service_name or path.strip("/")
        grpc: dict[str, Any] = {}
        if service:
            grpc["serviceName"] = service
        if host:
            grpc["authority"] = host
        if mode.lower() in {"multi", "gun"}:
            grpc["multiMode"] = True
        stream["grpcSettings"] = grpc
    elif method == "xhttp":
        xhttp_mode = (mode or "auto").strip().lower()
        if xhttp_mode not in {"auto", "packet-up", "stream-up", "stream-one"}:
            raise ConfigError("bad_xhttp_mode", xhttp_mode)
        xhttp: dict[str, Any] = {"path": path or "/", "mode": xhttp_mode}
        if host:
            xhttp["host"] = host
        if xhttp_extra:
            xhttp["extra"] = xhttp_extra
        stream["xhttpSettings"] = xhttp
    elif method == "mkcp":
        header = (header_type or "none").strip().lower()
        if header not in {"none", "srtp", "utp", "wechat", "dtls", "wireguard"}:
            header = "none"
        stream["kcpSettings"] = {"header": {"type": header}}
    elif method == "raw":
        header = (header_type or "").strip().lower()
        if header == "http":
            raw: dict[str, Any] = {
                "header": {
                    "type": "http",
                    "request": {"path": [path or "/"]},
                }
            }
            if host:
                raw["header"]["request"]["headers"] = {"Host": [host]}
            stream["rawSettings"] = raw

    security_key = (security or "none").strip().lower()
    if security_key in {"tls", "xtls"}:
        tls: dict[str, Any] = {}
        effective_sni = _effective_sni(sni, host, address)
        if effective_sni:
            tls["serverName"] = effective_sni
        fp = _normalize_fingerprint(fingerprint)
        if fp:
            tls["fingerprint"] = fp
        alpn_list = _split_alpn(alpn)
        if alpn_list:
            tls["alpn"] = alpn_list
        if allow_insecure:
            tls["allowInsecure"] = True
        if ech:
            tls["echConfigList"] = ech
        if pin_sha256:
            token = pin_sha256.replace(":", "").replace(" ", "")
            if not re.fullmatch(r"[0-9a-fA-F]{64}(,[0-9a-fA-F]{64})*", token):
                raise ConfigError("bad_pin_sha256")
            tls["pinnedPeerCertSha256"] = token
        stream["security"] = "tls"
        stream["tlsSettings"] = tls
    elif security_key == "reality":
        if method not in {"raw", "xhttp", "grpc"}:
            raise UnsupportedConfig("reality_requires_raw_xhttp_grpc", method)
        if not reality_pbk:
            raise ConfigError("reality_missing_pbk")
        reality_sni = sni or _effective_sni("", host, address) or address
        if not reality_sni:
            raise ConfigError("reality_missing_sni")
        sid = (reality_sid or "").strip()
        if sid:
            # Спам-генераторы клеят рекламу в хвост shortId
            # (sid=1a0ec8752eeaf912%40ThePackageCom). REALITY shortId — hex до
            # 16 символов, поэтому ведущий hex-префикс — это сам sid, хвост
            # мусорный. Ошибка на неправильном sid — сетевой отказ сервера,
            # а не ложный «живой».
            hex_prefix = re.match(r"^[0-9a-fA-F]{2,16}", sid)
            if hex_prefix and hex_prefix.group(0) != sid:
                sid = hex_prefix.group(0)
            if not re.fullmatch(r"[0-9a-fA-F]{2,16}", sid) or len(sid) % 2:
                raise ConfigError("bad_reality_short_id")
        stream["security"] = "reality"
        spider = reality_spx or "/"
        # spiderX — клиентский путь fallback-браузера, сервер его не
        # проверяет; Xray требует вести его со слэша.
        if not spider.startswith("/"):
            spider = "/" + spider
        stream["realitySettings"] = {
            "serverName": reality_sni,
            "fingerprint": _normalize_fingerprint(fingerprint, required=True),
            "password": reality_pbk,
            "shortId": sid,
            "spiderX": spider,
        }
    elif security_key in {"", "none"}:
        pass
    else:
        raise ConfigError("unknown_security", security_key)

    return stream


# ---------------------------------------------------------------------------
# VLESS / Trojan
# ---------------------------------------------------------------------------

def _common_query(uri: str) -> tuple[Any, dict[str, str]]:
    """Возвращает результат urlsplit и нормализованный query."""
    try:
        split_result = urlsplit(uri)
    except ValueError as exc:
        raise ConfigError("bad_uri") from exc
    return split_result, parse_query(split_result.query)


def parse_vless(uri: str) -> ParsedConfig:
    """VLESS: ``vless://uuid@host:port?security=tls&type=ws...#name``."""
    split_result, q = _common_query(uri)
    host, port = _host_port(split_result, default_port=443)
    user_id = unquote(_raw_userinfo(split_result)).strip()
    if not user_id:
        raise ConfigError("vless_missing_id")
    # Генераторы спам-каналов многократно URL-кодируют id: пользователь
    # получает ``vless://%2554%2565...`` и ядро падает на «invalid UUID».
    # UUID/произвольные id не содержат «%», поэтому повторное декодирование
    # безопасно и возвращает ссылку к исходному смыслу.
    for _ in range(3):
        if "%" not in user_id:
            break
        try:
            decoded = unquote(user_id, errors="strict")
        except UnicodeDecodeError:
            break
        if decoded == user_id:
            break
        user_id = decoded.strip()

    security = (q.get("security") or "").strip()
    if not security:
        security = "tls" if qbool(q.get("tls")) else "none"
    transport = q.get("type") or q.get("net") or "tcp"
    flow = (q.get("flow") or "").strip()
    # Генераторы клеят в flow мусор: дубль суффикса, имя канала через «#»/«@»,
    # опечатки. Значение flow сервер не проверяет по строке — но неверный flow
    # даёт сетевой отказ, поэтому нормализуем только очевидные случаи.
    if flow.endswith("-udp443-udp443"):
        flow = flow[: -len("-udp443")]
    for sep in ("#", "@"):
        if sep in flow:
            flow = flow.partition(sep)[0].strip()
    if flow == "xtxts-rprx-vision":
        flow = "xtls-rprx-vision"

    settings: dict[str, Any] = {
        "address": host,
        "port": port,
        "id": user_id,
        "encryption": q.get("encryption") or "none",
    }
    packet_encoding = (q.get("packetencoding") or "").strip().lower()
    if packet_encoding in {"xudp", "packetaddr"}:
        settings["packetEncoding"] = packet_encoding
    if flow:
        if transport.strip().lower() not in {"tcp", "raw", ""}:
            raise ConfigError("flow_requires_raw")
        if security.lower() not in {"tls", "reality"}:
            raise ConfigError("flow_requires_tls_or_reality")
        settings["flow"] = flow

    stream = build_stream_settings(
        transport=transport,
        security=security,
        address=host,
        host=q.get("host", ""),
        path=q.get("path", ""),
        service_name=q.get("servicename", ""),
        mode=q.get("mode", ""),
        header_type=q.get("headertype", ""),
        sni=q.get("sni", ""),
        fingerprint=q.get("fp", ""),
        alpn=q.get("alpn", ""),
        allow_insecure=qbool(q.get("allowinsecure") or q.get("insecure")),
        reality_pbk=q.get("pbk", ""),
        reality_sid=q.get("sid", ""),
        reality_spx=q.get("spx", ""),
        xhttp_extra=_parse_extra(q.get("extra")),
        ech=q.get("ech", ""),
        pin_sha256=q.get("pinsha256") or q.get("pinnedpeercertsha256") or "",
    )
    return ParsedConfig(
        scheme="vless",
        outbound={"protocol": "vless", "settings": settings, "streamSettings": stream},
        host=host,
        port=port,
    )


def parse_trojan(uri: str) -> ParsedConfig:
    """Trojan: ``trojan://password@host:port?security=tls&type=ws...#name``.

    Пароль берётся из всего userinfo (может содержать ``:``), а не из
    ``split_result.username``.
    """
    split_result, q = _common_query(uri)
    host, port = _host_port(split_result, default_port=443)
    password = unquote(_raw_userinfo(split_result))
    if not password:
        raise ConfigError("trojan_missing_password")

    security = (q.get("security") or "").strip() or "tls"
    transport = q.get("type") or q.get("net") or "tcp"

    stream = build_stream_settings(
        transport=transport,
        security=security,
        address=host,
        host=q.get("host", ""),
        path=q.get("path", ""),
        service_name=q.get("servicename", ""),
        mode=q.get("mode", ""),
        header_type=q.get("headertype", ""),
        sni=q.get("sni", ""),
        fingerprint=q.get("fp", ""),
        alpn=q.get("alpn", ""),
        allow_insecure=qbool(q.get("allowinsecure") or q.get("insecure")),
        reality_pbk=q.get("pbk", ""),
        reality_sid=q.get("sid", ""),
        reality_spx=q.get("spx", ""),
        xhttp_extra=_parse_extra(q.get("extra")),
        ech=q.get("ech", ""),
        pin_sha256=q.get("pinsha256") or q.get("pinnedpeercertsha256") or "",
    )
    return ParsedConfig(
        scheme="trojan",
        outbound={
            "protocol": "trojan",
            "settings": {"address": host, "port": port, "password": password},
            "streamSettings": stream,
        },
        host=host,
        port=port,
    )


# ---------------------------------------------------------------------------
# VMess
# ---------------------------------------------------------------------------

def parse_vmess(uri: str) -> ParsedConfig:
    """VMess: ``vmess://base64(JSON)``.

    В JSON ``security`` — это метод шифрования VMess (``scy``), а TLS
    описывается отдельным полем ``tls``. Эти два поля легко перепутать.
    """
    body = uri[8:]
    try:
        raw_json = b64decode_any(body).decode("utf-8-sig")
        obj = json.loads(raw_json)
    except ConfigError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError("bad_vmess_json") from exc
    if not isinstance(obj, dict):
        raise ConfigError("bad_vmess_json")

    host = str(obj.get("add") or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host:
        raise ConfigError("vmess_missing_address")
    try:
        port = int(str(obj.get("port") or "0").strip())
    except ValueError as exc:
        raise ConfigError("bad_port") from exc
    if not 1 <= port <= 65535:
        raise ConfigError("bad_port")

    user_id = str(obj.get("id") or "").strip()
    if not user_id:
        raise ConfigError("vmess_missing_id")

    method = str(obj.get("scy") or "auto").strip().lower()
    # Генераторы пишут в scy мусор: null/zero/ TLS-флаги. Неверный scy даёт
    # отказ сервера (не ложный «живой»), поэтому нормализуем только очевидное.
    if method in {"", "null"}:
        method = "auto"
    elif method == "zero":
        method = "none"
    elif method in {"tls", "true"}:
        method = "auto"
    if method not in _VMESS_SECURITY:
        raise UnsupportedConfig("vmess_security_unsupported", method)

    transport = str(obj.get("net") or "tcp").strip().lower()
    tls_mode = str(obj.get("tls") or "").strip().lower()
    if tls_mode in {"tls", "xtls", "true", "1"}:
        security = "tls"
    elif tls_mode == "reality":
        security = "reality"
    elif tls_mode in {"", "none", "false", "0"}:
        security = "none"
    elif tls_mode in {"aes-128-gcm", "chacha20-poly1305"}:
        # Часть генераторов кладёт шифр VMess в поле tls (предназначено для
        # tls/none): net=tcp, sni пустой — это plaintext-конфиг, шифр — scy.
        if method in {"", "auto"}:
            method = tls_mode
        security = "none"
    elif tls_mode == "auto":
        # Некоторые клиенты пишут tls="auto" вместо явного TLS/none. Xray
        # такого значения не знает. SNI или стандартный TLS-порт — достаточно
        # сильный признак TLS; иначе оставляем plaintext.
        sni_value = str(obj.get("sni") or "").strip()
        security = "tls" if sni_value or port in {443, 8443} else "none"
    else:
        raise ConfigError("vmess_bad_tls", tls_mode)

    alpn_value = obj.get("alpn") or ""
    if isinstance(alpn_value, list):
        alpn_value = ",".join(str(item) for item in alpn_value)

    stream = build_stream_settings(
        transport=transport,
        security=security,
        address=host,
        host=str(obj.get("host") or ""),
        path=str(obj.get("path") or ""),
        service_name=str(obj.get("serviceName") or ""),
        mode=str(obj.get("mode") or ""),
        header_type=str(obj.get("type") or ""),
        sni=str(obj.get("sni") or ""),
        fingerprint=str(obj.get("fp") or ""),
        alpn=str(alpn_value),
        allow_insecure=any(
            qbool(str(obj.get(key) or ""))
            for key in ("allowInsecure", "allowinsecure", "insecure", "skip-cert-verify")
        ),
        reality_pbk=str(obj.get("pbk") or ""),
        reality_sid=str(obj.get("sid") or ""),
        reality_spx=str(obj.get("spx") or ""),
        xhttp_extra=_parse_extra(str(obj.get("extra"))) if obj.get("extra") else None,
        ech=str(obj.get("ech") or ""),
        pin_sha256=str(obj.get("pinSHA256") or obj.get("pinnedPeerCertSha256") or ""),
    )
    settings: dict[str, Any] = {
        "address": host,
        "port": port,
        "id": user_id,
        "security": method,
    }
    packet_encoding = str(obj.get("packetEncoding") or "").strip().lower()
    if packet_encoding in {"xudp", "packetaddr"}:
        settings["packetEncoding"] = packet_encoding
    return ParsedConfig(
        scheme="vmess",
        outbound={
            "protocol": "vmess",
            "settings": settings,
            "streamSettings": stream,
        },
        host=host,
        port=port,
    )


# ---------------------------------------------------------------------------
# Shadowsocks
# ---------------------------------------------------------------------------

def _decode_ss_credentials(userinfo: str) -> tuple[str, str]:
    """Декодирует SIP002 userinfo ``base64(method:password)``.

    Поддерживается и редко встречающийся незакодированный вариант
    ``method:password``. Пароль может содержать ``:`` — делим только по
    первому двоеточию.
    """
    raw = unquote(userinfo).strip()
    if not raw:
        raise ConfigError("ss_missing_credentials")

    decoded: str | None = None
    try:
        candidate = b64decode_any(raw).decode("utf-8")
        if ":" in candidate:
            decoded = candidate
    except (ConfigError, UnicodeDecodeError):
        decoded = None

    if decoded is None:
        if ":" in raw:
            decoded = raw
        else:
            raise ConfigError("ss_bad_credentials")

    method, _, password = decoded.partition(":")
    method = method.strip().lower()
    if not method:
        raise ConfigError("ss_missing_method")
    if not password:
        raise ConfigError("ss_missing_password")
    if method.startswith("2022-"):
        # Встречаются ссылки, где base64-ключ SS2022 дополнительно
        # URL-кодирован (%2B/%3D). Xray ждёт уже раскодированный ключ.
        password = unquote(password)
    return method, password


def parse_ss(uri: str) -> ParsedConfig:
    """Shadowsocks SIP002 и legacy-формат.

    SIP002: ``ss://base64(method:password)@host:port?plugin=...#name``.
    Legacy: ``ss://base64(method:password@host:port)#name``.
    """
    split_result, q = _common_query(uri)
    plugin = q.get("plugin", "").strip()
    if plugin:
        # Xray-core не реализует SIP003-плагины (obfs-local, v2ray-plugin).
        # Проверять такой конфиг без плагина означало бы ложный результат.
        raise UnsupportedConfig("ss_plugin_not_supported_by_xray", plugin.split(";")[0])

    userinfo = _raw_userinfo(split_result)
    host = split_result.hostname
    port: int | None
    try:
        port = split_result.port
    except ValueError as exc:
        raise ConfigError("bad_port") from exc

    if userinfo and host:
        method, password = _decode_ss_credentials(userinfo)
        if port is None:
            raise ConfigError("missing_port")
    else:
        # Legacy: весь body — base64 от "method:password@host:port".
        body = uri[5:].split("#", 1)[0].split("?", 1)[0]
        try:
            decoded = b64decode_any(body).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ConfigError("ss_bad_legacy_base64") from exc
        match = re.match(r"^(?P<method>[^:]+):(?P<password>.+)@(?P<hostport>.+)$", decoded)
        if not match:
            raise ConfigError("ss_bad_legacy_base64")
        method = match.group("method").strip().lower()
        password = match.group("password")
        host, port = _split_host_port(match.group("hostport"))
        if not password:
            raise ConfigError("ss_missing_password")

    if method == "none":
        # Xray 26 отвергает cipher "none" ("unknown cipher method: none").
        raise UnsupportedConfig("ss_none_cipher_not_supported")
    if method not in _SS_METHODS:
        raise UnsupportedConfig("ss_cipher_unsupported", method)

    if method in _SS_2022_KEYLEN:
        # Shadowsocks 2022 допускает multi-user формат
        # password = "server_psk:user_psk" (двоеточие внутри PSK-строки).
        # Xray принимает обе формы, поэтому проверяем каждую часть.
        expected = _SS_2022_KEYLEN[method]
        for part in password.split(":"):
            if not part:
                raise ConfigError("ss_2022_bad_key")
            try:
                key = b64decode_any(part)
            except ConfigError as exc:
                raise ConfigError("ss_2022_bad_key") from exc
            if len(key) != expected:
                raise ConfigError(
                    "ss_2022_bad_key_length",
                    f"{len(key)} != {expected}",
                )

    if not 1 <= int(port) <= 65535:
        raise ConfigError("bad_port")

    return ParsedConfig(
        scheme="ss",
        outbound={
            "protocol": "shadowsocks",
            "settings": {
                "address": host,
                "port": int(port),
                "method": method,
                "password": password,
            },
            "streamSettings": {"method": "raw"},
        },
        host=host,
        port=int(port),
    )


# ---------------------------------------------------------------------------
# Hysteria2
# ---------------------------------------------------------------------------

def _parse_hy2_endpoint(netloc: str) -> tuple[str, str, int]:
    """Разбирает host[:port] с поддержкой multi-port ``443,5000-6000``.

    ``urlsplit().port`` падает на запятой, поэтому endpoint разбирается вручную.
    Возвращает (host, строка_портов, первый_порт).
    """
    hostport = netloc.rsplit("@", 1)[-1]
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0:
            raise ConfigError("bad_ipv6")
        host = hostport[1:end]
        rest = hostport[end + 1 :]
        ports = rest[1:] if rest.startswith(":") else ""
    else:
        host, sep, ports = hostport.rpartition(":")
        if not sep:
            host, ports = hostport, ""

    if not host:
        raise ConfigError("missing_host")
    if not ports:
        ports = "443"
    if not re.fullmatch(r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*", ports):
        raise ConfigError("bad_port", ports)

    first = ports.split(",", 1)[0].split("-", 1)[0]
    try:
        port = int(first)
    except ValueError as exc:
        raise ConfigError("bad_port") from exc
    if not 1 <= port <= 65535:
        raise ConfigError("bad_port")
    return host, ports, port


def parse_hysteria2(uri: str) -> ParsedConfig:
    """Hysteria2: ``hysteria2://auth@host:port/?insecure=1&obfs=...#name``.

    В Xray 26 это outbound ``protocol: hysteria`` + транспорт ``hysteria``:
    параметры версии/auth лежат в ``settings`` и ``streamSettings.hysteriaSettings``,
    TLS — в ``tlsSettings``, obfs salamander/gecko — в ``finalmask.udp``.
    """
    split_result, q = _common_query(uri)
    host, ports, port = _parse_hy2_endpoint(split_result.netloc)
    auth = unquote(_raw_userinfo(split_result))

    sni = q.get("sni") or host
    alpn_value = q.get("alpn") or "h3"
    insecure = qbool(q.get("insecure"))

    tls: dict[str, Any] = {"serverName": sni}
    alpn_list = _split_alpn(alpn_value)
    if alpn_list:
        tls["alpn"] = alpn_list
    if insecure:
        tls["allowInsecure"] = True
    if q.get("ech"):
        tls["echConfigList"] = q["ech"]

    pin = q.get("pinsha256") or q.get("pin_sha256") or ""
    if pin:
        token = pin.replace(":", "").replace(" ", "")
        if not re.fullmatch(r"[0-9a-fA-F]{64}(,[0-9a-fA-F]{64})*", token):
            raise ConfigError("bad_pin_sha256")
        tls["pinnedPeerCertSha256"] = token

    stream: dict[str, Any] = {
        "method": "hysteria",
        "security": "tls",
        "tlsSettings": tls,
        "hysteriaSettings": {"version": 2, "auth": auth},
    }

    obfs = (q.get("obfs") or "").strip().lower()
    if obfs:
        if obfs not in {"salamander", "gecko"}:
            raise UnsupportedConfig("hy2_unknown_obfs", obfs)
        obfs_password = (
            q.get("obfs-password")
            or q.get("obfspassword")
            or q.get("obfs_password")
            or ""
        )
        if not obfs_password:
            raise ConfigError("hy2_missing_obfs_password")
        obfs_settings: dict[str, Any] = {"password": obfs_password}
        if obfs == "gecko":
            # В Xray Gecko включается не отдельным type, а непустым packetSize
            # у salamander. Диапазон по умолчанию соответствует Hysteria 2.
            low_text = q.get("obfs-min-packet-size") or "512"
            high_text = q.get("obfs-max-packet-size") or "1200"
            try:
                low, high = int(low_text), int(high_text)
            except ValueError as exc:
                raise ConfigError("hy2_bad_gecko_packet_size") from exc
            if not (1 <= low <= high <= 2048):
                raise ConfigError("hy2_bad_gecko_packet_size")
            obfs_settings["packetSize"] = f"{low}-{high}"
        stream["finalmask"] = {
            "udp": [{"type": "salamander", "settings": obfs_settings}]
        }

    hopping = "," in ports or "-" in ports
    if hopping:
        try:
            interval = int(q.get("hop_interval") or q.get("hopinterval") or "30")
        except ValueError:
            interval = 30
        interval = max(5, interval)
        finalmask = stream.setdefault("finalmask", {})
        finalmask["quicParams"] = {
            "udpHop": {"ports": ports, "interval": interval}
        }

    return ParsedConfig(
        scheme="hysteria2",
        outbound={
            "protocol": "hysteria",
            "settings": {"version": 2, "address": host, "port": port},
            "streamSettings": stream,
        },
        host=host,
        port=port,
    )


# ---------------------------------------------------------------------------
# Диспетчер
# ---------------------------------------------------------------------------

def parse_uri(uri: str) -> ParsedConfig:
    """Разбирает одну share-ссылку и возвращает готовый outbound.

    Бросает :class:`ConfigError` / :class:`UnsupportedConfig`; вызывающая
    сторона обязана обработать ошибку на уровне строки, не роняя батч.
    """
    value = uri.strip()
    if not value:
        raise ConfigError("empty_line")
    match = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*)://", value)
    if not match:
        raise ConfigError("not_a_uri")
    scheme = match.group(1).lower()

    if scheme == "vless":
        return parse_vless(value)
    if scheme == "vmess":
        return parse_vmess(value)
    if scheme == "trojan":
        return parse_trojan(value)
    if scheme == "ss":
        return parse_ss(value)
    if scheme in {"hysteria2", "hy2"}:
        return parse_hysteria2(value)
    if scheme == "tuic":
        raise UnsupportedConfig("scheme_tuic_not_supported_by_xray")
    raise UnsupportedConfig("unknown_scheme", scheme)


# ══════════════════════════════════════════════════════════════════════════════
# 6. XRAYMANAGER + PROCESSTRACKER (бывший xray_manager.py — без изменений)
# ══════════════════════════════════════════════════════════════════════════════
# Только бинарник ядра: последний релиз через redirect /releases/latest
# (GitHub API отдаёт 403 без токена), скачивание Xray-windows-64.zip + .dgst,
# сверка SHA2-256, атомарная замена bin/xray.exe, кэш проверки версии на 24 ч,
# health-check через `xray run -test`, уборка временных файлов и процессов
# аварийно завершённого предыдущего запуска. Сетевые операции синхронные —
# вызывающая сторона запускает ensure() в отдельном потоке.


def _norm_version(value: str) -> str:
    """Нормализует ``v26.10.31`` и ``26.10.31`` к одному виду."""
    return value.strip().lstrip("vV")


def _version_tuple(value: str) -> tuple[int, int, int]:
    parts = _norm_version(value).split(".")
    numbers: list[int] = []
    for part in parts[:3]:
        digits = re.match(r"\d+", part)
        numbers.append(int(digits.group(0)) if digits else 0)
    while len(numbers) < 3:
        numbers.append(0)
    return tuple(numbers[:3])  # type: ignore[return-value]


def _creation_flags() -> int:
    return CREATE_NO_WINDOW


def _run_hidden(args: list[str], *, timeout: float) -> subprocess.CompletedProcess[bytes]:
    """Запускает процесс без окна и без унаследованных дескрипторов."""
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = _creation_flags()
    return subprocess.run(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=timeout, check=False, **kwargs,
    )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


class XrayError(RuntimeError):
    """Не удалось получить или проверить рабочий бинарник Xray."""


@dataclass(slots=True)
class XrayInfo:
    path: Path
    version: str
    tag: str
    updated: bool


def parse_dgst(text: str) -> str:
    """Извлекает SHA2-256 из ``.dgst``-файла Xray.

    Формат, который публикует Xray:
    ``SHA2-256(Xray-windows-64.zip)= 2e04...``. На всякий случай принимаем и
    формат ``sha256sum`` (голый hex + имя файла).
    """
    match = _SHA256_RE.search(text)
    if not match:
        raise XrayError("в .dgst не найден SHA2-256")
    return match.group(1).lower()


class ProcessTracker:
    """Реестр PID Xray, переживающий падение процесса-менеджера.

    Перед запуском нового прогона :meth:`reap` завершает только те процессы,
    которые действительно являются ``xray.exe`` и время создания которых
    совпадает с сохранённым. Это защищает от убийства чужого процесса при
    переиспользовании PID.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def _read(self) -> list[dict[str, Any]]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        if not isinstance(data, list):
            return []
        return [item for item in data if isinstance(item, dict) and isinstance(item.get("pid"), int)]

    def register(self, pid: int, create_time: float | None = None) -> None:
        if create_time is None and psutil is not None:
            try:
                create_time = psutil.Process(pid).create_time()
            except (psutil.Error, OSError):
                create_time = None
        with self._lock:
            entries = [item for item in self._read() if item.get("pid") != pid]
            entries.append({"pid": pid, "create_time": create_time, "registered_at": time.time()})
            try:
                _atomic_write_json(self.path, entries)
            except OSError:
                log.debug("не удалось обновить %s", self.path, exc_info=True)

    def unregister(self, pid: int) -> None:
        with self._lock:
            entries = [item for item in self._read() if item.get("pid") != pid]
            try:
                if entries:
                    _atomic_write_json(self.path, entries)
                else:
                    self.path.unlink(missing_ok=True)
            except OSError:
                log.debug("не удалось обновить %s", self.path, exc_info=True)

    def reap(self) -> list[int]:
        """Завершает оставшиеся от прошлого запуска процессы Xray."""
        entries = self._read()
        killed: list[int] = []
        if not entries:
            self.path.unlink(missing_ok=True)
            return killed
        if psutil is None:
            log.warning("psutil не установлен, не могу безопасно проверить старые PID")
            return killed
        for entry in entries:
            pid = entry["pid"]
            expected_ctime = entry.get("create_time")
            try:
                proc = psutil.Process(pid)
                if expected_ctime is not None and abs(proc.create_time() - float(expected_ctime)) > 1.5:
                    continue
                if proc.name().lower() not in {"xray.exe", "xray"}:
                    continue
                log.warning("завершаю оставшийся процесс Xray PID=%s", pid)
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except psutil.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
                killed.append(pid)
            except (psutil.Error, OSError, ValueError):
                continue
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass
        return killed

    def kill_all(self) -> list[int]:
        """Аварийно завершает ВСЕ зарегистрированные процессы (путь Ctrl+C).

        В отличие от reap() не ждём вежливого завершения: TerminateProcess
        сразу, реестр очищается. Вызывается первым делом при остановке с
        обратной связью: мгновенно освобождает CPU (под голодом которого
        штатная очистка растягивается на минуты) и не оставляет сирот
        после закрытия окна. Те же проверки безопасности: имя xray.exe и
        время создания.
        """
        entries = self._read()
        killed: list[int] = []
        if not entries:
            self.path.unlink(missing_ok=True)
            return killed
        if psutil is None:
            log.warning("psutil не установлен, аварийный килл невозможен")
            return killed
        for entry in entries:
            pid = entry["pid"]
            expected_ctime = entry.get("create_time")
            try:
                proc = psutil.Process(pid)
                if expected_ctime is not None and abs(proc.create_time() - float(expected_ctime)) > 1.5:
                    continue
                if proc.name().lower() not in {"xray.exe", "xray"}:
                    continue
                proc.kill()
                try:
                    proc.wait(timeout=1.0)
                except psutil.TimeoutExpired:
                    pass
                killed.append(pid)
            except (psutil.Error, OSError, ValueError):
                continue
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass
        return killed


class XrayManager:
    def __init__(
        self,
        base_dir: Path,
        temp_dir: Path,
        *,
        no_update: bool = False,
        network_timeout: float = 60.0,
        download_timeout: float = 180.0,
        tracker: ProcessTracker | None = None,
    ) -> None:
        self.base_dir = base_dir
        self.bin_dir = base_dir / "bin"
        self.temp_dir = temp_dir
        self.path = self.bin_dir / XRAY_BINARY
        self.cache_path = self.bin_dir / "xray.version.json"
        self.no_update = no_update
        self.network_timeout = network_timeout
        self.download_timeout = download_timeout
        self.tracker = tracker or ProcessTracker(temp_dir / "xray.pids.json")

    # ------------------------------------------------------------------
    # Публичный API
    # ------------------------------------------------------------------
    def ensure(self) -> XrayInfo:
        """Возвращает рабочий Xray, скачивая/обновляя его при необходимости."""
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        self.temp_dir.mkdir(parents=True, exist_ok=True)

        installed = self.detect_version() if self.path.exists() else None
        if installed:
            log.info("найден Xray %s: %s", installed, self.path)
        else:
            log.info("Xray не найден, потребуется загрузка")

        if installed and self.no_update:
            self.health_check()
            return XrayInfo(self.path, installed, f"v{installed}", False)

        cache = self._read_cache()
        now = time.time()
        if installed and cache and now - float(cache.get("checked_at", 0)) < 24 * 3600:
            if _norm_version(str(cache.get("tag", ""))) == installed:
                log.info("версия проверена менее 24 ч назад, обновление не требуется")
                self.health_check()
                return XrayInfo(self.path, installed, str(cache.get("tag", f"v{installed}")), False)

        try:
            tag = self.resolve_latest_tag()
        except Exception as exc:  # network/DNS/TLS
            if installed:
                log.warning("не удалось узнать последнюю версию (%s); использую установленную %s", exc, installed)
                self.health_check()
                return XrayInfo(self.path, installed, f"v{installed}", False)
            raise XrayError(f"не удалось определить последнюю версию Xray: {exc}") from exc

        log.info("последний релиз Xray: %s", tag)
        if installed and _version_tuple(installed) >= _version_tuple(tag):
            log.info("установленная версия %s не старше %s, обновление не нужно", installed, tag)
            self._write_cache(tag, installed)
            self.health_check()
            return XrayInfo(self.path, installed, tag, False)

        updated = self.download_and_install(tag)
        version = self.detect_version()
        if not version:
            raise XrayError("после установки Xray не запускается")
        self.health_check()
        self._write_cache(tag, version)
        return XrayInfo(self.path, version, tag, updated)

    def detect_version(self) -> str | None:
        if not self.path.exists():
            return None
        try:
            result = _run_hidden([str(self.path), "version"], timeout=20.0)
        except (OSError, subprocess.SubprocessError):
            return None
        text = (result.stdout or b"").decode("utf-8", "replace")
        match = _VERSION_RE.search(text)
        if not match:
            text += (result.stderr or b"").decode("utf-8", "replace")
            match = _VERSION_RE.search(text)
        return match.group(1) if match else None

    def resolve_latest_tag(self) -> str:
        """Определяет тег последнего релиза без GitHub API."""
        conn = http.client.HTTPSConnection("github.com", timeout=self.network_timeout)
        try:
            conn.request(
                "GET",
                "/XTLS/Xray-core/releases/latest",
                headers={"User-Agent": USER_AGENT, "Accept": "text/html"},
            )
            response = conn.getresponse()
            location = response.getheader("Location") or ""
            match = _TAG_RE.search(location)
            if match:
                return match.group(1)
            # Если GitHub вернул 200 (например, из кэша), ищем ссылку в HTML.
            body = response.read(512 * 1024).decode("utf-8", "replace")
            match = _TAG_RE.search(body)
            if match:
                return match.group(1)
            raise XrayError(f"не найден тег релиза (HTTP {response.status})")
        finally:
            conn.close()

    def download_and_install(self, tag: str) -> bool:
        url = DOWNLOAD_URL.format(tag=tag, asset=ASSET_NAME)
        dgst_url = url + ".dgst"
        zip_path = self.bin_dir / f".{ASSET_NAME}.{os.getpid()}.part"
        extract_dir = self.bin_dir / f".extract-{os.getpid()}"
        staging = self.bin_dir / f".{XRAY_BINARY}-{os.getpid()}.part"
        try:
            log.info("скачиваю %s", url)
            self._download(url, zip_path)
            log.info("скачиваю контрольную сумму %s", dgst_url)
            expected = parse_dgst(self._fetch_text(dgst_url))
            actual = _sha256_file(zip_path)
            if actual != expected:
                raise XrayError(f"SHA2-256 не совпала: ожидалось {expected}, получено {actual}")
            log.info("SHA2-256 подтверждена: %s", actual)

            extract_dir.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(zip_path) as archive:
                wanted = XRAY_BINARY.lower()
                names = [name for name in archive.namelist()
                         if Path(name).name.lower() in {wanted, "xray", "xray.exe"}]
                if not names:
                    raise XrayError(f"в архиве нет исполняемого файла {XRAY_BINARY}")
                archive.extract(names[0], extract_dir)
            candidate = extract_dir / names[0]
            if candidate.stat().st_size < 1_000_000:
                raise XrayError("xray.exe подозрительно мал")

            self.bin_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(candidate, staging)
            if os.name != "nt":
                staging.chmod(staging.stat().st_mode | 0o111)
            try:
                os.replace(staging, self.path)
            except PermissionError:
                # На Windows работающий exe нельзя заменить. Процессов быть не
                # должно, но на всякий случай даём понятную ошибку.
                raise XrayError("не удалось заменить xray.exe: файл занят другим процессом")
            log.info("установлен %s", self.path)
            return True
        finally:
            zip_path.unlink(missing_ok=True)
            shutil.rmtree(extract_dir, ignore_errors=True)
            staging.unlink(missing_ok=True)

    def health_check(self) -> None:
        """Проверяет, что бинарник запускается и принимает минимальный конфиг."""
        version = self.detect_version()
        if not version:
            raise XrayError("Xray не отвечает на 'xray version'")

        config_path = self.temp_dir / f"xray-health-{os.getpid()}.json"
        payload = {
            "log": {"loglevel": "none"},
            "inbounds": [
                {
                    "listen": "127.0.0.1",
                    "port": 1080,
                    "protocol": "socks",
                    "settings": {"auth": "noauth", "udp": False},
                }
            ],
            "outbounds": [{"protocol": "freedom"}],
        }
        try:
            config_path.write_text(json.dumps(payload), encoding="utf-8")
            result = _run_hidden(
                [str(self.path), "run", "-test", "-c", str(config_path)],
                timeout=30.0,
            )
            if result.returncode != 0:
                detail = (result.stderr or result.stdout or b"").decode("utf-8", "replace")
                raise XrayError(f"health-check Xray не прошёл: {detail[-800:]}")
        except subprocess.TimeoutExpired as exc:
            raise XrayError("health-check Xray завис") from exc
        finally:
            config_path.unlink(missing_ok=True)
        log.info("health-check пройден: Xray %s", version)

    def cleanup_stale_temp(self, *, max_age: float = 3600.0) -> list[str]:
        """Удаляет временные файлы прошлых аварийных запусков."""
        removed: list[str] = []
        if not self.temp_dir.exists():
            return removed
        patterns = ("xray-batch-*.json", "xray-batch-*.err", "xray-health-*.json")
        now = time.time()
        for pattern in patterns:
            for path in self.temp_dir.glob(pattern):
                try:
                    if now - path.stat().st_mtime < max_age:
                        continue
                    path.unlink(missing_ok=True)
                    removed.append(str(path))
                except OSError:
                    log.debug("не удалось удалить %s", path, exc_info=True)
        if removed:
            log.warning("удалены старые временные файлы: %s", ", ".join(removed))
        return removed

    def install_from_file(self, source: Path) -> None:
        """Устанавливает заранее скачанный бинарник (используется в тестах)."""
        if not source.exists():
            raise XrayError(f"нет файла {source}")
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        staging = self.bin_dir / f".{XRAY_BINARY}-{os.getpid()}.part"
        shutil.copy2(source, staging)
        os.replace(staging, self.path)
        self.health_check()

    # ------------------------------------------------------------------
    # Внутренние методы
    # ------------------------------------------------------------------
    def _download(self, url: str, dest: Path) -> None:
        last_error: Exception | None = None
        for attempt in range(1, 4):
            try:
                request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
                with urllib.request.urlopen(request, timeout=self.download_timeout) as response:
                    total = int(response.headers.get("Content-Length") or 0)
                    received = 0
                    digest = hashlib.sha256()
                    with dest.open("wb") as handle:
                        while True:
                            chunk = response.read(1024 * 1024)
                            if not chunk:
                                break
                            handle.write(chunk)
                            digest.update(chunk)
                            received += len(chunk)
                            if total and received % (8 * 1024 * 1024) < 1024 * 1024:
                                log.info("загружено %.1f / %.1f МБ", received / 1048576, total / 1048576)
                return
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                last_error = exc
                log.warning("попытка %d/3 не удалась: %s", attempt, exc)
                dest.unlink(missing_ok=True)
                if attempt < 3:
                    time.sleep(1.5 * attempt)
        raise XrayError(f"не удалось скачать {url}: {last_error}")

    def _fetch_text(self, url: str) -> str:
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=self.network_timeout) as response:
            return response.read(64 * 1024).decode("utf-8", "replace")

    def _read_cache(self) -> dict[str, Any]:
        try:
            payload = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return payload if isinstance(payload, dict) else {}

    def _write_cache(self, tag: str, version: str) -> None:
        payload = {
            "tag": tag,
            "installed": version,
            "checked_at": time.time(),
            "checked_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        }
        try:
            _atomic_write_json(self.cache_path, payload)
        except OSError:
            log.debug("не удалось записать кэш версии", exc_info=True)


def local_port_free(port: int, host: str = "127.0.0.1") -> bool:
    """Проверяет, можно ли занять локальный TCP-порт."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, port))
        except OSError:
            return False
    return True


# ══════════════════════════════════════════════════════════════════════════════
# 7. BATCHRUNNER + PORTALLOCATOR (бывший batch_runner.py — без изменений)
# ══════════════════════════════════════════════════════════════════════════════
# Один процесс Xray обслуживает целый батч (по умолчанию 200 конфигов): для
# каждого outbound создаётся отдельный inbound 127.0.0.1:<port> и правило
# маршрутизации inboundTag -> outboundTag. Клиент подключается к локальному
# SOCKS5-порту, просит CONNECT до целевого URL и ждёт HTTP-ответ.
#
# Таймаут применяется только к сетевой части: от отправки SOCKS5-приветствия
# (после уже установленного локального TCP-соединения) до получения
# HTTP-статуса. Запуск процесса, ожидание портов и парсинг ссылок в этот
# лимит не входят.
#
# Если Xray не стартует из-за одного плохого конфига, батч рекурсивно делится
# пополам, пока проблемная строка не будет изолирована.

_HTTP_LINE_RE = re.compile(rb"^HTTP/\d(?:\.\d)?\s+(\d{3})\b")


class SocksError(RuntimeError):
    """SOCKS5-сервер отклонил соединение или прислал некорректный ответ."""


@dataclass(frozen=True, slots=True)
class Target:
    """Целевой URL, который запрашивается через проверяемый прокси."""

    url: str
    host: str
    port: int
    path: str
    use_tls: bool
    expected_status: int | None

    @classmethod
    def parse(cls, url: str) -> "Target":
        split = urlsplit(url)
        if split.scheme not in {"http", "https"}:
            raise ValueError("target-url должен начинаться с http:// или https://")
        if not split.hostname:
            raise ValueError("в target-url нет host")
        path = split.path or "/"
        if split.query:
            path += "?" + split.query
        expected = 204 if "generate_204" in path else None
        return cls(
            url=url,
            host=split.hostname,
            port=split.port or (443 if split.scheme == "https" else 80),
            path=path,
            use_tls=split.scheme == "https",
            expected_status=expected,
        )

    def accepts(self, status: int) -> bool:
        if self.expected_status is not None:
            return status == self.expected_status
        return 200 <= status < 400


@dataclass(slots=True)
class CheckItem:
    """Одна проверяемая ссылка и её разобранный outbound."""

    seq: int
    line_no: int
    uri: str
    parsed: ParsedConfig
    scheme: str = field(init=False)

    def __post_init__(self) -> None:
        self.scheme = self.parsed.scheme


@dataclass(slots=True)
class Outcome:
    """Результат одной проверки."""

    status: str
    detail: str = ""
    elapsed_ms: float = 0.0

    @property
    def ok(self) -> bool:
        return self.status == "ok"


class PortAllocator:
    """Выдаёт свободные локальные TCP-порты и не раздаёт их повторно."""

    def __init__(self) -> None:
        self._used: set[int] = set()

    def allocate(self, count: int) -> list[int]:
        ports: list[int] = []
        attempts = 0
        limit = count * 100 + 10_000
        while len(ports) < count:
            attempts += 1
            if attempts > limit:
                raise RuntimeError("не удалось подобрать свободные локальные порты")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                try:
                    sock.bind(("127.0.0.1", 0))
                except OSError:
                    continue
                port = int(sock.getsockname()[1])
            if port in self._used:
                continue
            self._used.add(port)
            ports.append(port)
        return ports

    def release(self, ports: Iterable[int]) -> None:
        for port in ports:
            self._used.discard(port)


class BatchRunner:
    """Запускает Xray-батчи и проверяет конфиги через SOCKS5."""

    def __init__(
        self,
        xray_path: Path,
        target: Target,
        *,
        timeout: float = 8.0,
        startup_timeout: float = 20.0,
        temp_dir: Path,
        tracker: ProcessTracker,
        max_batch_size: int = 200,
    ) -> None:
        self.xray_path = Path(xray_path)
        self.target = target
        self.timeout = float(timeout)
        self.startup_timeout = float(startup_timeout)
        self.temp_dir = Path(temp_dir)
        self.tracker = tracker
        self.max_batch_size = max(1, int(max_batch_size))
        self.ports = PortAllocator()

        self._active: dict[int, asyncio.subprocess.Process] = {}
        self._locks: dict[int, asyncio.Lock] = {}
        self._ps_procs: dict[int, Any] = {}
        self._closing = False
        self._ssl_context: ssl.SSLContext | None = None

        # Статистика уровня процесса: попадает в итоговый отчёт.
        self.batches_started = 0
        self.batches_failed = 0
        self.invalid_configs = 0
        self.process_crashes = 0
        self.peak_xray_rss = 0
        self.xray_cpu_seconds = 0.0

    # ------------------------------------------------------------------
    # Публичный API
    # ------------------------------------------------------------------
    @property
    def active_pids(self) -> list[int]:
        return list(self._active)

    async def run(
        self,
        items: Sequence[CheckItem],
        on_result: Callable[[CheckItem, Outcome], Awaitable[None]],
    ) -> None:
        if not items:
            return
        await self._run_recursive(list(items), on_result)

    async def shutdown(self) -> None:
        """Аварийно завершает все активные процессы Xray."""
        self._closing = True
        procs = list(self._active.values())
        if procs:
            log.warning("завершаю %d активных процессов Xray", len(procs))
            await asyncio.gather(
                *(self._terminate(proc) for proc in procs),
                return_exceptions=True,
            )

    def sample(self) -> tuple[int, float]:
        """Возвращает (суммарный RSS, суммарный CPU%) активных Xray."""
        total_rss = 0
        total_cpu = 0.0
        if psutil is None:
            return total_rss, total_cpu
        for pid in list(self._active):
            try:
                proc = self._ps_procs.get(pid)
                if proc is None:
                    proc = psutil.Process(pid)
                    self._ps_procs[pid] = proc
                    proc.cpu_percent(None)
                total_rss += int(proc.memory_info().rss)
                total_cpu += float(proc.cpu_percent(None))
            except (psutil.Error, OSError):
                self._ps_procs.pop(pid, None)
        if total_rss > self.peak_xray_rss:
            self.peak_xray_rss = total_rss
        return total_rss, total_cpu

    # ------------------------------------------------------------------
    # Рекурсивный запуск батчей
    # ------------------------------------------------------------------
    async def _run_recursive(
        self,
        items: list[CheckItem],
        on_result: Callable[[CheckItem, Outcome], Awaitable[None]],
    ) -> None:
        if not items:
            return
        if self._closing:
            for item in items:
                await on_result(item, Outcome("cancelled", "остановка по запросу"))
            return

        ports = self.ports.allocate(len(items))
        config_path = self.temp_dir / f"xray-batch-{uuid.uuid4().hex[:12]}.json"
        error_path = config_path.with_suffix(".err")
        process: asyncio.subprocess.Process | None = None
        try:
            self._write_config(config_path, items, ports)
            process, spawn_error = await self._spawn(config_path, error_path)
            if process is None:
                if len(items) == 1:
                    self.invalid_configs += 1
                    await on_result(items[0], Outcome("invalid_config", spawn_error))
                else:
                    await self._bisect(items, on_result, spawn_error)
                return

            if not await self._wait_for_ports(process, ports):
                detail = await self._stop_and_read(process, error_path)
                if len(items) == 1:
                    self.invalid_configs += 1
                    await on_result(items[0], Outcome("invalid_config", detail))
                else:
                    await self._bisect(items, on_result, detail)
                return

            await self._probe_batch(process, ports, items, on_result)
        finally:
            if process is not None:
                await self._terminate(process)
            self.ports.release(ports)
            for path in (config_path, error_path):
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    log.debug("не удалось удалить %s", path, exc_info=True)

    async def _bisect(
        self,
        items: list[CheckItem],
        on_result: Callable[[CheckItem, Outcome], Awaitable[None]],
        detail: str,
    ) -> None:
        """Делит батч, в котором Xray не стартовал, чтобы найти плохой конфиг."""
        self.batches_failed += 1
        middle = len(items) // 2
        log.debug(
            "батч из %d конфигов не стартовал (%s), делю на %d и %d",
            len(items),
            _short(detail),
            middle,
            len(items) - middle,
        )
        await self._run_recursive(items[:middle], on_result)
        await self._run_recursive(items[middle:], on_result)

    # ------------------------------------------------------------------
    # Конфиг и процесс
    # ------------------------------------------------------------------
    def _write_config(self, path: Path, items: Sequence[CheckItem], ports: Sequence[int]) -> None:
        inbounds: list[dict[str, Any]] = []
        outbounds: list[dict[str, Any]] = []
        rules: list[dict[str, Any]] = []

        for index, (item, port) in enumerate(zip(items, ports)):
            in_tag = f"in-{index}"
            out_tag = f"out-{index}"
            inbounds.append(
                {
                    "tag": in_tag,
                    "listen": "127.0.0.1",
                    "port": int(port),
                    "protocol": "socks",
                    "settings": {"auth": "noauth", "udp": False},
                }
            )
            outbound = copy.deepcopy(item.parsed.outbound)
            outbound["tag"] = out_tag
            outbounds.append(outbound)
            rules.append(
                {
                    "type": "field",
                    "inboundTag": [in_tag],
                    "outboundTag": out_tag,
                }
            )

        payload = {
            "log": {"loglevel": "none"},
            "inbounds": inbounds,
            "outbounds": outbounds,
            "routing": {"domainStrategy": "AsIs", "rules": rules},
        }
        # ensure_ascii=False сохраняет читаемость, но outbound-объекты обычно
        # состоят только из ASCII. Кодировка всегда UTF-8.
        path.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")

    async def _spawn(
        self,
        config_path: Path,
        error_path: Path,
    ) -> tuple[asyncio.subprocess.Process | None, str]:
        error_file = None
        try:
            error_file = error_path.open("wb")
            spawn_kwargs = {}
            if os.name == "nt":
                spawn_kwargs["creationflags"] = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
            process = await asyncio.create_subprocess_exec(
                str(self.xray_path), "run", "-c", str(config_path),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=error_file, stderr=error_file, **spawn_kwargs,
            )
        except (OSError, ValueError) as exc:
            return None, f"не удалось запустить Xray: {exc}"
        finally:
            if error_file is not None:
                error_file.close()

        self.batches_started += 1
        self._active[process.pid] = process
        self._locks[process.pid] = asyncio.Lock()
        self.tracker.register(process.pid)
        if psutil is not None:
            try:
                ps = psutil.Process(process.pid)
                ps.cpu_percent(None)
                self._ps_procs[process.pid] = ps
                self.peak_xray_rss = max(self.peak_xray_rss, int(ps.memory_info().rss))
            except (psutil.Error, OSError):
                pass
        return process, ""

    async def _wait_for_ports(
        self,
        process: asyncio.subprocess.Process,
        ports: Sequence[int],
    ) -> bool:
        pending = set(int(port) for port in ports)
        deadline = asyncio.get_running_loop().time() + self.startup_timeout

        async def attempt(port: int) -> int | None:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", port), timeout=0.4
                )
            except (OSError, asyncio.TimeoutError):
                return None
            try:
                writer.close()
                try:
                    await writer.wait_closed()
                except (OSError, asyncio.TimeoutError):
                    pass
            finally:
                if not writer.is_closing():
                    writer.close()
            return port

        while pending:
            if process.returncode is not None:
                return False
            if asyncio.get_running_loop().time() >= deadline:
                log.error(
                    "Xray не открыл %d из %d портов за %.1f с (PID=%s)",
                    len(pending),
                    len(ports),
                    self.startup_timeout,
                    process.pid,
                )
                return False
            results = await asyncio.gather(*(attempt(port) for port in pending))
            for port in results:
                if port is not None:
                    pending.discard(port)
            if pending:
                await asyncio.sleep(0.02)
        return True

    async def _stop_and_read(
        self,
        process: asyncio.subprocess.Process,
        error_path: Path,
    ) -> str:
        """Даёт процессу шанс завершиться и возвращает tail stderr."""
        detail = ""
        try:
            if process.returncode is None:
                try:
                    await asyncio.wait_for(process.wait(), timeout=1.5)
                except asyncio.TimeoutError:
                    await self._terminate(process)
            detail = _read_tail(error_path)
        except (OSError, asyncio.CancelledError):
            raise
        finally:
            if not detail:
                detail = _read_tail(error_path)
        code = process.returncode
        prefix = f"Xray завершился с кодом {code}" if code not in (None, 0) else "Xray не открыл порты"
        if detail:
            return f"{prefix}: {detail}"
        return prefix

    async def _terminate(self, process: asyncio.subprocess.Process) -> None:
        """Корректно завершает Xray на Windows, Linux и Android."""
        pid = process.pid
        lock = self._locks.setdefault(pid, asyncio.Lock())
        async with lock:
            if pid not in self._active:
                return

            if psutil is not None:
                try:
                    ps = self._ps_procs.get(pid) or psutil.Process(pid)
                    times = ps.cpu_times()
                    self.xray_cpu_seconds += float(times.user) + float(times.system)
                    self.peak_xray_rss = max(self.peak_xray_rss, int(ps.memory_info().rss))
                except (psutil.Error, OSError):
                    pass
                self._ps_procs.pop(pid, None)

            if process.returncode is None:
                try:
                    if os.name == "nt":
                        process.send_signal(signal.CTRL_BREAK_EVENT)
                    else:
                        process.terminate()
                except (OSError, ValueError, ProcessLookupError, AttributeError):
                    pass
                # Даём процессу короткое время на штатное завершение, затем
                # принудительно закрываем его, если он не остановился.
                try:
                    await asyncio.wait_for(process.wait(), timeout=0.5)
                except (asyncio.TimeoutError, ProcessLookupError):
                    try:
                        process.terminate()
                    except (OSError, ProcessLookupError):
                        pass
                    try:
                        await asyncio.wait_for(process.wait(), timeout=2.0)
                    except (asyncio.TimeoutError, ProcessLookupError):
                        try:
                            process.kill()
                        except (OSError, ProcessLookupError):
                            pass
                        try:
                            await asyncio.wait_for(process.wait(), timeout=2.0)
                        except (asyncio.TimeoutError, ProcessLookupError):
                            log.error("не удалось дождаться завершения Xray PID=%s", pid)

            self._active.pop(pid, None)
            self._locks.pop(pid, None)
            self.tracker.unregister(pid)

    # ------------------------------------------------------------------
    # Сетевые проверки
    # ------------------------------------------------------------------
    async def _probe_batch(
        self,
        process: asyncio.subprocess.Process,
        ports: Sequence[int],
        items: Sequence[CheckItem],
        on_result: Callable[[CheckItem, Outcome], Awaitable[None]],
    ) -> None:
        tasks: list[asyncio.Task[tuple[CheckItem, Outcome]]] = []
        for item, port in zip(items, ports):
            tasks.append(asyncio.create_task(self._probe_one(item, int(port))))
        try:
            for future in asyncio.as_completed(tasks):
                item, outcome = await future
                await on_result(item, outcome)

            if process.returncode not in (None, 0):
                self.process_crashes += 1
                log.error(
                    "Xray PID=%s завершился с кодом %s во время проверки батча из %d",
                    process.pid,
                    process.returncode,
                    len(items),
                )
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _probe_one(self, item: CheckItem, port: int) -> tuple[CheckItem, Outcome]:
        """Одна проверка: локальное TCP -> SOCKS5 -> HTTP, таймаут только тут."""
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
        except (OSError, asyncio.TimeoutError) as exc:
            return item, Outcome("network_error", f"local connect: {exc}")

        started = time.perf_counter()
        tls_ok = False
        try:
            async with asyncio.timeout(self.timeout):
                await self._socks_connect(reader, writer)
                if self.target.use_tls:
                    context = self._get_ssl_context()
                    await writer.start_tls(context, server_hostname=self.target.host)
                    tls_ok = True
                writer.write(self._http_request())
                await writer.drain()
                status = await self._read_http_status(reader)
            elapsed = (time.perf_counter() - started) * 1000.0
            if self.target.accepts(status):
                return item, Outcome("ok", f"HTTP {status}", elapsed)
            return item, Outcome("http_error", f"HTTP {status}", elapsed)
        except TimeoutError:
            elapsed = (time.perf_counter() - started) * 1000.0
            return item, Outcome("timeout", f">{self.timeout:.1f}s", elapsed)
        except SocksError as exc:
            elapsed = (time.perf_counter() - started) * 1000.0
            return item, Outcome("socks_error", str(exc), elapsed)
        except ssl.SSLError as exc:
            elapsed = (time.perf_counter() - started) * 1000.0
            return item, Outcome("network_error", f"tls: {exc}", elapsed)
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as exc:
            elapsed = (time.perf_counter() - started) * 1000.0
            return item, Outcome("network_error", f"{type(exc).__name__}: {exc}", elapsed)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # pragma: no cover - защитная сетка
            elapsed = (time.perf_counter() - started) * 1000.0
            return item, Outcome("internal_error", f"{type(exc).__name__}: {exc}", elapsed)
        finally:
            try:
                if self.target.use_tls and not tls_ok:
                    # Рукопожатие TLS не завершилось (таймаут/отказ/отмена).
                    # Дефект asyncio: SSLProtocol.connection_lost() в этом
                    # состоянии НЕ доставляет connection_lost протоколу
                    # потоков (ветка DO_HANDSHAKE; при срыве рукопожатия
                    # app_state == STATE_INIT), поэтому writer.wait_closed()
                    # не разрешается НИКОГДА — сокет на уровне ОС уже закрыт,
                    # а future ждёт вечно, и задача навсегда подвешивает
                    # воркер (сторож ловил сотни таких задач на
                    # `await writer.wait_closed()`). Рвём без ожидания.
                    transport = writer.transport
                    if transport is not None:
                        transport.abort()
                else:
                    writer.close()
                    # Штатное закрытие ограничиваем 1 с: asyncio по умолчанию
                    # ждёт TLS-shutdown от тихого пира до 30 с
                    # (ssl_shutdown_timeout), что растягивало бы батч.
                    try:
                        await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
                    except asyncio.TimeoutError:
                        transport = writer.transport
                        if transport is not None:
                            transport.abort()
            except (OSError, asyncio.TimeoutError, asyncio.CancelledError):
                pass

    async def _socks_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        writer.write(b"\x05\x01\x00")  # ver=5, один метод: no-auth
        await writer.drain()
        version, method = await reader.readexactly(2)
        if version != 5:
            raise SocksError(f"неверная версия SOCKS: {version}")
        if method != 0:
            raise SocksError(f"SOCKS требует авторизацию (method={method:#x})")

        host = self.target.host
        port = self.target.port
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            encoded = host.encode("idna")
            if len(encoded) > 255:
                raise SocksError("слишком длинное доменное имя")
            address_bytes = b"\x03" + bytes([len(encoded)]) + encoded
        else:
            if address.version == 4:
                address_bytes = b"\x01" + address.packed
            else:
                address_bytes = b"\x04" + address.packed

        writer.write(b"\x05\x01\x00" + address_bytes + struct.pack("!H", port))
        await writer.drain()

        version, reply, _reserved, atyp = await reader.readexactly(4)
        if version != 5:
            raise SocksError(f"неверная версия SOCKS в ответе: {version}")
        if reply != 0:
            raise SocksError(f"SOCKS5 отказал, REP={reply} ({_socks_reply_text(reply)})")
        if atyp == 1:
            await reader.readexactly(4)
        elif atyp == 3:
            length = (await reader.readexactly(1))[0]
            await reader.readexactly(length)
        elif atyp == 4:
            await reader.readexactly(16)
        else:
            raise SocksError(f"неизвестный ATYP в ответе: {atyp}")
        await reader.readexactly(2)

    def _http_request(self) -> bytes:
        host_header = self.target.host
        if ":" in host_header and not host_header.startswith("["):
            host_header = f"[{host_header}]"
        default_port = 443 if self.target.use_tls else 80
        if self.target.port != default_port:
            host_header = f"{host_header}:{self.target.port}"
        request = (
            f"GET {self.target.path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "User-Agent: xray-uri-checker/1.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n"
            "\r\n"
        )
        return request.encode("latin-1", "replace")

    async def _read_http_status(self, reader: asyncio.StreamReader) -> int:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except asyncio.LimitOverrunError as exc:
            raise SocksError("слишком большой HTTP-заголовок") from exc
        except asyncio.IncompleteReadError as exc:
            partial = exc.partial or b""
            if b"\r\n" in partial:
                head = partial
            else:
                raise
        first_line = head.split(b"\r\n", 1)[0]
        match = _HTTP_LINE_RE.match(first_line)
        if not match:
            text = first_line[:120].decode("latin-1", "replace")
            raise SocksError(f"не HTTP-ответ: {text!r}")
        return int(match.group(1))

    def _get_ssl_context(self) -> ssl.SSLContext:
        if self._ssl_context is None:
            context = ssl.create_default_context()
            context.set_alpn_protocols(["http/1.1"])
            self._ssl_context = context
        return self._ssl_context


def _socks_reply_text(reply: int) -> str:
    return {
        1: "general failure",
        2: "connection not allowed",
        3: "network unreachable",
        4: "host unreachable",
        5: "connection refused",
        6: "TTL expired",
        7: "command not supported",
        8: "address type not supported",
    }.get(reply, "unknown")


def _read_tail(path: Path, limit: int = 1500) -> str:
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - limit))
            data = handle.read(limit)
    except OSError:
        return ""
    text = data.decode("utf-8", "replace").strip()
    # Убираем служебные префиксы Xray, чтобы отчёт читался.
    text = re.sub(r"\s+", " ", text)
    return text[-limit:]


def _short(text: str, limit: int = 180) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


# ══════════════════════════════════════════════════════════════════════════════
# 8. КЭШ ЖИВЫХ КОНФИГОВ
# ══════════════════════════════════════════════════════════════════════════════
# Помнить конфиги, уже бывшие живыми в прошлых прогонах/циклах, чтобы не
# проверять их заново без нужды. ЭТО ОПТИМИЗАЦИЯ, НЕ ИСТОЧНИК ИСТИНЫ.
#
# Файл temp/BUNKER_CHECKER/cache.txt — плоский текст, одна ссылка на строку,
# UTF-8, без комментариев, дедуплицируется при каждой записи.
#
# Lifecycle одного прогона/цикла:
#   1) старт: cache.txt читается целиком, в памяти хеш->строка (blake2b-128);
#   2) очередь: сначала строки кэша (перепроверка, если cache_recheck), потом
#      вход; строки входа, покрытые кэшем, считаются "cache_dup" и пропускаются;
#   3) во время проверки: живой -> буфер "новых живых"; мёртвый с устойчивой
#      причиной из кэша -> "снять с кэша"; timeout/network_error/internal_error
#      кэш НЕ трогают (транзиент);
#   4) конец: атомарная перезапись (старый - снятые + новые живые), дедуп.
# Кэш фиксируется на старте прогона и не перечитывается посреди него.

def _blake2b_128(text: str) -> bytes:
    """16-байтовый BLAKE2b-хеш строки — общий для кэша, deadlist и дедупа."""
    return hashlib.blake2b(text.encode("utf-8", "replace"), digest_size=16).digest()


class CacheStore:
    def __init__(self, path: Path = CACHE_FILE) -> None:
        self.path = Path(path)
        self._order: list[bytes] = []       # хеши в порядке файла
        self._lines: dict[bytes, str] = {}  # хеш -> строка
        self._alive: dict[bytes, str] = {}  # новые живые за прогон
        self._removed: set[bytes] = set()   # снятые с кэша за прогон
        self.loaded = 0
        self.write_ok = True

    def load(self) -> int:
        """Читает cache.txt (дедуп, порядок сохраняется). Возвращает размер."""
        self._order, self._lines = [], {}
        try:
            text = self.path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            self.loaded = 0
            return 0
        for raw in text.splitlines():
            line = raw.strip()
            if not line:
                continue
            h = _blake2b_128(line)
            if h in self._lines:
                continue
            self._lines[h] = line
            self._order.append(h)
        self.loaded = len(self._lines)
        return self.loaded

    def has(self, line: str) -> bool:
        return _blake2b_128(line) in self._lines

    def recheck_lines(self) -> list[str]:
        """Все строки кэша в исходном порядке — для перепроверки."""
        return [self._lines[h] for h in self._order]

    def mark_alive(self, line: str) -> None:
        h = _blake2b_128(line)
        self._removed.discard(h)   # вдруг снимали раньше в этом же прогоне
        if h in self._lines:
            return
        self._alive[h] = line

    def mark_removed(self, line: str) -> None:
        """«Снять с кэша» — только для устойчивых смертей (вызывает движок)."""
        h = _blake2b_128(line)
        self._alive.pop(h, None)
        if h in self._lines:
            self._removed.add(h)

    def pending_changes(self) -> int:
        return len(self._alive) + len(self._removed)

    def flush(self) -> tuple[bool, int, int, int]:
        """Атомарная перезапись cache.txt.

        Возвращает (write_ok, added, removed, final_size). При ошибке записи
        (PermissionError, диск) кэш НЕ теряется: старый cache.txt остаётся.
        """
        if not self._alive and not self._removed:
            self.write_ok = True
            return True, 0, 0, len(self._lines)
        new_order = [h for h in self._order if h not in self._removed]
        new_lines = {h: self._lines[h] for h in new_order}
        added = 0
        for h, line in self._alive.items():
            if h not in new_lines:
                new_lines[h] = line
                new_order.append(h)
                added += 1
        removed_n = len(self._removed)
        payload = "".join(new_lines[h] + "\n" for h in new_order)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(self.path.name + f".tmp-{os.getpid()}")
            with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
            os.replace(tmp, self.path)
        except OSError as exc:
            self.write_ok = False
            log.warning("кэш %s не записан, старый файл сохранён: %s", self.path, exc)
            return False, 0, 0, len(self._lines)
        self._order, self._lines = new_order, new_lines
        self._alive, self._removed = {}, set()
        self.loaded = len(self._lines)
        self.write_ok = True
        return True, added, removed_n, len(self._lines)


# ══════════════════════════════════════════════════════════════════════════════
# 9. SKIP-LIST (dead.txt)
# ══════════════════════════════════════════════════════════════════════════════
# Пропускать в многопроходных режимах (--pipe, --watch) конфиги, которые
# стабильно умирают с ОДНОЙ И ТОЙ ЖЕ устойчивой причиной. В --once не активен.
#
# Файлы (temp/BUNKER_CHECKER/):
#   dead.txt       — плоский текст, одна ссылка на строку, в ОРИГИНАЛЬНОМ
#                    виде. Человек может удалить строку — конфиг вернётся в
#                    проверку (файл перечитывается в начале каждого цикла).
#   dead_meta.json — служебные счётчики циклов (см. формат ниже).
#
# Причины бинарны: устойчивая (считается) или транзиентная (не считается).
# Никаких весов и бэкоффов.

def classify_outcome(status: str, detail: str = "") -> tuple[bool, str]:
    """Классифицирует исход Xray: (устойчивая ли причина, имя причины).

    Устойчивые: invalid_config, unsupported, SOCKS REP=3/4/5 (network/host
    unreachable, refused), сломанное рукопожатие/мусор в туннеле
    (socks_greet), HTTP 401/403/407, TLS-handshake.
    Транзиентные: timeout, прочие network_error, SOCKS REP=1/2/6/7/8,
    прочие HTTP-коды (включая 429/5xx), internal_error.
    """
    if status == "invalid_config":
        return True, "invalid_config"
    if status == "unsupported":
        return True, "unsupported"
    if status == "http_error":
        m = re.search(r"HTTP\s+(\d{3})", detail)
        code = int(m.group(1)) if m else 0
        if code in (401, 403, 407):
            return True, f"http_{code}"
        return False, "http_other"
    if status == "socks_error":
        m = re.search(r"REP=(\d+)", detail)
        if m:
            rep = int(m.group(1))
            if rep in (3, 4, 5):
                return True, f"socks_reply_0x0{rep}"
            return False, "socks_reply_other"
        # Неверная версия SOCKS, требование авторизации, «не HTTP-ответ» —
        # детерминированное свойство сервера/цепочки, не сетевой сбой.
        return True, "socks_greet"
    if status == "network_error":
        if detail.startswith("tls:"):
            return True, "tls_handshake"
        return False, "network_error"
    # timeout, internal_error, cancelled и прочее — транзиент.
    return False, "transient"


class DeadList:
    """Список стабильно мёртвых + счётчики циклов.

    Алгоритм (N = deadlist_min_cycles):
      * циклы 1..N: мёртвый с устойчивой причиной копит dead_cycles в памяти
        (и в dead_meta.json — переживает рестарт);
      * транзиентная причина счётчик НЕ двигает и НЕ сбрасывает;
      * смена устойчивой причины сбрасывает счётчик в 1;
      * в начале цикла N+1: все, у кого dead_cycles >= N, дописываются в
        dead.txt и больше не проверяются (is_dead);
      * конфиг, обнаруженный живым в pass.txt, удаляется из архива;
      * потерянный/битый dead_meta.json пересоздаётся из dead.txt: все его
        строки считаются уже архивными (dead_cycles = max).
    """

    def __init__(
        self,
        dead_path: Path = DEAD_FILE,
        meta_path: Path = DEAD_META_FILE,
        min_cycles: int = 4,
    ) -> None:
        self.dead_path = Path(dead_path)
        self.meta_path = Path(meta_path)
        self.min_cycles = max(2, int(min_cycles))
        self._dead: dict[bytes, str] = {}
        self._dead_order: list[bytes] = []
        self._track: dict[bytes, dict[str, Any]] = {}
        self._seen_cycle: set[bytes] = set()
        self.archived = 0
        self.resurrected = 0
        self.skipped = 0
        self.meta_corrupt = False

    def load(self) -> None:
        """Перечитывает dead.txt + dead_meta.json (ручные правки видны)."""
        self._dead, self._dead_order = {}, []
        try:
            text = self.dead_path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            text = ""
        for raw in text.splitlines():
            line = raw.strip()
            if not line:
                continue
            h = _blake2b_128(line)
            if h in self._dead:
                continue
            self._dead[h] = line
            self._dead_order.append(h)

        data: dict[str, Any] | None = None
        try:
            parsed = json.loads(self.meta_path.read_text(encoding="utf-8-sig"))
            if isinstance(parsed, dict):
                data = parsed
        except (OSError, ValueError):
            data = None

        self._track = {}
        if data is None:
            # dead_meta.json потерян/битый: пересоздаём из dead.txt. Все
            # строки dead.txt считаются «уже архивными» (dead_cycles = max).
            if self.dead_path.exists():
                log.warning(
                    "dead_meta.json потерян/битый — пересоздаю из dead.txt (%d строк)",
                    len(self._dead),
                )
            for h in self._dead_order:
                self._track[h] = {
                    "line": self._dead[h],
                    "first_seen_cycle": 0,
                    "dead_cycles": self.min_cycles,
                    "last_reason": "unknown",
                    "last_cycle": 0,
                }
            self.meta_corrupt = True
            return
        self.meta_corrupt = False
        for key, item in data.items():
            if not isinstance(item, dict):
                continue
            try:
                h = bytes.fromhex(str(key))
            except ValueError:
                continue
            if not isinstance(item.get("dead_cycles"), int):
                continue
            self._track[h] = {
                # Исходная строка живёт в meta (служебное поле "line"):
                # без неё перенос в dead.txt на следующем цикле не сможет
                # дописать ссылку. line_hash оставлен по формату спеки.
                "line": str(item.get("line") or ""),
                "first_seen_cycle": int(item.get("first_seen_cycle") or 0),
                "dead_cycles": int(item["dead_cycles"]),
                "last_reason": str(item.get("last_reason") or "unknown"),
                "last_cycle": int(item.get("last_cycle") or 0),
            }

    def is_dead(self, line: str) -> bool:
        return _blake2b_128(line) in self._dead

    def record(self, line: str, status: str, detail: str = "", cycle: int = 0) -> None:
        """Отмечает смерть конфига. Транзиентные причины игнорируются."""
        stable, reason = classify_outcome(status, detail)
        if not stable:
            return
        h = _blake2b_128(line)
        if h in self._dead:
            return
        if h in self._seen_cycle:
            return          # один конфиг — один штраф за цикл
        self._seen_cycle.add(h)
        entry = self._track.get(h)
        if entry is None:
            entry = {
                "line": line,
                "first_seen_cycle": cycle,
                "dead_cycles": 0,
                "last_reason": reason,
                "last_cycle": cycle,
            }
            self._track[h] = entry
        if entry["last_reason"] == reason:
            entry["dead_cycles"] += 1
        else:
            # Устойчивая причина сменилась — счётчик заново.
            entry["dead_cycles"] = 1
            entry["last_reason"] = reason
        entry["last_cycle"] = cycle
        if not entry["line"]:
            entry["line"] = line

    def begin_cycle(self, cycle: int, pass_path: Path | None = None) -> None:
        """Начало цикла: перечитать файлы, сверить с pass.txt, заархивировать."""
        self._seen_cycle = set()
        self.archived = 0
        self.resurrected = 0
        self.load()
        if pass_path is not None:
            self._reconcile_pass(pass_path)
        self._archive()
        self.save()

    def _reconcile_pass(self, pass_path: Path) -> None:
        """Конфиг из dead.txt, обнаруженный живым в pass.txt, — вернуть в жизнь."""
        try:
            text = pass_path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            return
        alive = {_blake2b_128(l.strip()) for l in text.splitlines() if l.strip()}
        if not alive:
            return
        for h in list(self._dead):
            if h in alive:
                self._dead_order.remove(h)
                self._dead.pop(h)
                self.resurrected += 1
        for h in list(self._track):
            if h in alive:
                self._track.pop(h)
                self.resurrected += 1

    def _archive(self) -> None:
        for h, entry in list(self._track.items()):
            if entry["dead_cycles"] < self.min_cycles:
                continue
            if not entry["line"]:
                # Строка неизвестна (meta перечитан без поля "line"): перенос
                # отложится до следующей смерти конфига, когда строка придёт
                # из свежей проверки. Пустую строку в dead.txt не пишем.
                continue
            if h not in self._dead:
                self._dead[h] = entry["line"]
                self._dead_order.append(h)
                self.archived += 1
            self._track.pop(h)

    def save(self) -> None:
        """Пишет dead.txt (атомарно, дедуп) и dead_meta.json."""
        try:
            self.dead_path.parent.mkdir(parents=True, exist_ok=True)
            payload = "".join(self._dead[h] + "\n" for h in self._dead_order)
            tmp = self.dead_path.with_name(self.dead_path.name + f".tmp-{os.getpid()}")
            with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
            os.replace(tmp, self.dead_path)
        except OSError as exc:
            log.warning("dead.txt не записан: %s", exc)
        meta: dict[str, Any] = {}
        for h, entry in self._track.items():
            meta[h.hex()] = {
                "line_hash": h.hex(),
                "line": entry["line"],
                "first_seen_cycle": entry["first_seen_cycle"],
                "dead_cycles": entry["dead_cycles"],
                "last_reason": entry["last_reason"],
                "last_cycle": entry["last_cycle"],
            }
        try:
            _atomic_write_json(self.meta_path, meta)
        except OSError as exc:
            log.warning("dead_meta.json не записан: %s", exc)

    def summary(self) -> dict[str, Any]:
        return {
            "dead_lines": len(self._dead),
            "tracking": len(self._track),
            "archived_this_cycle": self.archived,
            "resurrected_this_cycle": self.resurrected,
            "skipped_this_cycle": self.skipped,
            "min_cycles": self.min_cycles,
        }


# ══════════════════════════════════════════════════════════════════════════════
# 10. ГЕО (страна выхода — украшение pass.txt)
# ══════════════════════════════════════════════════════════════════════════════
# geo_ipapi/geo_cf ходят через ЖИВОЙ SOCKS-порт самого конфига (страна ВЫХОДА),
# geo_batch — прямой POST к ip-api.com (страна ВХОДА для каскада и догонка
# по IP выхода). Падение гео-сервиса не отменяет вердиктов: весь блок в try,
# при сбое ссылка уходит в pass.txt без страны/с пометкой «Неизвестный».

CC_RU = {
    "AD": "Андорра", "AE": "ОАЭ", "AF": "Афганистан", "AG": "Антигуа и Барбуда",
    "AI": "Ангилья", "AL": "Албания", "AM": "Армения", "AO": "Ангола",
    "AQ": "Антарктида", "AR": "Аргентина", "AS": "Американское Самоа",
    "AT": "Австрия", "AU": "Австралия", "AW": "Аруба", "AX": "Аландские острова",
    "AZ": "Азербайджан", "BA": "Босния и Герцеговина", "BB": "Барбадос",
    "BD": "Бангладеш", "BE": "Бельгия", "BF": "Буркина-Фасо", "BG": "Болгария",
    "BH": "Бахрейн", "BI": "Бурунди", "BJ": "Бенин", "BL": "Сен-Бартелеми",
    "BM": "Бермуды", "BN": "Бруней", "BO": "Боливия", "BR": "Бразилия",
    "BS": "Багамы", "BT": "Бутан", "BV": "Остров Буве", "BW": "Ботсвана",
    "BY": "Беларусь", "BZ": "Белиз",
    "CA": "Канада", "CC": "Кокосовые острова", "CD": "Конго (ДРК)", "CF": "ЦАР",
    "CG": "Конго", "CH": "Швейцария", "CI": "Кот-д'Ивуар", "CK": "Острова Кука",
    "CL": "Чили", "CM": "Камерун", "CN": "Китай", "CO": "Колумбия",
    "CR": "Коста-Рика", "CU": "Куба", "CV": "Кабо-Верде", "CW": "Кюрасао",
    "CX": "Остров Рождества", "CY": "Кипр", "CZ": "Чехия",
    "DE": "Германия", "DJ": "Джибути", "DK": "Дания", "DM": "Доминика",
    "DO": "Доминиканская Республика", "DZ": "Алжир",
    "EC": "Эквадор", "EE": "Эстония", "EG": "Египет", "EH": "Западная Сахара",
    "ER": "Эритрея", "ES": "Испания", "ET": "Эфиопия",
    "FI": "Финляндия", "FJ": "Фиджи", "FK": "Фолклендские острова",
    "FM": "Микронезия", "FO": "Фарерские острова", "FR": "Франция",
    "GA": "Габон", "GB": "Великобритания", "GD": "Гренада", "GE": "Грузия",
    "GF": "Французская Гвиана", "GG": "Гернси", "GH": "Гана",
    "GI": "Гибралтар", "GL": "Гренландия", "GM": "Гамбия", "GN": "Гвинея",
    "GP": "Гваделупа", "GQ": "Экваториальная Гвинея", "GR": "Греция",
    "GS": "Южная Георгия", "GT": "Гватемала", "GU": "Гуам",
    "GW": "Гвинея-Бисау", "GY": "Гайана",
    "HK": "Гонконг", "HM": "Остров Херд", "HN": "Гондурас", "HR": "Хорватия",
    "HT": "Гаити", "HU": "Венгрия",
    "ID": "Индонезия", "IE": "Ирландия", "IL": "Израиль", "IM": "Остров Мэн",
    "IN": "Индия", "IO": "Британская территория в Индийском океане",
    "IQ": "Ирак", "IR": "Иран", "IS": "Исландия", "IT": "Италия",
    "JE": "Джерси", "JM": "Ямайка", "JO": "Иордания", "JP": "Япония",
    "KE": "Кения", "KG": "Кыргызстан", "KH": "Камбоджа", "KI": "Кирибати",
    "KM": "Коморы", "KN": "Сент-Китс и Невис", "KP": "Северная Корея",
    "KR": "Южная Корея", "KW": "Кувейт", "KY": "Каймановы острова",
    "KZ": "Казахстан",
    "LA": "Лаос", "LB": "Ливан", "LC": "Сент-Люсия", "LI": "Лихтенштейн",
    "LK": "Шри-Ланка", "LR": "Либерия", "LS": "Лесото", "LT": "Литва",
    "LU": "Люксембург", "LV": "Латвия", "LY": "Ливия",
    "MA": "Марокко", "MC": "Монако", "MD": "Молдова", "ME": "Черногория",
    "MF": "Сен-Мартен", "MG": "Мадагаскар", "MH": "Маршалловы острова",
    "MK": "Северная Македония", "ML": "Мали", "MM": "Мьянма", "MN": "Монголия",
    "MO": "Макао", "MP": "Северные Марианские острова", "MQ": "Мартиника",
    "MR": "Мавритания", "MS": "Монтсеррат", "MT": "Мальта", "MU": "Маврикий",
    "MV": "Мальдивы", "MW": "Малави", "MX": "Мексика", "MY": "Малайзия",
    "MZ": "Мозамбик",
    "NA": "Намибия", "NC": "Новая Каледония", "NE": "Нигер",
    "NF": "Остров Норфолк", "NG": "Нигерия", "NI": "Никарагуа",
    "NL": "Нидерланды", "NO": "Норвегия", "NP": "Непал", "NR": "Науру",
    "NU": "Ниуэ", "NZ": "Новая Зеландия",
    "OM": "Оман",
    "PA": "Панама", "PE": "Перу", "PF": "Французская Полинезия",
    "PG": "Папуа — Новая Гвинея", "PH": "Филиппины", "PK": "Пакистан",
    "PL": "Польша", "PM": "Сен-Пьер и Микелон", "PN": "Питкэрн",
    "PR": "Пуэрто-Рико", "PS": "Палестина", "PT": "Португалия",
    "PW": "Палау", "PY": "Парагвай",
    "QA": "Катар",
    "RE": "Реюньон", "RO": "Румыния", "RS": "Сербия", "RU": "Россия",
    "RW": "Руанда",
    "SA": "Саудовская Аравия", "SB": "Соломоновы Острова", "SC": "Сейшелы",
    "SD": "Судан", "SE": "Швеция", "SG": "Сингапур", "SH": "Остров Святой Елены",
    "SI": "Словения", "SJ": "Шпицберген", "SK": "Словакия",
    "SL": "Сьерра-Леоне", "SM": "Сан-Марино", "SN": "Сенегал",
    "SO": "Сомали", "SR": "Суринам", "SS": "Южный Судан",
    "ST": "Сан-Томе и Принсипи", "SV": "Сальвадор", "SX": "Синт-Мартен",
    "SY": "Сирия", "SZ": "Эсватини",
    "TC": "Тёркс и Кайкос", "TD": "Чад", "TF": "Французские Южные территории",
    "TG": "Того", "TH": "Таиланд", "TJ": "Таджикистан", "TK": "Токелау",
    "TL": "Восточный Тимор", "TM": "Туркменистан", "TN": "Тунис",
    "TO": "Тонга", "TR": "Турция", "TT": "Тринидад и Тобаго",
    "TV": "Тувалу", "TW": "Тайвань", "TZ": "Танзания",
    "UA": "Украина", "UG": "Уганда", "UM": "Внешние малые острова (США)",
    "US": "США", "UY": "Уругвай", "UZ": "Узбекистан",
    "VA": "Ватикан", "VC": "Сент-Винсент и Гренадины", "VE": "Венесуэла",
    "VG": "Британские Виргинские острова", "VI": "Виргинские острова (США)",
    "VN": "Вьетнам", "VU": "Вануату",
    "WF": "Уоллис и Футуна", "WS": "Самоа",
    "YE": "Йемен", "YT": "Майотта",
    "ZA": "ЮАР", "ZM": "Замбия", "ZW": "Зимбабве",
}


def ru_country(cc):
    return CC_RU.get((cc or "").strip().upper(), (cc or "").strip().upper())


def flag_emoji(cc):
    cc = (cc or "").strip().upper()
    if len(cc) == 2 and cc.isascii() and cc.isalpha():
        return "".join(chr(ord(c) - ord("A") + 0x1F1E6) for c in cc)
    return ""


GEO_CACHE: dict[str, str] = {}


async def _socks_get(port, host, rp, path, tmo, tls=False):
    """GET через SOCKS5. Весь запрос в общем таймауте — start_tls не подвесит."""
    async def _inner():
        try:
            r, w = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port, limit=262144), timeout=tmo)
        except (OSError, asyncio.TimeoutError):
            return None
        try:
            w.write(b"\x05\x01\x00"); await w.drain()
            if (await r.readexactly(2)) != b"\x05\x00": return None
            hb = host.encode("ascii", "replace")
            w.write(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", rp))
            await w.drain()
            hdr = await r.readexactly(4)
            if hdr[1] != 0: return None
            at = hdr[3]
            if at == 1: await r.readexactly(6)
            elif at == 4: await r.readexactly(18)
            elif at == 3:
                n = (await r.readexactly(1))[0]; await r.readexactly(n + 2)
            else: return None
            if tls:
                ctx = ssl.create_default_context()
                if hasattr(w, "start_tls"):
                    await asyncio.wait_for(
                        w.start_tls(ctx, server_hostname=host), timeout=tmo)
                else:
                    proto = w.transport.get_protocol()
                    await asyncio.wait_for(
                        asyncio.get_running_loop().start_tls(
                            w.transport, proto, ctx, server_hostname=host), timeout=tmo)
            req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                   f"User-Agent: Mozilla/5.0\r\nAccept: */*\r\n"
                   "Connection: close\r\n\r\n").encode("ascii", "replace")
            w.write(req); await w.drain()
            return await asyncio.wait_for(r.read(), timeout=tmo)
        except Exception:
            return None
        finally:
            try: w.close()
            except Exception: pass

    try:
        return await asyncio.wait_for(_inner(), timeout=tmo * 2)
    except asyncio.TimeoutError:
        return None


def _body(raw):
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep: return None
    if b"transfer-encoding: chunked" in head.lower():
        out = bytearray(); i = 0
        while True:
            j = body.find(b"\r\n", i)
            if j < 0: return bytes(out) if out else body
            try: n = int(body[i:j].split(b";")[0], 16)
            except ValueError: return body
            if n == 0: return bytes(out)
            out += body[j+2:j+2+n]; i = j+2+n+2
    return body or None


async def probe_service(port, host, path, tmo=2.5):
    """Проверяет доступность сервиса через SOCKS данного VPN-конфига."""
    started = time.perf_counter()
    raw = await _socks_get(port, host, 443, path, tmo, tls=True)
    elapsed = (time.perf_counter() - started) * 1000.0
    if not raw:
        return False, elapsed
    first = raw.split(b"\r\n", 1)[0]
    match = _HTTP_LINE_RE.match(first)
    if not match:
        return False, elapsed
    status = int(match.group(1))
    return 200 <= status < 400, elapsed


SERVICE_TARGETS = (
    ("YT", "www.youtube.com", "/generate_204"),
    ("TG", "telegram.org", "/"),
    ("GPT", "chatgpt.com", "/robots.txt"),
    ("GEM", "gemini.google.com", "/robots.txt"),
)


async def probe_services(ports, timeout=2.5):
    """Возвращает для каждого порта отметки сервисов и среднюю задержку."""
    sem = asyncio.Semaphore(128)
    async def one(port):
        async def check(tag, host, path):
            async with sem:
                try:
                    return tag, await probe_service(port, host, path, timeout)
                except Exception:
                    return tag, (False, 0.0)
        results = await asyncio.gather(*(check(*target) for target in SERVICE_TARGETS))
        tags = [tag for tag, (ok, _ms) in results if ok]
        times = [ms for _tag, (ok, ms) in results if ok and ms > 0]
        avg = sum(times) / len(times) if times else 0.0
        return tags, avg
    return await asyncio.gather(*(one(port) for port in ports), return_exceptions=True)


async def geo_ipconfig(port, tmo):
    """Определяет IP выхода и страну через HTTP API без TLS."""
    raw = await _socks_get(port, "ipconfig.io", 80, "/json", tmo)
    if not raw:
        return None
    body = _body(raw)
    if not body:
        return None
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except (ValueError, UnicodeError):
        return None
    cc = str(data.get("country_iso") or "").strip().upper()
    ip = str(data.get("ip") or "").strip()
    if len(cc) == 2 and cc.isalpha() and cc.isascii():
        return cc, ip or None
    return ("", ip) if ip else None


async def geo_ipinfo(port, tmo):
    """Резервный HTTP GeoIP: компактный JSON, без TLS и API-ключа."""
    raw = await _socks_get(port, "ip-info.com", 80, "/json_lite", tmo)
    if not raw:
        return None
    body = _body(raw)
    if not body:
        return None
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except (ValueError, UnicodeError):
        return None
    cc = str(data.get("country_code") or "").strip().upper()
    ip = str(data.get("ip") or "").strip()
    if len(cc) == 2 and cc.isalpha() and cc.isascii():
        return cc, ip or None
    return ("", ip) if ip else None


async def geo_ipapi(port, tmo):
    raw = await _socks_get(port, "ip-api.com", 80,
                            "/json/?fields=status,countryCode,query", tmo)
    if not raw: return None
    b = _body(raw)
    if not b: return None
    try: o = json.loads(b.decode("utf-8", "replace"))
    except Exception: return None
    if o.get("status") != "success": return None
    cc, ip = o.get("countryCode", ""), o.get("query", "")
    return (cc, ip) if len(cc) == 2 and cc.isalpha() else None


async def geo_cf(port, tmo):
    for h in ("www.cloudflare.com", "cp.cloudflare.com", "1.1.1.1"):
        raw = await _socks_get(port, h, 443, "/cdn-cgi/trace", tmo, tls=True)
        if not raw: continue
        b = _body(raw)
        if not b: continue
        f = {}
        for ln in b.decode("utf-8", "replace").splitlines():
            k, _, v = ln.partition("=")
            if k and v: f[k.strip()] = v.strip()
        ip, cc = f.get("ip", ""), f.get("loc", "")
        if len(cc) == 2 and cc.isascii() and cc.isalpha(): return (cc, ip or None)
        if ip: return ("", ip)
    return None


async def geo_batch(ips, tmo=8.0):
    out = {}
    for offset in range(0, len(ips), 100):
        chunk = ips[offset:offset + 100]
        try:
            payload = json.dumps(chunk).encode("ascii")
            r, w = await asyncio.wait_for(
                asyncio.open_connection("ip-api.com", 80, limit=262144), timeout=tmo)
        except Exception:
            continue
        try:
            req = ("POST /batch?fields=status,countryCode,query HTTP/1.1\r\nHost: ip-api.com\r\n"
                   "Content-Type: application/json\r\n"
                   f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n").encode("ascii") + payload
            w.write(req); await w.drain()
            raw = await asyncio.wait_for(r.read(), timeout=tmo)
            b = _body(raw or b"")
            if not b: continue
            data = json.loads(b.decode("utf-8", "replace"))
            if isinstance(data, list):
                for it in data:
                    if isinstance(it, dict) and it.get("status") == "success":
                        ip, cc = it.get("query"), it.get("countryCode", "")
                        if ip and len(cc) == 2: out[ip] = cc
        except Exception:
            pass
        finally:
            try:
                w.close()
                await w.wait_closed()
            except Exception:
                pass
    return out


async def resolve_entry(host):
    """Resolve one entry host; DNS must never hold up the checker."""
    host = (host or "").strip().strip("[]")
    if not host: return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, family=socket.AF_UNSPEC,
                             type=socket.SOCK_STREAM), timeout=2.5)
        return infos[0][4][0] if infos else None
    except Exception:
        return None


async def resolve_geo(ports, cfg):
    # Не открываем 200+ одновременных внешних соединений: это перегружает
    # Xray на Android и провоцирует сбросы. Оба основных источника работают
    # по обычному HTTP, поскольку TLS-запросы Cloudflare у части узлов
    # завершаются reset/timeout.
    tmo = min(max(float(cfg["geo_timeout"]), 1.0), 2.0)
    semaphore = asyncio.Semaphore(64)

    async def _one(p):
        async with semaphore:
            r = await geo_ipconfig(p, tmo)
            if r and r[0]:
                return r
            r2 = await geo_ipinfo(p, tmo)
            if r2 and r2[0]:
                return r2
            # Если сервис вернул IP, но не страну, передаём IP дальше для
            # дополнительного определения через geo_batch/кэш.
            return r2 or r

    return await asyncio.gather(*[_one(p) for p in ports], return_exceptions=True)


def make_remark(exit_g, number, heart="🖤"):
    """Единый фирменный формат имени профиля BUNKER."""
    if exit_g and exit_g[1]:
        cc = exit_g[1].upper()
        country = ru_country(cc)
        flag = flag_emoji(cc)
        place = f"{country} {flag}".strip()
    else:
        place = "Неизвестная страна"
    return f"BUNKER {heart} | {place} #{int(number):02d}"


def rename(link, remark):
    """Переименовывает профиль с учётом формата конкретного URI."""
    base, _old_fragment, _tail = link.partition("#")
    if base[:8].lower() == "vmess://":
        # В VMess имя обычно находится внутри Base64 JSON в поле ps,
        # а не во внешнем URI-фрагменте после символа #.
        payload = base[8:]
        try:
            obj = json.loads(b64decode_any(payload).decode("utf-8-sig"))
            if isinstance(obj, dict):
                obj["ps"] = remark
                encoded = base64.b64encode(
                    json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                ).decode("ascii")
                return "vmess://" + encoded
        except (ConfigError, UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
            # Если нестандартный VMess не удалось разобрать для имени,
            # используем обычное переименование URI-фрагмента.
            pass
    # Для VLESS/Trojan/SS/Hy2 имя хранится во внешнем фрагменте.
    return f"{base}#{quote(remark, safe='')}"


def rename_unknown(items, number_start, heart="🖤"):
    return [rename(item.uri, make_remark(None, number_start + i, heart))
            for i, item in enumerate(items)]


async def geo_enrich(
    items: Sequence[CheckItem],
    *,
    xray_path: Path,
    temp_dir: Path,
    tracker: ProcessTracker,
    geo_enabled: bool,
    geo_cascade: bool,
    geo_suffix: str,
    geo_timeout: float,
    startup_timeout: float,
    number_start: int = 1,
    heart: str = "🖤",
) -> tuple[list[str], int]:
    """Geo-проход: определяет страну выхода/входа и возвращает подписанные строки.

    Для пачки живых конфигов поднимается короткоживущий Xray-батч
    (inbound+outbound на каждый конфиг — тот же формат, что и у проверки),
    через его порты resolve_geo определяет страну выхода, geo_batch +
    resolve_entry — страну входа (каскад). Логика проверки не затрагивается:
    это отдельный проход ПОСЛЕ неё.

    Возвращает (строки в порядке items, сколько стран определено). При любом
    сбое возвращает сырые строки — гео не должно отменять вердикты.
    """
    raw = [item.uri for item in items]
    if not items:
        return [], 0
    if not geo_enabled:
        return rename_unknown(items, number_start, heart), 0

    runner = BatchRunner(
        xray_path,
        Target.parse(DEFAULT_TARGET_URL),
        timeout=geo_timeout,
        startup_timeout=startup_timeout,
        temp_dir=temp_dir,
        tracker=tracker,
        max_batch_size=max(len(items), 1),
    )
    ports = runner.ports.allocate(len(items))
    config_path = temp_dir / f"xray-batch-geo-{uuid.uuid4().hex[:12]}.json"
    error_path = config_path.with_suffix(".err")
    process: asyncio.subprocess.Process | None = None
    exit_geo: list[tuple[str, str] | None] = [None] * len(items)
    entry_geo: list[tuple[str, str] | None] = [None] * len(items)
    try:
        runner._write_config(config_path, items, ports)
        process, spawn_error = await runner._spawn(config_path, error_path)
        if process is None:
            log.warning("гео: Xray не стартовал (%s) — пишу без страны", _short(spawn_error))
            return rename_unknown(items, number_start, heart), 0
        if not await runner._wait_for_ports(process, ports):
            await runner._terminate(process)
            process = None
            log.warning("гео: Xray не открыл порты — пишу без страны")
            return rename_unknown(items, number_start, heart), 0

        gr = await resolve_geo(ports, {"geo_timeout": float(geo_timeout)})
        for j, r in enumerate(gr):
            if isinstance(r, tuple) and r[0]:
                exit_geo[j] = (ru_country(r[0]), r[0])
                if r[1]: GEO_CACHE[r[1]] = r[0]
            elif isinstance(r, tuple) and r[1]:
                c = GEO_CACHE.get(r[1])
                if c: exit_geo[j] = (ru_country(c), c)
        need: dict[str, list[int]] = {}
        for j, r in enumerate(gr):
            if exit_geo[j] is None and isinstance(r, tuple) and r[1] and r[1] not in GEO_CACHE:
                need.setdefault(r[1], []).append(j)
        if need:
            bt = await geo_batch(list(need.keys()), tmo=float(geo_timeout))
            for ip, cc in bt.items():
                GEO_CACHE[ip] = cc
                for j in need.get(ip, ()):
                    if exit_geo[j] is None: exit_geo[j] = (ru_country(cc), cc)
        if geo_cascade:
            by_ip: dict[str, list[int]] = {}
            # DNS for all unique hosts runs concurrently; the old sequential
            # loop could take 5 seconds per config and looked like a 98% freeze.
            hosts = list(dict.fromkeys(item.parsed.host for item in items))
            resolved_hosts = await asyncio.gather(
                *(resolve_entry(host) for host in hosts), return_exceptions=True)
            host_to_ip = {
                host: ip for host, ip in zip(hosts, resolved_hosts)
                if isinstance(ip, str) and ip
            }
            for j, item in enumerate(items):
                eip = host_to_ip.get(item.parsed.host)
                if eip: by_ip.setdefault(eip, []).append(j)
            missing = [ip for ip in by_ip if ip not in GEO_CACHE]
            if missing:
                bt = await geo_batch(missing, tmo=float(geo_timeout))
                for ip, cc in bt.items(): GEO_CACHE[ip] = cc
            for ip, idxs in by_ip.items():
                cc = GEO_CACHE.get(ip)
                if cc:
                    for j in idxs: entry_geo[j] = (ru_country(cc), cc)

        # Дополнительно проверяем доступность четырёх сервисов через каждый VPN.
        service_results = await probe_services(ports, timeout=min(max(float(geo_timeout), 1.0), 2.0))
        out: list[str] = []
        resolved = 0
        for j, item in enumerate(items):
            # Prefer the actual proxy exit country. If GeoIP fails, use node IP.
            geo = exit_geo[j] or entry_geo[j]
            remark = make_remark(geo, number_start + j, heart)
            sr = service_results[j] if j < len(service_results) else None
            if isinstance(sr, tuple) and len(sr) == 2:
                tags, speed_ms = sr
            else:
                tags, speed_ms = [], 0.0
            service_label = "×".join(tags) if tags else "NO-SVC"
            speed_label = f"{speed_ms:.0f}ms" if speed_ms > 0 else "—ms"
            remark = f"{remark} | {service_label} | {speed_label}"
            out.append(rename(item.uri, remark))
            if geo is not None and geo[1]:
                resolved += 1
        return out, resolved
    except Exception as exc:
        log.warning("гео не определилось: %s: %s — пишу без страны",
                    type(exc).__name__, exc)
        return rename_unknown(items, number_start, heart), 0
    finally:
        if process is not None:
            await runner._terminate(process)
        runner.ports.release(ports)
        for path in (config_path, error_path):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                log.debug("не удалось удалить %s", path, exc_info=True)


# ══════════════════════════════════════════════════════════════════════════════
# 11. ПРОГРЕСС И СТАТИСТИКА
# ══════════════════════════════════════════════════════════════════════════════

PROTO_LABELS = (("vless", "VLESS"), ("ss", "SS"), ("trojan", "Trojan"),
                ("hysteria2", "Hy2"), ("vmess", "VMess"))


class RateMeter:
    """Скорость проверки за скользящее окно rate_window секунд."""

    def __init__(self, window: float = 30.0) -> None:
        self.window = max(1.0, float(window))
        self._hist: list[tuple[float, int]] = []

    def push(self, done: int) -> None:
        now = time.monotonic()
        self._hist.append((now, done))
        while len(self._hist) > 2 and now - self._hist[0][0] > self.window:
            self._hist.pop(0)

    def rate(self) -> float:
        if len(self._hist) < 2:
            return 0.0
        t0, c0 = self._hist[0]
        t1, c1 = self._hist[-1]
        dt, dc = t1 - t0, c1 - c0
        return dc / dt if dt >= 5 and dc > 0 else 0.0


def _count_proto(d, raw):
    """Живой конфиг ещё и по протоколам: для статистики в прогресс-баре."""
    if d is None:
        return
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.\-]*)://", str(raw).strip())
    if not m:
        return
    sch = {"hy2": "hysteria2", "shadowsocks": "ss"}.get(
        m.group(1).lower(), m.group(1).lower())
    d[sch] = d.get(sch, 0) + 1


def _proto_line(console, d):
    """'VLESS: N | SS: N | ...' только по живым, цвет интерфейса."""
    if not d:
        return ""
    bits = []
    for key, lbl in PROTO_LABELS:
        if d.get(key):
            bits.append("%s: %d" % (lbl, d[key]))
    if not bits:
        return ""
    return console.paint(" | ".join(bits), console.accent)


def _progress_line(console, settings, stats, done, total, rate, eta,
                   batches=None):
    """Единая строка прогресса для всех режимов:
    |бар| % | ОК: N | FAIL: N | протоколы | готово/всего | ~к/с | ETA"""
    parts = []
    if settings.show_bar:
        parts.append(console.bar(done, max(1, total), int(settings.bar_width)))
    if settings.show_percent:
        pct = min(100.0, 100.0 * done / total) if total else 0.0
        parts.append(console.paint("%.1f%%" % pct, "cyan", b=True))
    if settings.show_counts:
        parts.append(console.paint("ОК: ", "gray")
                     + console.paint(str(stats["passed"]), "green", b=True))
        parts.append(console.paint("FAIL: ", "gray")
                     + console.paint(str(stats["dead"]), "red", b=True))
    if getattr(settings, "show_protocol_stats", True):
        ps = _proto_line(console, stats.get("proto_alive"))
        if ps:
            parts.append(ps)
    if settings.show_batches and batches is not None:
        parts.append(console.paint("%d/%d" % batches, "gray"))
    if settings.show_rate:
        parts.append("~%.0f к/с" % rate)
    if settings.show_eta:
        parts.append("%s %s" % (console.paint("ETA", "gray"), eta))
    if settings.show_memory:
        parts.append("%.0f МБ" % get_rss_mb())
    return "  ".join(parts)


def _fmt_eta(sec):
    sec = max(0, int(sec))
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    return f"{h}ч {m:02d}м" if h else f"{m}м {s:02d}с"


def _hms(s):
    m, sec = divmod(max(0, s), 60)
    h, m = divmod(m, 60)
    return f"{h:02d}:{m:02d}:{sec:02d}"


def _stall_hint(idle, workers):
    return (f"Результатов нет {idle:.0f} с. Проверьте: не выделен ли текст "
            f"в консоли (QuickEdit замораживает вывод — нажмите Enter), "
            f"в Диспетчере задач должны быть python.exe и xray.exe "
            f"(воркеров: {workers}).")


def _disable_quickedit():
    """Выключает QuickEdit-режим консоли Windows (выделение мыши = пауза)."""
    if sys.platform != "win32": return
    try:
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-10)
        mode = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(mode)):
            k.SetConsoleMode(h, ctypes.c_uint32((mode.value & ~0x40) | 0x80))
    except Exception: pass


def _new_scheme_stats() -> dict[str, int]:
    return {
        "parsed": 0,
        "checked": 0,
        "passed": 0,
        "failed": 0,
        "unsupported": 0,
        "parse_errors": 0,
    }


class Stats:
    """Счётчики прогона + пики ресурсов (попадают в отчёт)."""

    def __init__(self, total_raw: int) -> None:
        self.total_raw = total_raw
        self.counters: Counter[str] = Counter()
        self.schemes: dict[str, dict[str, int]] = defaultdict(_new_scheme_stats)
        self.unsupported_reasons: Counter[str] = Counter()
        self.parse_error_reasons: Counter[str] = Counter()
        self.error_status: Counter[str] = Counter()
        self.latencies = array("f")
        self.proto_alive: dict[str, int] = {}

        self.peak_python_rss = 0
        self.peak_xray_rss = 0
        self.peak_total_rss = 0
        self.peak_cpu_percent = 0.0
        self.python_cpu_seconds = 0.0
        self.total_cpu_seconds = 0.0

        self._process = psutil.Process() if psutil is not None else None
        if self._process is not None:
            self._process.cpu_percent(None)

    def _scheme(self, scheme: str) -> dict[str, int]:
        return self.schemes[scheme or "unknown"]

    def record_parsed(self, scheme: str) -> None:
        self.counters["parsed"] += 1
        self._scheme(scheme)["parsed"] += 1

    def record_unsupported(self, scheme: str, exc: UnsupportedConfig) -> None:
        self.counters["unsupported"] += 1
        self.unsupported_reasons[exc.reason] += 1
        self._scheme(scheme)["unsupported"] += 1

    def record_parse_failure(self, scheme: str, exc: ConfigError) -> None:
        self.counters["parse_errors"] += 1
        self.parse_error_reasons[exc.reason] += 1
        self._scheme(scheme)["parse_errors"] += 1

    def record_result(self, item: CheckItem, outcome: Outcome) -> None:
        if outcome.status == "cancelled":
            self.counters["cancelled"] += 1
            return
        self.counters["checked"] += 1
        scheme = self._scheme(item.scheme)
        scheme["checked"] += 1
        self.latencies.append(float(outcome.elapsed_ms))
        if outcome.ok:
            self.counters["passed"] += 1
            scheme["passed"] += 1
            _count_proto(self.proto_alive, item.uri)
        else:
            self.counters["failed"] += 1
            scheme["failed"] += 1
            self.error_status[outcome.status] += 1

    def sample(self, runner: BatchRunner | None) -> None:
        if self._process is None:
            return
        try:
            python_rss = int(self._process.memory_info().rss)
            python_cpu = float(self._process.cpu_percent(None))
        except (psutil.Error, OSError):
            return
        xray_rss = 0
        xray_cpu = 0.0
        if runner is not None:
            xray_rss, xray_cpu = runner.sample()
        total_rss = python_rss + xray_rss
        self.peak_python_rss = max(self.peak_python_rss, python_rss)
        self.peak_xray_rss = max(self.peak_xray_rss, xray_rss)
        self.peak_total_rss = max(self.peak_total_rss, total_rss)
        self.peak_cpu_percent = max(self.peak_cpu_percent, python_cpu + xray_cpu)

    def finalize(self, runner: BatchRunner | None) -> None:
        self.sample(runner)
        if self._process is not None:
            try:
                times = self._process.cpu_times()
                self.python_cpu_seconds = float(times.user) + float(times.system)
            except (psutil.Error, OSError):
                pass
        xray_cpu = runner.xray_cpu_seconds if runner is not None else 0.0
        if runner is not None:
            self.peak_xray_rss = max(self.peak_xray_rss, runner.peak_xray_rss)
            self.peak_total_rss = max(
                self.peak_total_rss, self.peak_python_rss + self.peak_xray_rss
            )
        self.total_cpu_seconds = self.python_cpu_seconds + xray_cpu

    def latency_summary(self) -> dict[str, float]:
        if not self.latencies:
            return {"count": 0, "avg_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}
        values = sorted(float(value) for value in self.latencies)
        count = len(values)

        def percentile(fraction: float) -> float:
            index = int(round((count - 1) * fraction))
            return values[max(0, min(count - 1, index))]

        return {
            "count": count,
            "avg_ms": round(sum(values) / count, 2),
            "p50_ms": round(percentile(0.50), 2),
            "p95_ms": round(percentile(0.95), 2),
            "p99_ms": round(percentile(0.99), 2),
            "max_ms": round(values[-1], 2),
        }

    def completed(self) -> int:
        return (
            self.counters["checked"]
            + self.counters["unsupported"]
            + self.counters["parse_errors"]
        )


# ══════════════════════════════════════════════════════════════════════════════
# 12. ПРОГОН (once/watch-прогон) + ОТЧЁТЫ
# ══════════════════════════════════════════════════════════════════════════════

# ---------------------------------------------------------------------------
# Ввод
# ---------------------------------------------------------------------------
class InputReader:
    """Построчное чтение с дедупликацией и учётом статистики."""

    def __init__(self, path: Path, limit: int | None = None) -> None:
        self.path = Path(path)
        self.limit = limit
        self.lines_seen = 0
        self.unique = 0
        self.duplicates = 0
        self.empty = 0
        self.comments = 0
        self._hashes: set[bytes] = set()
        self._handle = self.path.open("r", encoding="utf-8-sig", errors="replace", newline="")

    def next_batch(self, size: int) -> list[tuple[int, str]]:
        batch: list[tuple[int, str]] = []
        while len(batch) < size:
            if self.limit is not None and self.lines_seen >= self.limit:
                break
            line = self._handle.readline()
            if not line:
                break
            self.lines_seen += 1
            text = line.strip()
            if not text:
                self.empty += 1
                continue
            if text.startswith("#"):
                self.comments += 1
                continue
            digest = _blake2b_128(text)
            if digest in self._hashes:
                self.duplicates += 1
                continue
            self._hashes.add(digest)
            self.unique += 1
            batch.append((self.lines_seen, text))
        return batch

    def close(self) -> None:
        try:
            self._handle.close()
        except OSError:
            pass


def count_file_lines(path: Path, limit: int | None = None) -> int:
    """Быстро считает строки, не загружая файл в память (для ETA)."""
    total = 0
    last_byte = b""
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            total += chunk.count(b"\n")
            last_byte = chunk[-1:]
            if limit is not None and total >= limit:
                return limit
    if last_byte and last_byte != b"\n":
        total += 1
    if limit is not None:
        total = min(total, limit)
    return total


# ---------------------------------------------------------------------------
# Разбор строк
# ---------------------------------------------------------------------------
def _uri_scheme(uri: str) -> str:
    head, sep, _ = uri.partition("://")
    return head.strip().lower() if sep and head else "unknown"


def parse_input_line(
    line_no: int,
    uri: str,
    stats: Stats,
    sink: "OutputSink | None",
    on_reject: Callable[[int, str, str, str], None] | None = None,
) -> CheckItem | None:
    """Разбирает одну строку; ошибка строки не влияет на остальные."""
    scheme = _uri_scheme(uri)
    try:
        parsed = parse_uri(uri)
    except UnsupportedConfig as exc:
        stats.record_unsupported(scheme, exc)
        if sink is not None:
            sink.write_parse_reject(line_no, uri, scheme, "unsupported", str(exc))
        if on_reject is not None:
            on_reject(line_no, uri, "unsupported", str(exc))
        return None
    except ConfigError as exc:
        stats.record_parse_failure(scheme, exc)
        if sink is not None:
            sink.write_parse_reject(line_no, uri, scheme, "parse_error", str(exc))
        if on_reject is not None:
            on_reject(line_no, uri, "parse_error", str(exc))
        return None
    except Exception as exc:  # pragma: no cover - защита от багов парсера
        log.exception("внутренняя ошибка разбора строки %d", line_no)
        stats.counters["parse_errors"] += 1
        stats.parse_error_reasons["internal_error"] += 1
        stats._scheme(scheme)["parse_errors"] += 1
        detail = f"internal_error: {type(exc).__name__}: {exc}"
        if sink is not None:
            sink.write_parse_reject(line_no, uri, scheme, "parse_error", detail)
        if on_reject is not None:
            on_reject(line_no, uri, "parse_error", detail)
        return None
    stats.record_parsed(parsed.scheme)
    return CheckItem(seq=line_no, line_no=line_no, uri=uri, parsed=parsed)


# ---------------------------------------------------------------------------
# Вывод
# ---------------------------------------------------------------------------
def _safe_uri_for_tsv(uri: str) -> str:
    return uri.replace("\t", " ").replace("\r", " ").replace("\n", " ")


def sort_out(out_path: Path) -> None:
    """Сортирует pass.txt по протоколам (sort_passed, в конце прогона/цикла)."""
    order = {"vless": 0, "vmess": 1, "trojan": 2, "ss": 3, "shadowsocks": 3,
             "hysteria2": 4, "hy2": 4}
    try:
        done = [x for x in out_path.read_text(encoding="utf-8", errors="replace").splitlines() if x.strip()]
        def speed_key(line):
            remark = ""
            base, _sep, fragment = line.partition("#")
            if base.lower().startswith("vmess://"):
                try:
                    obj = json.loads(b64decode_any(base[8:]).decode("utf-8-sig"))
                    remark = str(obj.get("ps", "")) if isinstance(obj, dict) else ""
                except Exception:
                    remark = ""
            else:
                remark = unquote(fragment)
            match = re.search(r"\|\s*(\d+(?:\.\d+)?)ms(?:\s*$)", remark)
            return (0, float(match.group(1))) if match else (1, float("inf"))
        done.sort(key=speed_key)
        out_path.write_text("\n".join(done) + ("\n" if done else ""), encoding="utf-8")
    except OSError:
        pass


class OutputSink:
    """Единая точка записи pass/results/rejected.

    pass.txt (и dead.txt на уровне deadlist) — это результаты, пишутся
    всегда. results.jsonl и rejected.txt — отчёты: открываются только при
    reports_enabled. pass_path=None — pass.txt не трогаем (parse-only).
    """

    def __init__(
        self,
        *,
        pass_path: Path | None,
        pass_mode: str = "w",
        results_path: Path | None = None,
        rejected_path: Path | None = None,
        reports_enabled: bool = False,
    ) -> None:
        self.pass_path = Path(pass_path) if pass_path is not None else None
        self.pass_count = 0
        if self.pass_path is not None:
            self.pass_path.parent.mkdir(parents=True, exist_ok=True)
            self._pass = self.pass_path.open(pass_mode, encoding="utf-8", newline="\n", buffering=1)
        else:
            self._pass = None  # parse-only: pass.txt не трогаем
        self._results = None
        self._rejected = None
        self._results_written = 0
        if reports_enabled and results_path is not None and rejected_path is not None:
            results_path.parent.mkdir(parents=True, exist_ok=True)
            rejected_path.parent.mkdir(parents=True, exist_ok=True)
            self._results = results_path.open("w", encoding="utf-8", newline="\n")
            self._rejected = rejected_path.open("w", encoding="utf-8", newline="\n", buffering=1)

    def write_pass_line(self, line: str) -> None:
        if self._pass is None:
            return
        self._pass.write(line + "\n")
        self.pass_count += 1

    def write_parse_reject(self, line_no: int, uri: str, scheme: str, status: str, detail: str) -> None:
        if self._results is None:
            return
        self._write_json(
            {
                "line": line_no,
                "scheme": scheme,
                "status": status,
                "detail": detail,
                "uri": uri,
            }
        )
        self._rejected.write(f"{line_no}\t{status}\t{_safe_uri_for_tsv(detail)}\t{_safe_uri_for_tsv(uri)}\n")

    def write_result(self, item: CheckItem, outcome: Outcome) -> None:
        if self._results is None:
            return
        self._write_json(
            {
                "line": item.line_no,
                "scheme": item.scheme,
                "status": outcome.status,
                "detail": outcome.detail,
                "ms": round(outcome.elapsed_ms, 1),
                "uri": item.uri,
            }
        )
        if not outcome.ok:
            self._rejected.write(
                f"{item.line_no}\t{outcome.status}\t"
                f"{_safe_uri_for_tsv(outcome.detail)}\t{_safe_uri_for_tsv(item.uri)}\n"
            )

    def _write_json(self, payload: dict[str, Any]) -> None:
        assert self._results is not None
        self._results.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
        self._results_written += 1
        if self._results_written % 200 == 0:
            self._results.flush()

    def close(self) -> None:
        for handle in (self._pass, self._results, self._rejected):
            if handle is None:
                continue
            try:
                handle.flush()
                handle.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Отчёт
# ---------------------------------------------------------------------------
def _scan_stray_xray(xray_path: Path | None) -> list[int]:
    if psutil is None or xray_path is None:
        return []
    try:
        target = os.path.normcase(os.path.abspath(str(xray_path)))
    except OSError:
        return []
    strays: list[int] = []
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name not in {"xray.exe", "xray"}:
                continue
            exe = proc.info.get("exe") or ""
            if exe and os.path.normcase(os.path.abspath(exe)) == target:
                strays.append(int(proc.info["pid"]))
        except (psutil.Error, OSError):
            continue
    return strays


def _hygiene(
    temp_dir: Path,
    xray_path: Path | None,
    runner: BatchRunner | None,
    sink: OutputSink | None,
    stats: Stats | None,
) -> dict[str, Any]:
    active = runner.active_pids if runner is not None else []
    strays = _scan_stray_xray(xray_path)
    artifacts = sorted(
        str(path)
        for pattern in ("xray-batch-*.json", "xray-batch-*.err", "xray-health-*.json")
        for path in temp_dir.glob(pattern)
    )
    pass_path = sink.pass_path if sink is not None else None
    pass_lines = sink.pass_count if sink is not None else 0
    expected_pass = stats.counters["passed"] if stats is not None else 0
    return {
        "active_xray_processes": len(active),
        "active_xray_pids": active,
        "stray_xray_pids": strays,
        "temp_artifacts": artifacts,
        "pass_path": str(pass_path) if pass_path is not None else None,
        "pass_exists": bool(pass_path and pass_path.exists()),
        "pass_lines": pass_lines,
        "pass_matches_stats": pass_lines == expected_pass,
        "clean": not active and not strays and not artifacts and pass_lines == expected_pass,
    }


def build_report(
    *,
    settings: Settings,
    mode: str,
    stats: Stats | None,
    reader: InputReader | None,
    total_raw: int,
    sink: OutputSink | None,
    info: XrayInfo | None,
    runner: BatchRunner | None,
    started_iso: str,
    elapsed: float,
    interrupted: bool,
    fatal: str | None,
    return_code: int,
    temp_dir: Path,
    paths: dict[str, Path],
    cache_stats: dict[str, Any] | None = None,
    deadlist: DeadList | None = None,
    geo_stats: dict[str, Any] | None = None,
    session: "Session | None" = None,
    not_checked: int = 0,
) -> dict[str, Any]:
    hygiene = _hygiene(temp_dir, info.path if info else None, runner, sink, stats)
    if stats is not None:
        checked = stats.counters["checked"]
        completed = stats.completed()
        latency = stats.latency_summary()
        resources = {
            "python_cpu_sec": round(stats.python_cpu_seconds, 2),
            "xray_cpu_sec": round(runner.xray_cpu_seconds, 2) if runner else 0.0,
            "total_cpu_sec": round(stats.total_cpu_seconds, 2),
            "peak_python_rss_mb": round(stats.peak_python_rss / 1048576, 1),
            "peak_xray_rss_mb": round(stats.peak_xray_rss / 1048576, 1),
            "peak_total_rss_mb": round(stats.peak_total_rss / 1048576, 1),
            "peak_cpu_percent": round(stats.peak_cpu_percent, 1),
        }
        totals = {
            "lines_read": reader.lines_seen if reader else 0,
            "unique_configs": reader.unique if reader else 0,
            "duplicates": reader.duplicates if reader else 0,
            "empty_lines": reader.empty if reader else 0,
            "comment_lines": reader.comments if reader else 0,
            "cache_dups": stats.counters.get("cache_dups", 0),
            "skipped_deadlist": stats.counters.get("skipped_deadlist", 0),
            "not_checked": not_checked,
            "parsed": stats.counters["parsed"],
            "checked": checked,
            "passed": stats.counters["passed"],
            "failed": stats.counters["failed"],
            "unsupported": stats.counters["unsupported"],
            "parse_errors": stats.counters["parse_errors"],
            "cancelled": stats.counters["cancelled"],
            "completed": completed,
            "pass_rate_percent": round(stats.counters["passed"] / checked * 100, 2) if checked else 0.0,
            "check_rate_per_sec": round(checked / elapsed, 2) if elapsed > 0 else 0.0,
            "throughput_configs_per_sec": round(completed / elapsed, 2) if elapsed > 0 else 0.0,
        }
        schemes = {}
        for scheme in sorted(stats.schemes):
            values = stats.schemes[scheme]
            schemes[scheme] = {
                "parsed": values["parsed"],
                "checked": values["checked"],
                "passed": values["passed"],
                "failed": values["failed"],
                "unsupported": values["unsupported"],
                "parse_errors": values["parse_errors"],
            }
        unsupported = dict(sorted(stats.unsupported_reasons.items()))
        parse_errors = dict(sorted(stats.parse_error_reasons.items()))
        failures = dict(sorted(stats.error_status.items()))
        runner_stats = {
            "batches_started": runner.batches_started if runner else 0,
            "batches_failed_start": runner.batches_failed if runner else 0,
            "invalid_configs": runner.invalid_configs if runner else 0,
            "process_crashes": runner.process_crashes if runner else 0,
            "batch_size": settings.batch_size,
            "workers": settings.workers,
        }
    else:
        latency = {}
        resources = {}
        totals = {}
        schemes = {}
        unsupported = {}
        parse_errors = {}
        failures = {}
        runner_stats = {}

    environment: dict[str, Any] = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "cpu_logical": os.cpu_count(),
    }
    if psutil is not None:
        try:
            environment["cpu_physical"] = psutil.cpu_count(logical=False)
            environment["total_ram_gb"] = round(psutil.virtual_memory().total / (1024**3), 1)
            environment["psutil"] = psutil.__version__
        except (psutil.Error, OSError):
            pass

    xray_info: dict[str, Any] = {}
    if info is not None:
        xray_info = {
            "path": str(info.path),
            "version": info.version,
            "tag": info.tag,
            "updated_this_run": info.updated,
            "size_bytes": info.path.stat().st_size if info.path.exists() else None,
        }
        try:
            digest = hashlib.sha256()
            with info.path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            xray_info["sha256"] = digest.hexdigest()
        except OSError:
            pass

    return {
        "schema_version": 1,
        "program": PROGRAM_NAME,
        "program_version": PROGRAM_VERSION,
        "mode": mode,
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "started_at": started_iso,
        "elapsed_sec": round(elapsed, 3),
        "interrupted": interrupted,
        "fatal_error": fatal,
        "exit_code": return_code,
        "settings": {
            "input": str(paths["input"]),
            "output": str(paths["pass"]),
            "reports_dir": str(paths.get("report", "")) or None,
            "cache_file": str(CACHE_FILE),
            "deadlist_file": str(DEAD_FILE),
            "workers": settings.workers,
            "batch_size": settings.batch_size,
            "timeout_sec": settings.timeout,
            "startup_timeout_sec": settings.startup_timeout,
            "target_url": settings.target_url,
            "limit": settings.limit,
            "auto_update_core": settings.auto_update_core,
            "cache_save": settings.cache_save,
            "cache_recheck": settings.cache_recheck,
            "deadlist_enabled": settings.deadlist_enabled,
            "deadlist_min_cycles": settings.deadlist_min_cycles,
            "geo_enabled": settings.geo_enabled,
            "pipe_rest_minutes": settings.pipe_rest_minutes,
            "watch_hash_check": settings.watch_hash_check,
        },
        "input": {
            "path": str(paths["input"]),
            "size_bytes": paths["input"].stat().st_size if paths["input"].exists() else None,
            "total_lines_estimated": total_raw,
        },
        "xray": xray_info,
        "totals": totals,
        "schemes": schemes,
        "unsupported_reasons": unsupported,
        "parse_error_reasons": parse_errors,
        "failure_reasons": failures,
        "latency_ms": latency,
        "resources": resources,
        "runner": runner_stats,
        "environment": environment,
        "hygiene": hygiene,
        "outputs": {
            "pass_lines": sink.pass_count if sink is not None else 0,
            "results_lines": sink._results_written if sink is not None else 0,
        },
        # --- Новые поля (schema_version=1 расширяется без ломки старых) ---
        "cache": cache_stats or {},
        "skiplist": deadlist.summary() if deadlist is not None else {"enabled": False},
        "geo": geo_stats or {},
        "cycle_history": list(session.cycle_history) if session is not None else [],
    }


def write_report(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Сессия процесса (циклы конвейера/слежения)
# ---------------------------------------------------------------------------
class Session:
    """Состояние между прогонами внутри одного процесса (меню/watch/pipe)."""

    def __init__(self) -> None:
        self.cycle_n = 0
        self.cycle_history: list[dict[str, Any]] = []


def _resolve_path(value: str | os.PathLike[str], base: Path = BASE_DIR) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = base / path
    return path.resolve()


class PassBuffer:
    """Живые конфиги до записи в pass.txt: буфер -> гео -> rename -> запись.

    По решению пользователя pass.txt НЕ пополняется, пока не закончатся
    определение страны и добавление имён. Если гео выключено — буфер
    сливается сразу после проверки. На прерывании буфер сливается СЫРЫМИ
    строками (лучше ссылка без страны, чем потерянный живой конфиг).
    """

    def __init__(self, sink: OutputSink, *, settings: Settings, console: Console) -> None:
        self._sink = sink
        self._settings = settings
        self._console = console
        self._items: list[CheckItem] = []
        self.geo_resolved = 0
        self.geo_missed = 0
        self.geo_elapsed = 0.0
        self._next_profile_number = 1

    def add(self, item: CheckItem) -> None:
        self._items.append(item)

    def pending(self) -> int:
        return len(self._items)

    async def flush(
        self,
        *,
        xray_path: Path,
        temp_dir: Path,
        tracker: ProcessTracker,
        force_raw: bool = False,
    ) -> int:
        """Сливает буфер в pass.txt (после гео, либо сырыми). Возвращает число строк."""
        if not self._items:
            return 0
        items, self._items = self._items, []
        use_geo = bool(self._settings.geo_enabled) and not force_raw
        heart = "🖤"
        if use_geo:
            self._console.always("\n  Выбери тип TXT перед GeoIP:")
            self._console.always("    1. ЧС — чёрное сердце 🖤")
            self._console.always("    2. БС — белое сердце 🤍")
            while True:
                choice = _ask("  > ")
                if choice is None or not choice.strip() or choice.strip() == "1":
                    heart = "🖤"
                    break
                if choice.strip() == "2":
                    heart = "🤍"
                    break
                self._console.warn("Введи 1 (ЧС) или 2 (БС)")
        chunk_size = max(10, int(self._settings.batch_size))
        written = 0
        started = time.monotonic()
        for pos in range(0, len(items), chunk_size):
            part = items[pos:pos + chunk_size]
            if use_geo:
                geo_started = time.monotonic()
                self._console.info(
                    f"🌍 BUNKER GEO: обрабатываю {pos + 1}-{pos + len(part)} "
                    f"из {len(items)} живых конфигов…")
                geo_task = asyncio.create_task(geo_enrich(
                    part,
                    xray_path=xray_path,
                    temp_dir=temp_dir,
                    tracker=tracker,
                    geo_enabled=True,
                    geo_cascade=bool(self._settings.geo_cascade),
                    geo_suffix=self._settings.geo_suffix,
                    geo_timeout=float(self._settings.geo_timeout),
                    startup_timeout=float(self._settings.startup_timeout),
                    number_start=self._next_profile_number,
                    heart=heart,
                ))
                hard_limit = max(45.0, float(self._settings.geo_timeout) * 6.0)
                try:
                    while not geo_task.done():
                        try:
                            await asyncio.wait_for(asyncio.shield(geo_task), timeout=5.0)
                        except asyncio.TimeoutError:
                            elapsed = time.monotonic() - geo_started
                            self._console.info(
                                f"🌍 BUNKER GEO: ещё работаю ({elapsed:.0f} с), "
                                f"готово {pos}/{len(items)}; проверка не остановлена")
                        if time.monotonic() - geo_started > hard_limit:
                            raise asyncio.TimeoutError
                    lines, resolved = geo_task.result()
                except asyncio.TimeoutError:
                    geo_task.cancel()
                    await asyncio.gather(geo_task, return_exceptions=True)
                    log.warning("гео превысило лимит %.1f с; этот батч записываю без страны", hard_limit)
                    self._console.warn(
                        f"🌍 GEO timeout ({hard_limit:.0f} с): сохраняю {len(part)} живых "
                        "конфигов без страны и продолжаю")
                    lines, resolved = rename_unknown(part, self._next_profile_number, heart), 0
                except Exception as exc:
                    log.warning("ошибка гео (%s): %s; записываю без страны", type(exc).__name__, exc)
                    self._console.warn(f"🌍 GEO ошибка: {exc}; сохраняю без страны")
                    lines, resolved = rename_unknown(part, self._next_profile_number, heart), 0
                self.geo_resolved += resolved
                self.geo_missed += len(part) - resolved
                self._console.info(
                    f"🌍 BUNKER GEO: готово за {time.monotonic() - geo_started:.1f} с — "
                    f"страна определена {resolved}/{len(part)}")
            else:
                lines = rename_unknown(part, self._next_profile_number, heart)
            self._next_profile_number += len(part)
            for line in lines:
                self._sink.write_pass_line(line)
            written += len(lines)
        self.geo_elapsed += time.monotonic() - started
        return written


class CheckEngine:
    """Очередь батчей + пул воркеров. Сама проверка — в BatchRunner.

    Воркер: берёт батч строк, разбирает каждую (parse_input_line), живые
    outbound'ы отдаёт BatchRunner.run. Результаты попадают в Stats, OutputSink,
    кэш, deadlist и PassBuffer. Каждый конфиг проверяется ровно один раз.
    """

    def __init__(
        self,
        *,
        runner: BatchRunner,
        stats: Stats,
        sink: OutputSink,
        pass_buffer: PassBuffer,
        cache: CacheStore | None,
        deadlist: DeadList | None,
        cycle: int,
        workers: int,
        settings: Settings,
    ) -> None:
        self._runner = runner
        self._stats = stats
        self._sink = sink
        self._pass_buffer = pass_buffer
        self._cache = cache
        self._deadlist = deadlist
        self._cycle = cycle
        self._settings = settings
        self.queue: asyncio.Queue[tuple[str, list[tuple[int, str]]] | None] = asyncio.Queue(
            maxsize=max(2, workers * 2)
        )
        self.dispatched_lines = 0
        self.done_lines = 0
        self.dispatched_batches = 0
        self.done_batches = 0
        self.stop_event = asyncio.Event()
        self.last_result_ts = time.monotonic()
        self.workers = [asyncio.create_task(self._worker(i)) for i in range(workers)]

    # -- очередь ----------------------------------------------------------
    def busy_lines(self) -> int:
        return self.dispatched_lines - self.done_lines

    def idle(self) -> bool:
        return self.queue.empty() and self.busy_lines() == 0

    async def wait_done(self) -> None:
        await self.queue.join()

    async def submit(self, source: str, batch: list[tuple[int, str]]) -> bool:
        if self.stop_event.is_set() or not batch:
            return False
        while True:
            if self.stop_event.is_set():
                return False
            try:
                await asyncio.wait_for(self.queue.put((source, batch)), timeout=0.5)
                break
            except asyncio.TimeoutError:
                continue
        self.dispatched_lines += len(batch)
        self.dispatched_batches += 1
        return True

    # -- воркеры ----------------------------------------------------------
    def _on_reject(self, line_no: int, uri: str, kind: str, text: str) -> None:
        if self._deadlist is not None:
            status = "unsupported" if kind == "unsupported" else "invalid_config"
            self._deadlist.record(uri, status, text, self._cycle)

    async def _on_result(self, item: CheckItem, outcome: Outcome) -> None:
        self._stats.record_result(item, outcome)
        self._sink.write_result(item, outcome)
        self.last_result_ts = time.monotonic()
        if outcome.ok:
            self._pass_buffer.add(item)
            if self._cache is not None and self._settings.cache_save:
                self._cache.mark_alive(item.uri)
        else:
            # Транзиентные исходы кэш не трогают (timeout/network_error/
            # internal_error); устойчивые снимают конфиг с кэша.
            if (
                self._cache is not None
                and outcome.status not in ("timeout", "network_error", "internal_error", "cancelled")
            ):
                self._cache.mark_removed(item.uri)
            if self._deadlist is not None:
                self._deadlist.record(item.uri, outcome.status, outcome.detail, self._cycle)

    async def _worker(self, wid: int) -> None:
        while True:
            item = await self.queue.get()
            try:
                if item is None:
                    return
                _source, batch = item
                if self.stop_event.is_set():
                    self._stats.counters["not_checked"] += len(batch)
                    continue
                items: list[CheckItem] = []
                for line_no, uri in batch:
                    ci = parse_input_line(line_no, uri, self._stats, self._sink, self._on_reject)
                    if ci is not None:
                        items.append(ci)
                if items and not self.stop_event.is_set():
                    await self._runner.run(items, self._on_result)
                self.done_lines += len(batch)
                self.done_batches += 1
                self.last_result_ts = time.monotonic()
            except asyncio.CancelledError:
                raise
            except Exception:  # pragma: no cover - защитная сетка воркера
                log.exception("воркер %d: сбой на батче из %d строк", wid, len(batch))
                self._stats.counters["not_checked"] += len(batch)
                self.done_lines += len(batch)
                self.done_batches += 1
            finally:
                self.queue.task_done()

    # -- остановка --------------------------------------------------------
    async def close(self) -> None:
        """Останавливает воркеров; недоставленные батчи считаются не проверенными."""
        self.stop_event.set()
        while True:
            try:
                _s, batch = self.queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            self._stats.counters["not_checked"] += len(batch)
            self.queue.task_done()
        for worker in self.workers:
            worker.cancel()
        await asyncio.gather(*self.workers, return_exceptions=True)


# ---------------------------------------------------------------------------
# Очередь источников: кэш (перепроверка) -> вход (без кэш-дублей и dead-строк)
# ---------------------------------------------------------------------------
async def feed_cache_and_input(
    engine: CheckEngine,
    *,
    settings: Settings,
    stats: Stats,
    reader: InputReader | None,
    cache: CacheStore | None,
    deadlist: DeadList | None,
) -> None:
    batch_size = int(settings.batch_size)
    if cache is not None and settings.cache_recheck:
        lines = cache.recheck_lines()
        for pos in range(0, len(lines), batch_size):
            chunk = []
            for line in lines[pos:pos + batch_size]:
                if deadlist is not None and deadlist.is_dead(line):
                    deadlist.skipped += 1
                    stats.counters["skipped_deadlist"] += 1
                    continue
                chunk.append((0, line))
            if chunk and not await engine.submit("cache", chunk):
                return
    if reader is None:
        return
    while True:
        batch = await asyncio.to_thread(reader.next_batch, batch_size)
        if not batch:
            break
        kept: list[tuple[int, str]] = []
        for line_no, uri in batch:
            if cache is not None and cache.has(uri):
                stats.counters["cache_dups"] += 1
                continue
            if deadlist is not None and deadlist.is_dead(uri):
                deadlist.skipped += 1
                stats.counters["skipped_deadlist"] += 1
                continue
            kept.append((line_no, uri))
        if kept and not await engine.submit("main", kept):
            return


async def _progress_loop(
    stop: asyncio.Event,
    *,
    settings: Settings,
    console: Console,
    stats: Stats,
    rate: RateMeter,
    engine: CheckEngine,
    total: int,
    runner: BatchRunner,
) -> None:
    stall_warned = 0
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=max(0.2, float(settings.progress_refresh)))
            break
        except asyncio.TimeoutError:
            pass
        done = (
            stats.completed()
            + stats.counters.get("cache_dups", 0)
            + stats.counters.get("skipped_deadlist", 0)
        )
        rate.push(done)
        r = rate.rate()
        eta = _fmt_eta((total - done) / r) if r > 0 and total > done else "—"
        stats.sample(runner)
        view = {
            "passed": stats.counters["passed"],
            "dead": stats.counters["failed"],
            "proto_alive": stats.proto_alive,
        }
        console.progress(_progress_line(
            console, settings, view, done, total, r, eta,
            (engine.done_batches, engine.dispatched_batches)))
        idle = time.monotonic() - engine.last_result_ts
        if idle >= settings.stall_warn_seconds:
            lvl = int((idle - settings.stall_warn_seconds) // 60) + 1
            if lvl > stall_warned:
                stall_warned = lvl
                console.warn(_stall_hint(idle, settings.workers))


async def _stall_watchdog(stop: asyncio.Event, engine: "CheckEngine", stats: "Stats") -> None:
    """Отладка зависаний (включается переменной окружения XC_DEBUG_STALL=1).

    Если результаты не приходят дольше 30 с, пишет в logs/BUNKER_CHECKER/
    stall_dump_N.txt стеки ВСЕХ asyncio-задач (Task.print_stack показывает
    точную точку ожидания каждой задачи) и сводку сокетов процесса.
    """
    n = 0
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=5)
            return
        except asyncio.TimeoutError:
            pass
        idle = time.monotonic() - engine.last_result_ts
        if idle < 30:
            continue
        n += 1
        try:
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            path = LOG_DIR / f"stall_dump_{n}.txt"
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(
                    f"=== stall #{n} {datetime.now().isoformat(timespec='seconds')} "
                    f"idle={idle:.0f}s checked={stats.completed()} "
                    f"dispatched={engine.dispatched_lines} done={engine.done_lines} "
                    f"busy={engine.busy_lines()} qsize={engine.queue.qsize()} "
                    f"batches={engine.done_batches}/{engine.dispatched_batches} ===\n")
                for task in asyncio.all_tasks():
                    if task is asyncio.current_task():
                        continue
                    handle.write(f"\n---- task {task.get_name()} done={task.done()}\n")
                    task.print_stack(file=handle)
            if psutil is not None:
                from collections import Counter as _C
                cnt = _C(str(c.status) for c in psutil.Process().net_connections())
                with open(path, "a", encoding="utf-8") as handle:
                    handle.write("\nsockets: " + repr(dict(cnt)) + "\n")
            log.warning("стек зависания записан: %s (без результатов %.0f с)", path, idle)
        except Exception as exc:  # pragma: no cover
            log.warning("stall dump не удался: %r", exc)


def _print_run_header(
    console: Console,
    settings: Settings,
    *,
    info: XrayInfo,
    in_path: Path,
    out_path: Path,
    total_input: int,
    cache_total: int,
    deadlist: DeadList | None,
    extra_lines: Iterable[str] = (),
) -> None:
    if settings.clear_screen:
        console.clear_screen()
    if settings.show_banner:
        console.banner(LOGO)
        console.always()
    console.header("═══ Конфигурация прогона ═══")
    console.info(f"Ядро: {info.path}  ({info.version})")
    console.info(f"Вход: {in_path} ({total_input} ссылок)")
    console.info(f"Выход: {out_path}")
    console.info(f"Нагрузка: {settings.workers} × {settings.batch_size} = "
                 f"{settings.workers * settings.batch_size} параллельно")
    console.info(f"Тест: {settings.target_url}")
    console.info(f"Таймауты: тест {settings.timeout:g}с (только сеть), "
                 f"старт ядра {settings.startup_timeout}с")
    if cache_total:
        console.info(f"Кэш: {cache_total} перепроверка; совпадающие с кэшем "
                     f"строки входа пропускаются")
        if settings.cache_recheck and cache_total >= 20000:
            console.warn(f"Кэш огромный ({cache_total}) и включена его "
                         f"перепроверка — КАЖДЫЙ прогон будет заново проверять "
                         f"весь кэш. Выключите 'Перепроверять кэш перед "
                         f"стартом' (cache_recheck) в настройках.")
    elif settings.cache_save:
        console.info("Кэш: пополняется живыми")
    if deadlist is not None:
        console.info(f"Список смерти: вкл (порог {deadlist.min_cycles} циклов), "
                     f"в архиве {len(deadlist._dead)} строк")
    else:
        console.info("Список смерти: выкл")
    if settings.geo_enabled:
        console.info(f"Гео: вкл (каскад: {'вкл' if settings.geo_cascade else 'выкл'}, "
                     f"суффикс: {settings.geo_suffix or '—'}) — pass.txt пишется "
                     f"после определения страны")
    else:
        console.info("Гео: выкл")
    for line in extra_lines:
        console.info(line)
    console.always()


def _print_summary(
    console: Console,
    settings: Settings,
    stats: Stats,
    *,
    grand_total: int,
    out_path: Path,
    elapsed: float,
    cache_lines: tuple[int, int, int] | None,
    deadlist: DeadList | None,
    interrupted: bool,
    pass_buffer: PassBuffer | None,
    not_checked: int,
) -> None:
    console.always()
    console.header("═══ Итоги ═══")
    console.info(f"Всего: {grand_total}  ·  Проверено: {stats.completed()}")
    console.ok(f"Рабочих: {stats.counters['passed']}  → {out_path}")
    console.warn(f"Мёртвых: {stats.counters['failed']}")
    if stats.error_status:
        top = sorted(stats.error_status.items(), key=lambda kv: -kv[1])[:8]
        console.info("Причины отказа: " + " · ".join(f"{k} {v}" for k, v in top))
    tested = stats.counters["passed"] + stats.counters["failed"]
    if tested:
        console.info(f"Доля живых среди проверенных: {100.0 * stats.counters['passed'] / tested:.1f}%")
    if stats.counters["unsupported"]:
        console.warn(f"Конв. ошибок (unsupported): {stats.counters['unsupported']}")
    if stats.counters["parse_errors"]:
        console.warn(f"Ошибок парсинга: {stats.counters['parse_errors']}")
    if stats.counters["duplicates"]:
        console.info(f"Дубликатов во входе: {stats.counters['duplicates']}")
    if stats.counters.get("cache_dups"):
        console.info("Из входа пропущено (уже в кэше): %d" % stats.counters["cache_dups"])
    if stats.counters.get("skipped_deadlist"):
        console.info("Пропущено списком смерти: %d" % stats.counters["skipped_deadlist"])
    if not_checked or stats.counters.get("not_checked"):
        console.error(
            f"НЕ ПРОВЕРЕНО (прерывание/сбой): {not_checked + stats.counters.get('not_checked', 0)} "
            f"- это НЕ мёртвые, они будут проверены при следующем прогоне")
    if deadlist is not None:
        s = deadlist.summary()
        if s["archived_this_cycle"] or s["resurrected_this_cycle"]:
            console.info(f"Список смерти: в архив +{s['archived_this_cycle']}, "
                         f"оживлено {s['resurrected_this_cycle']}, всего в архиве {s['dead_lines']}")
    if cache_lines is not None:
        write_ok, added, removed, final_size = cache_lines
        if added or removed:
            console.ok(f"Кэш: +{added} новых, -{removed} снято (всего {final_size})"
                       + ("" if write_ok else "  [ЗАПИСЬ НЕ УДАЛАСЬ]"))
    if pass_buffer is not None and settings.geo_enabled and pass_buffer.geo_resolved + pass_buffer.geo_missed:
        total_geo = pass_buffer.geo_resolved + pass_buffer.geo_missed
        console.info(f"Гео: страна определена для {pass_buffer.geo_resolved}/{total_geo} "
                     f"({pass_buffer.geo_elapsed:.1f} с)")
    if settings.show_protocol_stats and stats.proto_alive:
        console.always("Протоколы: " + " · ".join(
            console.paint(f"{lbl} {stats.proto_alive[k]}", "green")
            for k, lbl in PROTO_LABELS if stats.proto_alive.get(k)))
    console.info(f"Время: {_fmt_eta(elapsed)} "
                 f"({stats.completed() / max(elapsed, 0.1):.0f} к/с)")
    if interrupted:
        console.warn("Прервано (сохранено всё проверенное)")


async def run_once(settings: Settings, console: Console, session: Session, *, mode: str = "once") -> int:
    """Один сетевой прогон (режимы --once и --watch)."""
    t_start = time.monotonic()
    started_iso = datetime.now().astimezone().isoformat(timespec="seconds")
    interrupted = False
    fatal: str | None = None
    return_code = 0
    not_checked = 0

    in_path = _resolve_path(settings.in_path)
    if not in_path.is_file():
        console.error(f"Вход не найден: {in_path}")
        return 2
    out_path = _resolve_path(settings.out_path)
    reports_dir = _resolve_path(settings.reports_dir)
    paths = {
        "input": in_path,
        "pass": out_path,
        "report": reports_dir / "report.json",
        "results": reports_dir / "results.jsonl",
        "rejected": reports_dir / "rejected.txt",
    }
    try:
        target = Target.parse(settings.target_url)
    except ValueError as exc:
        console.error(f"URL теста: {exc}")
        return 2

    ensure_dirs()
    temp_dir = TEMP_DIR
    total_input = count_file_lines(in_path, settings.limit)
    if not total_input and mode == "once":
        console.error(f"{in_path} пуст")
        return 2

    reader: InputReader | None = None
    stats = Stats(total_input)
    sink: OutputSink | None = None
    pass_buffer: PassBuffer | None = None
    runner: BatchRunner | None = None
    engine: CheckEngine | None = None
    progress_stop = asyncio.Event()
    progress_task: asyncio.Task[Any] | None = None
    cache = CacheStore(CACHE_FILE)
    cache.load()
    cache_result: tuple[int, int, int] | None = None

    # deadlist: только для циклических режимов; в --once полностью выключен.
    deadlist: DeadList | None = None
    if mode == "watch" and settings.deadlist_enabled:
        session.cycle_n += 1
        deadlist = DeadList(DEAD_FILE, DEAD_META_FILE, settings.deadlist_min_cycles)
        deadlist.begin_cycle(session.cycle_n, out_path)
        if deadlist.resurrected:
            console.warn(f"Список смерти: {deadlist.resurrected} конфигов ожили "
                         f"(найдены в pass.txt) — вернул в проверку")

    cache_total = len(cache.recheck_lines()) if settings.cache_recheck else 0
    stats.total_raw = total_input + cache_total
    grand_total = stats.total_raw

    tracker = ProcessTracker(temp_dir / "xray.pids.json")
    killed = tracker.reap()
    if killed:
        log.warning("завершены процессы прошлого запуска: %s", killed)

    info: XrayInfo | None = None
    try:
        manager = XrayManager(BASE_DIR, temp_dir,
                              no_update=not settings.auto_update_core, tracker=tracker)
        if settings.core_path:
            manager.path = _resolve_path(settings.core_path)
            if not manager.path.exists():
                raise XrayError(f"указанный xray.exe не найден: {manager.path}")
            version = manager.detect_version()
            if not version:
                raise XrayError(f"не удалось определить версию {manager.path}")
            info = XrayInfo(manager.path, version, "custom", False)
            manager.health_check()
        else:
            info = await asyncio.to_thread(manager.ensure)
        manager.cleanup_stale_temp()
        log.info("использую Xray %s (%s)", info.version, info.path)

        sink = OutputSink(
            pass_path=out_path,
            pass_mode="w" if settings.overwrite_out else "a",
            results_path=paths["results"],
            rejected_path=paths["rejected"],
            reports_enabled=settings.reports_enabled,
        )
        pass_buffer = PassBuffer(sink, settings=settings, console=console)
        runner = BatchRunner(
            info.path,
            target,
            timeout=settings.timeout,
            startup_timeout=settings.startup_timeout,
            temp_dir=temp_dir,
            tracker=tracker,
            max_batch_size=settings.batch_size,
        )
        engine = CheckEngine(
            runner=runner,
            stats=stats,
            sink=sink,
            pass_buffer=pass_buffer,
            cache=cache,
            deadlist=deadlist,
            cycle=session.cycle_n,
            workers=settings.workers,
            settings=settings,
        )
        rate = RateMeter(settings.rate_window)

        _print_run_header(
            console, settings,
            info=info, in_path=in_path, out_path=out_path,
            total_input=total_input, cache_total=cache_total, deadlist=deadlist,
        )

        progress_task = asyncio.create_task(_progress_loop(
            progress_stop,
            settings=settings, console=console, stats=stats, rate=rate,
            engine=engine, total=grand_total, runner=runner,
        ))
        if os.environ.get("XC_DEBUG_STALL"):
            asyncio.create_task(_stall_watchdog(progress_stop, engine, stats))
        reader = InputReader(in_path, settings.limit)
        await feed_cache_and_input(
            engine, settings=settings, stats=stats, reader=reader,
            cache=cache, deadlist=deadlist,
        )
        if not engine.stop_event.is_set():
            await engine.wait_done()

        # --- финализация: гео -> pass.txt -> сортировка -> кэш/deadlist ---
        if sink is not None:
            await pass_buffer.flush(xray_path=info.path, temp_dir=temp_dir, tracker=tracker)
            sort_out(out_path)
        if cache is not None:
            cache_result = cache.flush()
        if deadlist is not None:
            deadlist.save()
        if settings.reports_enabled:
            session.cycle_history.append({
                "mode": mode,
                "cycle": session.cycle_n,
                "checked": stats.completed(),
                "passed": stats.counters["passed"],
                "failed": stats.counters["failed"],
                "elapsed_sec": round(time.monotonic() - t_start, 3),
            })

    except asyncio.CancelledError:
        interrupted = True
        return_code = 130
        sigint_ignore()
        console.warn("^C — остановка: снимаю процессы Xray…")
        # Килл — ПЕРВЫМ делом, в отдельном потоке: мгновенно освобождает
        # CPU, под голодом которого штатная очистка растягивалась на минуты,
        # и гарантирует отсутствие сирот при закрытии окна.
        try:
            killed = await asyncio.to_thread(tracker.kill_all)
            if killed:
                console.warn(f"процессы Xray остановлены: {len(killed)} "
                             f"(PID: {', '.join(map(str, killed))})")
            else:
                console.warn("активных процессов Xray не было")
        except Exception:  # pragma: no cover
            log.exception("аварийный килл Xray не удался")
    except (XrayError, ValueError, OSError) as exc:
        fatal = f"{type(exc).__name__}: {exc}"
        return_code = 2
        log.error("критическая ошибка: %s", fatal)
        console.error(fatal)
    except Exception as exc:  # pragma: no cover
        fatal = f"{type(exc).__name__}: {exc}"
        return_code = 2
        log.exception("непредвиденная критическая ошибка")
        console.error(fatal)
    finally:
        progress_stop.set()
        if interrupted:
            console.warn("останавливаю воркеров…")
        if engine is not None:
            not_checked = stats.counters.get("not_checked", 0)
            await engine.close()
        if runner is not None:
            await runner.shutdown()
        if sink is not None and pass_buffer is not None and pass_buffer.pending():
            # Прерывание/ошибка: сливаем живых СЫРЫМИ, чтобы ничего не потерять.
            try:
                assert info is not None
                written = await pass_buffer.flush(
                    xray_path=info.path, temp_dir=temp_dir, tracker=tracker, force_raw=True)
                if written and not interrupted:
                    console.warn(f"Буфер pass.txt слит без гео: {written}")
            except Exception:  # pragma: no cover
                log.exception("не удалось слить буфер pass.txt")
        if reader is not None:
            stats.counters["duplicates"] = reader.duplicates
            reader.close()
        if sink is not None:
            sink.close()
        if cache is not None and cache_result is None:
            cache_result = cache.flush()
        stats.finalize(runner)
        if interrupted:
            console.warn("очистка завершена: результаты и кэш сохранены")

        elapsed = time.monotonic() - t_start
        try:
            console.clear_progress()
        except Exception:  # pragma: no cover
            pass
        _print_summary(
            console, settings, stats,
            grand_total=grand_total, out_path=out_path, elapsed=elapsed,
            cache_lines=cache_result, deadlist=deadlist,
            interrupted=interrupted,
            pass_buffer=pass_buffer if (sink is not None and pass_buffer is not None) else None,
            not_checked=not_checked,
        )
        if settings.reports_enabled and sink is not None:
            try:
                report = build_report(
                    settings=settings, mode=mode, stats=stats, reader=reader,
                    total_raw=grand_total, sink=sink, info=info, runner=runner,
                    started_iso=started_iso, elapsed=elapsed,
                    interrupted=interrupted, fatal=fatal, return_code=return_code,
                    temp_dir=temp_dir, paths=paths,
                    cache_stats={
                        "file": str(CACHE_FILE),
                        "loaded": cache.loaded if cache else 0,
                        "recheck_lines": cache_total,
                        "cache_dups": stats.counters.get("cache_dups", 0),
                        "added": cache_result[1] if cache_result else 0,
                        "removed": cache_result[2] if cache_result else 0,
                        "final_size": cache_result[3] if cache_result else 0,
                        "write_ok": cache_result[0] if cache_result else True,
                    },
                    deadlist=deadlist,
                    geo_stats={
                        "enabled": settings.geo_enabled,
                        "resolved": pass_buffer.geo_resolved,
                        "missed": pass_buffer.geo_missed,
                        "elapsed_sec": round(pass_buffer.geo_elapsed, 3),
                    } if (sink is not None and pass_buffer is not None) else {},
                    session=session,
                    not_checked=not_checked,
                )
                write_report(paths["report"], report)
                log.info("отчёт: %s", paths["report"])
                if not report["hygiene"]["clean"]:
                    log.warning("гигиена не идеальна: %s", report["hygiene"])
            except Exception:  # pragma: no cover
                log.exception("не удалось записать отчёт")
    return return_code


async def run_parse_only(settings: Settings, console: Console) -> int:
    """Только разбор ссылок, без сети и без изменения pass.txt."""
    started_iso = datetime.now().astimezone().isoformat(timespec="seconds")
    t_start = time.monotonic()
    fatal: str | None = None
    return_code = 0

    in_path = _resolve_path(settings.in_path)
    if not in_path.is_file():
        console.error(f"Вход не найден: {in_path}")
        return 2
    reports_dir = _resolve_path(settings.reports_dir)
    paths = {
        "input": in_path,
        "pass": _resolve_path(settings.out_path),
        "report": reports_dir / "report.json",
        "results": reports_dir / "results.jsonl",
        "rejected": reports_dir / "rejected.txt",
    }

    console.header(f"═══ {PROGRAM_NAME} {PROGRAM_VERSION} (parse-only) ═══")
    total_raw = count_file_lines(in_path, settings.limit)
    console.info(f"Вход: {in_path} ({total_raw} строк)")
    stats = Stats(total_raw)
    reader: InputReader | None = None
    sink: OutputSink | None = None
    try:
        sink = OutputSink(
            pass_path=None,  # parse-only: pass.txt не трогаем
            results_path=paths["results"],
            rejected_path=paths["rejected"],
            reports_enabled=settings.reports_enabled,
        )
        reader = InputReader(in_path, settings.limit)
        while True:
            batch = reader.next_batch(settings.batch_size)
            if not batch:
                break
            for line_no, uri in batch:
                parse_input_line(line_no, uri, stats, sink)
            if reader.lines_seen % 20000 < settings.batch_size:
                console.info(
                    f"разобрано={reader.lines_seen}, parsed={stats.counters['parsed']}, "
                    f"unsupported={stats.counters['unsupported']}, ошибки={stats.counters['parse_errors']}")
    except Exception as exc:  # pragma: no cover
        fatal = f"{type(exc).__name__}: {exc}"
        return_code = 2
        log.exception("критическая ошибка parse-only")
        console.error(fatal)
    finally:
        if reader is not None:
            reader.close()
        if sink is not None:
            sink.close()
        stats.finalize(None)
        elapsed = time.monotonic() - t_start
        console.ok(
            f"parse-only: parsed={stats.counters['parsed']}, "
            f"unsupported={stats.counters['unsupported']}, "
            f"ошибки={stats.counters['parse_errors']}, {_fmt_eta(elapsed)}")
        if settings.reports_enabled:
            try:
                report = build_report(
                    settings=settings, mode="parse_only", stats=stats, reader=reader,
                    total_raw=total_raw, sink=sink, info=None, runner=None,
                    started_iso=started_iso, elapsed=elapsed,
                    interrupted=False, fatal=fatal, return_code=return_code,
                    temp_dir=TEMP_DIR, paths=paths)
                write_report(paths["report"], report)
            except Exception:  # pragma: no cover
                log.exception("не удалось записать отчёт")
    return return_code


# ══════════════════════════════════════════════════════════════════════════════
# 13. СЛЕЖЕНИЕ (--watch)
# ══════════════════════════════════════════════════════════════════════════════
# ^C в прогоне — прервать прогон и вернуться к слежению; ^C в ожидании —
# выход с 0. Каждый завершённый прогон = один цикл deadlist.

def file_sig(p):
    try:
        st = p.stat(); return (st.st_size, st.st_mtime)
    except OSError: return None


def file_md5(p):
    try:
        h = hashlib.md5()
        with open(p, "rb") as f:
            for ch in iter(lambda: f.read(1<<20), b""): h.update(ch)
        return h.hexdigest()
    except OSError: return None


def wait_for_change(in_path, last_hash, baseline_sig, settings, console):
    poll = max(0.2, float(settings.watch_poll))
    debounce = max(0.0, float(settings.watch_debounce))
    cur = baseline_sig
    stable = time.monotonic()
    pending = False
    frame = 0
    spinners = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    while True:
        time.sleep(poll)
        sig = file_sig(in_path)
        now = time.monotonic()
        if sig != cur:
            cur = sig; stable = now; pending = True; continue
        if not pending:
            frame += 1
            console.progress(
                console.paint(f" {spinners[frame % len(spinners)]}",
                              console.accent, True)
                + f" Слежу за {in_path.name} · ждём изменений {_hms(int(now - stable))}"
                + console.paint("   (^C — выход)", "gray"))
            continue
        if now - stable < debounce: continue
        pending = False
        if sig is None: return None
        if settings.watch_hash_check:
            h = file_md5(in_path)
            if h is None: continue
            if last_hash is not None and h == last_hash:
                console.clear_progress()
                console.verbose("Размер/дата изменились, содержимое то же — пропуск")
                continue
            return h
        return ""


def run_watch(settings: Settings, console: Console, session: Session) -> int:
    in_path = _resolve_path(settings.in_path)
    console.header("═══ Режим слежения ═══")
    console.info(f"Файл: {in_path}")
    console.info(f"Опрос: {float(settings.watch_poll):g} с, дебаунс: "
                 f"{float(settings.watch_debounce):g} с")
    console.info("^C в прогоне — прервать; в ожидании — выход")
    if not in_path.is_file():
        console.warn("Файла нет — жду появления")
    console.always()

    n_runs = 0
    baseline_sig = file_sig(in_path)
    last_hash = file_md5(in_path) if settings.watch_hash_check and baseline_sig else None
    first = bool(settings.watch_run_on_start) and baseline_sig is not None

    try:
        while True:
            if first:
                first = False
                console.info("Первичный прогон...")
            else:
                new_h = wait_for_change(in_path, last_hash, baseline_sig, settings, console)
                console.clear_progress()
                if new_h is None: continue
                if new_h:
                    last_hash = new_h
                    console.always()
                    console.warn(f"{in_path.name} изменён ({time.strftime('%H:%M:%S')}) — проверяю")
            if not in_path.is_file(): continue
            if n_runs and settings.clear_screen: console.clear_screen()
            if n_runs and settings.show_banner: console.banner(LOGO)
            n_runs += 1
            pre_sig = file_sig(in_path)
            try:
                rc = asyncio.run(run_once(settings, console, session, mode="watch"))
                if rc == 130:
                    console.warn("Прогон прерван — слежение продолжается")
            except KeyboardInterrupt:
                sigint_ignore()
                console.warn("Прогон прерван — слежение продолжается")
            except Exception as e:
                console.error(f"Сбой прогона: {e}")
                time.sleep(max(1.0, float(settings.watch_pause_after)))
            sigint_restore()          # следующий ^C снова работает: прервать слежение
            baseline_sig = pre_sig
            time.sleep(max(0.0, float(settings.watch_pause_after)))
    except KeyboardInterrupt:
        console.clear_progress()
        console.always()
        console.ok("Слежение остановлено (^C)")
        _reap_orphans(console)
        return 0


# ══════════════════════════════════════════════════════════════════════════════
# 14. КОНВЕЙЕР (--pipe)
# ══════════════════════════════════════════════════════════════════════════════
# Фаза A: полный прогон входа (кэш -> вход, deadlist-skip, гео -> pass.txt).
# Фаза B («отдых»): таймер pipe_rest_minutes, каждые pipe_watch_poll секунд
# файл проверяется на новые строки; пришло — проверяем СРАЗУ И ВСЁ. Таймер
# отдыха — НЕ дедлайн: если он истёк, а в очереди работа, фаза B не
# завершается, пока всё не проверит («отдых: таймер истёк, доделываем N»).
# После работы, если таймер ещё идёт, — досижываем до конца таймера.
# Никакого rest_cap и никакого «отложить на следующий цикл».

class TailReader:
    """Читает только новые байты файла (дописывание prefilter'ом)."""

    def __init__(self, path: Path, offset: int = 0) -> None:
        self.path = path
        self.offset = offset
        self._buf = b""

    def reset(self):
        self.offset = 0; self._buf = b""

    def read_new(self):
        try: size = self.path.stat().st_size
        except OSError: return []
        if size < self.offset: self.reset()
        if size == self.offset: return []
        try:
            with open(self.path, "rb") as f:
                f.seek(self.offset)
                chunk = f.read(size - self.offset)
                self.offset = f.tell()
        except OSError: return []
        self._buf += chunk
        parts = self._buf.split(b"\n")
        self._buf = parts.pop()
        return [raw.decode("utf-8", "replace").strip().strip("\r").strip()
                for raw in parts if raw.strip()]


async def _rest_feeder(
    reader: TailReader,
    engine: CheckEngine,
    *,
    settings: Settings,
    stats: Stats,
    cache: CacheStore | None,
    deadlist: DeadList | None,
    seen: set[bytes],
    pending: list[str],
    feed: dict[str, Any],
    stop_ev: asyncio.Event,
) -> None:
    """Фаза B: опрос файла -> батчи в движок. Ничего не теряет: батч либо
    принят движком, либо остаётся в pending."""
    batch_size = int(settings.batch_size)
    silence_flush = max(2.0, float(settings.pipe_watch_poll))
    try:
        while not stop_ev.is_set():
            await asyncio.sleep(max(0.05, float(settings.pipe_watch_poll)))
            if stop_ev.is_set():
                return
            lines = reader.read_new()
            if lines:
                feed["last_new"] = time.monotonic()
                for ln in lines:
                    h = _blake2b_128(ln)
                    if h in seen:
                        feed["dups"] += 1
                        continue
                    seen.add(h)
                    if cache is not None and cache.has(ln):
                        feed["cache_dups"] += 1
                        stats.counters["cache_dups"] += 1
                        continue
                    if deadlist is not None and deadlist.is_dead(ln):
                        deadlist.skipped += 1
                        stats.counters["skipped_deadlist"] += 1
                        continue
                    pending.append(ln)
                    feed["accepted"] += 1
            while len(pending) >= batch_size and not stop_ev.is_set():
                chunk = pending[:batch_size]
                if not await engine.submit("pipe", [(0, x) for x in chunk]):
                    return
                del pending[:batch_size]
                feed["dispatched"] += len(chunk)
            # Хвост при тишине: порог выведен из pipe_watch_poll (отдельный
            # параметр flush исключён по ТЗ) — новые строки не ждут цикла.
            if pending and time.monotonic() - feed["last_new"] >= silence_flush:
                chunk = pending[:]
                if not await engine.submit("pipe", [(0, x) for x in chunk]):
                    return
                del pending[:]
                feed["dispatched"] += len(chunk)
    finally:
        feed["feeder_done"] = True


def _rest_line(
    console: Console,
    settings: Settings,
    stats: Stats,
    *,
    remaining: float,
    overtime: bool,
    busy: int,
    accepted_b: int,
    done_b: int,
    total_b: int,
    alive_b: int,
    dead_b: int,
    reasons: dict[str, int],
    rate: float,
    eta: str,
    phase_stats: dict[str, int],
) -> str:
    """Прогресс-бар фазы B (отдых) — обязателен по спецификации."""
    parts = [console.paint("ОТДЫХ:", "gray")]
    if overtime:
        parts.append(console.paint(f"таймер истёк, доделываем {busy}", "red", True))
    else:
        parts.append(f"осталось {_hms(int(remaining))}")
    parts.append(f"принято {accepted_b}")
    parts.append(f"проверено {done_b}/{total_b}" if total_b else f"проверено {done_b}")
    parts.append(console.paint(f"живых {alive_b}", "green"))
    parts.append(console.paint(f"мёртвых {dead_b}", "red"))
    if reasons:
        top = sorted(reasons.items(), key=lambda kv: -kv[1])[:3]
        parts.append(console.paint("причины " + ", ".join(f"{k} {v}" for k, v in top), "yellow"))
    if settings.show_protocol_stats and stats.proto_alive:
        ps = _proto_line(console, stats.proto_alive)
        if ps:
            parts.append(ps)
    if busy:
        parts.append(f"в очереди {busy}")
        if rate > 0:
            parts.append(f"~{rate:.0f} к/с · ETA {eta}")
    elif not overtime:
        parts.append(console.paint("ждём", "gray"))
    if settings.show_memory:
        parts.append(f"{get_rss_mb():.0f} МБ")
    if phase_stats.get("cache_dups"):
        parts.append(console.paint(f"кэш-дублей {phase_stats['cache_dups']}", "gray"))
    return "  ".join(parts)


async def run_pipeline_async(settings: Settings, console: Console, session: Session) -> int:
    t_start = time.monotonic()
    started_iso = datetime.now().astimezone().isoformat(timespec="seconds")
    interrupted = False
    fatal: str | None = None
    return_code = 0

    rest_sec = max(0.0, float(settings.pipe_rest_minutes)) * 60.0
    in_path = _resolve_path(settings.in_path)
    if not in_path.is_file():
        console.error(f"Вход не найден: {in_path}")
        return 2
    out_path = _resolve_path(settings.out_path)
    reports_dir = _resolve_path(settings.reports_dir)
    paths = {
        "input": in_path, "pass": out_path,
        "report": reports_dir / "report.json",
        "results": reports_dir / "results.jsonl",
        "rejected": reports_dir / "rejected.txt",
    }
    try:
        target = Target.parse(settings.target_url)
    except ValueError as exc:
        console.error(f"URL теста: {exc}")
        return 2

    ensure_dirs()
    temp_dir = TEMP_DIR
    tracker = ProcessTracker(temp_dir / "xray.pids.json")
    killed = tracker.reap()
    if killed:
        log.warning("завершены процессы прошлого запуска: %s", killed)

    info: XrayInfo | None = None
    sink: OutputSink | None = None
    runner: BatchRunner | None = None
    engine: CheckEngine | None = None
    pass_buffer: PassBuffer | None = None
    cache = CacheStore(CACHE_FILE)
    deadlist: DeadList | None = None
    if settings.deadlist_enabled:
        deadlist = DeadList(DEAD_FILE, DEAD_META_FILE, settings.deadlist_min_cycles)

    cycle = 0
    session_passed = 0
    stop_ev = asyncio.Event()
    last_cache: tuple[int, int, int] | None = None
    try:
        manager = XrayManager(BASE_DIR, temp_dir,
                              no_update=not settings.auto_update_core, tracker=tracker)
        info = await asyncio.to_thread(manager.ensure)
        manager.cleanup_stale_temp()
        runner = BatchRunner(
            info.path, target,
            timeout=settings.timeout, startup_timeout=settings.startup_timeout,
            temp_dir=temp_dir, tracker=tracker, max_batch_size=settings.batch_size,
        )
        # pass.txt конвейера управляется pipe_clear_pass: открываем в дозапись,
        # усечение делаем в начале цикла.
        sink = OutputSink(
            pass_path=out_path, pass_mode="a",
            results_path=paths["results"], rejected_path=paths["rejected"],
            reports_enabled=settings.reports_enabled,
        )
        pass_buffer = PassBuffer(sink, settings=settings, console=console)

        if settings.clear_screen:
            console.clear_screen()
        if settings.show_banner:
            console.banner(LOGO)
            console.always()
        console.header("═══ Конвейер: prefilter → pass ═══")
        console.info(f"Вход: {in_path}")
        console.info(f"Выход: {out_path}")
        if rest_sec > 0:
            console.info(f"Фазы: проверка → отдых {rest_sec/60:g} мин (новые строки "
                         f"проверяются сразу и ВСЕ, без ограничений) → новый цикл")
        else:
            console.info("Отдых выключен (0 мин): цикл завершается сразу после фазы A")
        if settings.pipe_clear_pass:
            console.info("pass.txt очищается в начале каждого цикла")
        console.info(f"Нагрузка: {settings.workers} × {settings.batch_size} = "
                     f"{settings.workers * settings.batch_size} параллельно")
        console.info(f"Таймауты: тест {settings.timeout:g}с, старт ядра {settings.startup_timeout}с")
        if deadlist is not None:
            console.info(f"Список смерти: вкл (порог {deadlist.min_cycles} циклов)")
        console.always()

        while not stop_ev.is_set():
            cycle += 1
            session.cycle_n += 1
            if deadlist is not None:
                deadlist.begin_cycle(session.cycle_n, out_path)
                if deadlist.resurrected:
                    console.warn(f"Список смерти: {deadlist.resurrected} конфигов ожили — вернул в проверку")
            if settings.pipe_clear_pass or (cycle == 1 and settings.overwrite_out):
                try:
                    out_path.write_text("", encoding="utf-8")
                except OSError as e:
                    console.error(f"Очистка pass.txt: {e}")

            # Кэш перечитывается КАЖДЫЙ цикл (цикл может быть долгим).
            cache.load()
            cache_total = len(cache.recheck_lines()) if settings.cache_recheck else 0
            total_input = count_file_lines(in_path, settings.limit)
            stats = Stats(total_input + cache_total)
            engine = CheckEngine(
                runner=runner, stats=stats, sink=sink, pass_buffer=pass_buffer,
                cache=cache, deadlist=deadlist, cycle=session.cycle_n,
                workers=settings.workers, settings=settings,
            )
            rate = RateMeter(settings.rate_window)
            feed: dict[str, Any] = {"accepted": 0, "dispatched": 0, "dups": 0,
                                    "cache_dups": 0, "last_new": time.monotonic(),
                                    "feeder_done": False}
            seen: set[bytes] = set()
            pending: list[str] = []

            console.always()
            console.header(f"ЦИКЛ {cycle} · ФАЗА A: проверка входа")
            if cache_total:
                console.info(f"Кэш: {cache_total} перепроверка")
            console.always()

            phase_t0 = time.monotonic()
            progress_stop = asyncio.Event()
            progress_task = asyncio.create_task(_progress_loop(
                progress_stop, settings=settings, console=console, stats=stats,
                rate=rate, engine=engine, total=stats.total_raw, runner=runner))
            reader = InputReader(in_path, settings.limit)
            try:
                await feed_cache_and_input(
                    engine, settings=settings, stats=stats, reader=reader,
                    cache=cache, deadlist=deadlist)
                await engine.wait_done()
            finally:
                reader.close()
                progress_stop.set()
            console.clear_progress()

            a_passed = stats.counters["passed"]
            a_failed = stats.counters["failed"]
            a_dispatched = engine.dispatched_lines
            a_done = engine.done_lines
            await pass_buffer.flush(xray_path=info.path, temp_dir=temp_dir, tracker=tracker)
            console.ok(
                f"Цикл {cycle}, фаза A: принято {a_dispatched}, проверено {a_done}, "
                f"живых {a_passed}"
                + (f", кэш-дублей {stats.counters.get('cache_dups', 0)}" if stats.counters.get("cache_dups") else ""))

            if not stop_ev.is_set() and rest_sec > 0:
                # ------------------ ФАЗА B: отдых ------------------
                tail = TailReader(in_path, offset=in_path.stat().st_size)
                feeder_task = asyncio.create_task(_rest_feeder(
                    tail, engine, settings=settings, stats=stats, cache=cache,
                    deadlist=deadlist, seen=seen, pending=pending, feed=feed,
                    stop_ev=stop_ev))
                rest_end = time.monotonic() + rest_sec
                console.header(f"ЦИКЛ {cycle} · ФАЗА B: отдых {rest_sec/60:g} мин")
                while True:
                    now = time.monotonic()
                    busy = engine.busy_lines() + len(pending)
                    overtime = now >= rest_end
                    if overtime and busy == 0:
                        break
                    accepted_b = feed["accepted"]
                    total_b = engine.dispatched_lines - a_dispatched
                    done_b = engine.done_lines - a_done
                    alive_b = stats.counters["passed"] - a_passed
                    dead_b = stats.counters["failed"] - a_failed
                    rate.push(done_b)
                    r = rate.rate()
                    eta = _fmt_eta(busy / r) if r > 0 and busy else "—"
                    b_reasons = {
                        k: v for k, v in stats.error_status.items()
                    }
                    console.progress(_rest_line(
                        console, settings, stats,
                        remaining=rest_end - now, overtime=overtime, busy=busy,
                        accepted_b=accepted_b, done_b=done_b, total_b=total_b,
                        alive_b=alive_b, dead_b=dead_b, reasons=b_reasons,
                        rate=r, eta=eta,
                        phase_stats={"cache_dups": feed["cache_dups"]}))
                    stats.sample(runner)
                    await asyncio.sleep(0.5)
                feeder_task.cancel()
                await asyncio.gather(feeder_task, return_exceptions=True)
                if pending:
                    # остаток хвоста меньше батча — дослать и дождаться
                    if await engine.submit("pipe", [(0, x) for x in pending]):
                        feed["dispatched"] += len(pending)
                        del pending[:]
                if not engine.idle():
                    await engine.wait_done()
                b_passed = stats.counters["passed"] - a_passed
                if b_passed or (engine.done_lines - a_done):
                    console.ok(f"Отдых: проверено {engine.done_lines - a_done}, "
                               f"живых {b_passed}, принято новых {feed['accepted']}")
            elif not stop_ev.is_set() and rest_sec <= 0:
                # Отдых выключен: цикл завершается сразу после фазы A.
                # Короткая пауза между циклами выведена из pipe_watch_poll,
                # чтобы 24/7-цикл не крутился вхолостую.
                await asyncio.sleep(max(2.0, float(settings.pipe_watch_poll)))

            # ------------------ конец цикла ------------------
            await pass_buffer.flush(xray_path=info.path, temp_dir=temp_dir, tracker=tracker)
            sort_out(out_path)
            last_cache = cache.flush()
            if deadlist is not None:
                deadlist.save()
            cycle_summary = {
                "mode": "pipe",
                "cycle": cycle,
                "accepted": engine.dispatched_lines,
                "checked": stats.completed(),
                "passed": stats.counters["passed"],
                "failed": stats.counters["failed"],
                "cache_dups": stats.counters.get("cache_dups", 0),
                "skipped_deadlist": stats.counters.get("skipped_deadlist", 0),
                "rest_new": max(0, engine.done_lines - a_done) if rest_sec > 0 else 0,
                "elapsed_sec": round(time.monotonic() - phase_t0, 3),
            }
            session.cycle_history.append(cycle_summary)
            session_passed += stats.counters["passed"]
            console.clear_progress()
            console.ok(f"Цикл {cycle} завершён")
            if settings.reports_enabled:
                try:
                    write_report(paths["report"], build_report(
                        settings=settings, mode="pipe", stats=stats, reader=None,
                        total_raw=stats.total_raw, sink=sink, info=info, runner=runner,
                        started_iso=started_iso, elapsed=time.monotonic() - t_start,
                        interrupted=False, fatal=None, return_code=0,
                        temp_dir=temp_dir, paths=paths,
                        cache_stats={
                            "file": str(CACHE_FILE), "loaded": cache.loaded,
                            "cache_dups": stats.counters.get("cache_dups", 0),
                            "added": last_cache[1] if last_cache else 0,
                            "removed": last_cache[2] if last_cache else 0,
                            "final_size": last_cache[3] if last_cache else 0,
                            "write_ok": last_cache[0] if last_cache else True,
                        },
                        deadlist=deadlist,
                        geo_stats={
                            "enabled": settings.geo_enabled,
                            "resolved": pass_buffer.geo_resolved,
                            "missed": pass_buffer.geo_missed,
                            "elapsed_sec": round(pass_buffer.geo_elapsed, 3),
                        },
                        session=session))
                except Exception:  # pragma: no cover
                    log.exception("не удалось записать отчёт цикла")
            await engine.close()
            engine = None

    except asyncio.CancelledError:
        interrupted = True
        return_code = 130
        sigint_ignore()
        console.warn("^C — остановка конвейера: снимаю процессы Xray…")
        try:
            killed = await asyncio.to_thread(tracker.kill_all)
            console.warn(f"процессы Xray остановлены: {len(killed)}" if killed
                         else "активных процессов Xray не было")
        except Exception:  # pragma: no cover
            log.exception("аварийный килл Xray не удался")
    except (XrayError, ValueError, OSError) as exc:
        fatal = f"{type(exc).__name__}: {exc}"
        return_code = 2
        log.error("критическая ошибка конвейера: %s", fatal)
        console.error(fatal)
    except Exception as exc:  # pragma: no cover
        fatal = f"{type(exc).__name__}: {exc}"
        return_code = 2
        log.exception("непредвиденная критическая ошибка конвейера")
        console.error(fatal)
    finally:
        stop_ev.set()
        if engine is not None:
            await engine.close()
        if runner is not None:
            await runner.shutdown()
        if sink is not None and pass_buffer is not None and pass_buffer.pending():
            # Ctrl+C посреди сверх-работы: сохраняем всё проверенное сырыми.
            try:
                assert info is not None
                written = await pass_buffer.flush(
                    xray_path=info.path, temp_dir=temp_dir, tracker=tracker, force_raw=True)
                if written:
                    console.warn(f"Остановка: сохранено {written} живых (без гео)")
            except Exception:  # pragma: no cover
                log.exception("не удалось слить буфер pass.txt")
        if sink is not None:
            sink.close()
        cache.flush()
        if deadlist is not None:
            deadlist.save()
        console.clear_progress()
        console.always()
        console.header("═══ Итоги конвейера ═══")
        console.info(f"Циклов: {cycle}  ·  живых всего: {session_passed}  ·  "
                     f"время: {_fmt_eta(time.monotonic() - t_start)}")
        if interrupted:
            console.warn("Прервано")
    return return_code


def _reap_orphans(console: Console) -> None:
    """Прибивает зарегистрированные процессы Xray после аварийного выхода
    (второй ^C, прерывание вне штатной очистки). ПроцессTracker — реестр
    только НАШИХ процессов: чужие не трогаются."""
    try:
        killed = ProcessTracker(TEMP_DIR / "xray.pids.json").reap()
        if killed:
            console.warn(f"завершены зависшие процессы Xray: {killed}")
    except Exception:  # pragma: no cover
        log.exception("не удалось прибить процессы Xray")


def run_pipeline(settings: Settings, console: Console, session: Session) -> int:
    try:
        return asyncio.run(run_pipeline_async(settings, console, session))
    except KeyboardInterrupt:
        sigint_ignore()
        console.warn("Конвейер остановлен")
        _reap_orphans(console)
        return 130


# ══════════════════════════════════════════════════════════════════════════════
# 15. МЕНЮ
# ══════════════════════════════════════════════════════════════════════════════

def _ask(prompt):
    try: return input(prompt)
    except (KeyboardInterrupt, EOFError):
        print(); return None


def _fmt_param(spec, v):
    if spec.kind == "choice" and spec.labels and v in (spec.choices or ()):
        return spec.labels[spec.choices.index(v)]
    if isinstance(v, bool): return "Да" if v else "Нет"
    if isinstance(v, list):
        p = ", ".join(str(x) for x in v[:3])
        sfx = f" … (+{len(v)-3})" if len(v) > 3 else ""
        return f"[{p}{sfx}] ({len(v)})"
    t = str(v)
    return t[:57] + "..." if len(t) > 60 else t


def _parse_bool(s):
    s = s.strip().lower()
    if s in TRUE_SET: return True
    if s in FALSE_SET: return False
    return None


class App:
    def __init__(self, settings: Settings | None = None,
                 console: Console | None = None) -> None:
        ensure_dirs()
        self.settings = settings if settings is not None else load_settings()
        if console is None:
            console = Console(self.settings.log_level,
                              self.settings.use_colors,
                              self.settings.accent_color)
        self.console = console
        self.session = Session()
        if getattr(self.settings, "limit", "missing") == "missing":
            self.settings.limit = None

    def apply(self):
        self.console.set_level(self.settings.log_level)
        self.console.set_colors(self.settings.use_colors)
        self.console.set_accent(self.settings.accent_color)


def _persist(app):
    try:
        save_settings(app.settings); app.apply(); return True
    except OSError as e:
        app.console.error(f"Сохранение: {e}"); return False


def _edit_param(app, spec):
    c = app.console
    if app.settings.clear_screen: c.clear_screen()
    c.banner(LOGO)
    cur = getattr(app.settings, spec.key)
    c.always()
    c.always(f"  Параметр: {spec.title}")
    c.always(f"  Текущее: {c.paint(_fmt_param(spec, cur), 'yellow')}")
    if spec.hint:
        c.always()
        for ln in textwrap.wrap(spec.hint, width=72):
            c.always(c.paint("  " + ln, "yellow"))

    value = None
    if spec.kind == "bool":
        c.always("\n  Да/Нет (пусто — отмена):")
        raw = _ask("  > ")
        if raw is None or not raw.strip(): return
        value = _parse_bool(raw)
        if value is None: c.warn("Некорректно"); return
    elif spec.kind in ("int", "float"):
        kw = "целое" if spec.kind == "int" else "число"
        c.always(f"\n  {kw} {spec.min}-{spec.max} (пусто — отмена):")
        raw = _ask("  > ")
        if raw is None or not raw.strip(): return
        try:
            value = int(raw.strip()) if spec.kind == "int" else float(raw.strip().replace(",", "."))
        except ValueError: c.warn("Не число"); return
        if spec.min is not None: value = max(spec.min, value)
        if spec.max is not None: value = min(spec.max, value)
    elif spec.kind == "choice":
        for i, o in enumerate(spec.choices or (), 1):
            lbl = spec.labels[i-1] if spec.labels and i-1 < len(spec.labels) else o
            c.always(f"    {i}. {lbl}")
        c.always("\n  Номер (пусто — отмена):")
        raw = _ask("  > ")
        if raw is None or not raw.strip(): return
        t = raw.strip().lower()
        if t.isdigit() and 1 <= int(t) <= len(spec.choices or ()):
            value = spec.choices[int(t)-1]
        elif t in (spec.choices or ()): value = t
        else: c.warn("Некорректно"); return
    else:
        c.always("\n  Значение (пусто — отмена):")
        raw = _ask("  > ")
        if raw is None or not raw.strip(): return
        value = raw.strip()

    setattr(app.settings, spec.key, value)
    if _persist(app): c.ok(f"Сохранено: {_fmt_param(spec, value)}")


def _category_menu(app, cat):
    c = app.console
    while True:
        if app.settings.clear_screen: c.clear_screen()
        c.banner(LOGO)
        c.header(f"=== {cat.title} ===")
        c.always()
        for i, spec in enumerate(cat.params, 1):
            v = _fmt_param(spec, getattr(app.settings, spec.key))
            c.always(f"  {i}. {spec.title}: {c.paint(v, 'yellow')}")
        c.always()
        c.always(c.paint("  0. Назад", "gray"))
        c.always()
        r = _ask("  Выбор: ")
        if r is None: return
        t = r.strip()
        if t == "0": return
        if t.isdigit() and 1 <= int(t) <= len(cat.params):
            _edit_param(app, cat.params[int(t)-1])


def _show_all(app):
    c = app.console
    if app.settings.clear_screen: c.clear_screen()
    c.banner(LOGO)
    c.header("=== Текущие настройки ===")
    for cat in CATEGORIES:
        c.always(c.paint(f"\n{cat.title}", c.accent))
        for spec in cat.params:
            v = _fmt_param(spec, getattr(app.settings, spec.key))
            c.always(f"  {spec.title}: {c.paint(v, 'yellow')}")
    _ask("\nEnter...")


def _reset_settings(app):
    c = app.console
    if app.settings.clear_screen: c.clear_screen()
    c.banner(LOGO)
    c.always()
    c.always("  Сбросить ВСЕ настройки к дефолтам? (Да/Нет):")
    r = _ask("  > ")
    if r and _parse_bool(r):
        app.settings.reset()
        if _persist(app): c.ok("Сброшено")


def _settings_menu(app):
    c = app.console
    show = len(CATEGORIES) + 1
    reset = len(CATEGORIES) + 2
    while True:
        if app.settings.clear_screen: c.clear_screen()
        c.banner(LOGO)
        c.header("=== Настройки ===")
        for i, cat in enumerate(CATEGORIES, 1):
            c.always(c.paint(f"  {i}. {cat.title}", c.accent))
        c.always(c.paint(f"  {show}. Показать все", c.accent))
        c.always(c.paint(f"  {reset}. Сбросить", c.accent))
        c.always()
        c.always(c.paint("  0. Назад", "gray"))
        c.always()
        r = _ask("  Выбор: ")
        if r is None: return
        t = r.strip()
        if t == "0": return
        if t.isdigit() and 1 <= int(t) <= len(CATEGORIES):
            _category_menu(app, CATEGORIES[int(t)-1])
        elif t == str(show): _show_all(app)
        elif t == str(reset): _reset_settings(app)


def _run_once_menu(app):
    try:
        asyncio.run(run_once(app.settings, app.console, app.session, mode="once"))
    except KeyboardInterrupt:
        sigint_ignore(); app.console.warn("Прервано")
    finally:
        sigint_restore()
    _ask("\nEnter...")


def _watch_menu(app):
    try:
        run_watch(app.settings, app.console, app.session)
    except KeyboardInterrupt:
        sigint_ignore(); sigint_restore()


def _pipe_menu(app):
    try:
        run_pipeline(app.settings, app.console, app.session)
    except KeyboardInterrupt:
        pass
    _ask("\nEnter...")


def _check_other_menu(app):
    c = app.console
    if app.settings.clear_screen: c.clear_screen()
    c.banner(LOGO)
    c.header("═══ Проверка другого файла ═══")
    c.always(f"\n  Обычный вход: {c.paint(str(_resolve_path(app.settings.in_path)), 'gray')}")
    c.always("  Путь к файлу (пусто — отмена):")
    raw = _ask("  > ")
    if raw is None or not raw.strip(): return
    fp = Path(raw.strip().strip('"').strip("'").strip())
    if not fp.is_file():
        c.error(f"Файл не найден: {fp}"); _ask("Enter..."); return
    one = Settings(app.settings.to_dict())
    one.in_path = str(fp)
    try:
        asyncio.run(run_once(one, c, app.session, mode="once"))
    except KeyboardInterrupt:
        sigint_ignore(); c.warn("Прервано")
    finally:
        sigint_restore()
    _ask("\nEnter...")


def run_menu(app):
    c = app.console
    first = True
    while True:
        if app.settings.clear_screen: c.clear_screen()
        c.banner(LOGO)
        if first: time.sleep(0.8); first = False
        c.header("═══ Главное меню ═══")
        c.always(" 1) Слежение за файлом (24/7)")
        c.always(" 2) Одиночная проверка")
        c.always(" 3) Конвейер prefilter → pass (24/7)")
        c.always(" 4) Проверить другой файл")
        c.always(" 5) Настройки")
        c.always(" 6) Выход")
        c.always()
        r = _ask("  Выбор (1-6): ")
        if r is None: return 0
        t = r.strip()
        if t == "1": _watch_menu(app)
        elif t == "2": _run_once_menu(app)
        elif t == "3": _pipe_menu(app)
        elif t == "4": _check_other_menu(app)
        elif t == "5": _settings_menu(app)
        elif t == "6": return 0
        else: c.warn("Неизвестный пункт")
        sigint_restore()          # после любого действия ^C снова работает


# ══════════════════════════════════════════════════════════════════════════════
# 16. CLI
# ══════════════════════════════════════════════════════════════════════════════

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROGRAM_NAME,
        description=(
            "🐈‍⬛ Бункер Кота: проверка URI-конфигов (VLESS/VMess/Trojan/SS/Hysteria2) через Xray-core "
            "и сохраняет рабочие ссылки в pass.txt. Без аргументов — меню."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--input", dest="in_path", default=None,
                        help="входной файл с URI, по одному на строку (иначе из настроек)")
    parser.add_argument("--output", dest="out_path", default=None,
                        help="файл для рабочих ссылок (иначе из настроек)")
    parser.add_argument("--xray", dest="core_path", default=None,
                        help="использовать готовый бинарник Xray вместо загрузки/обновления")
    parser.add_argument("--workers", type=int, default=None, help="параллельных процессов Xray (1-16)")
    parser.add_argument("--batch-size", type=int, default=None, help="конфигов на один процесс Xray (10-200)")
    parser.add_argument("--timeout", type=float, default=None,
                        help="таймаут ТОЛЬКО сетевой проверки, сек (старт ядра не входит)")
    parser.add_argument("--startup-timeout", type=int, default=None,
                        help="сколько ждать открытия локальных портов Xray, сек")
    parser.add_argument("--target-url", default=None, help="URL, который запрашивается через прокси")
    parser.add_argument("--no-update", action="store_true",
                        help="не проверять обновления, использовать установленный Xray")
    parser.add_argument("--limit", type=int, default=None, help="обработать только первые N строк входа")
    parser.add_argument("--parse-only", action="store_true",
                        help="только разобрать ссылки, без сети и без изменения pass.txt")
    parser.add_argument("--once", action="store_true", help="одиночный прогон")
    parser.add_argument("--watch", action="store_true", help="режим слежения за файлом")
    parser.add_argument("--pipe", action="store_true", help="конвейер prefilter → pass (24/7)")
    parser.add_argument("--pipe-rest-minutes", type=float, default=None,
                        help="отдых конвейера в минутах (0 — цикл завершается сразу после фазы A)")
    parser.add_argument("--menu", action="store_true", help="открыть меню")
    parser.add_argument("--reports-dir", default=None,
                        help="куда класть отчёты при reports_enabled (по умолчанию logs/BUNKER_CHECKER)")
    parser.add_argument("--quiet", action="store_true", help="тихий режим (только ошибки и финал)")
    parser.add_argument("--verbose", action="store_true", help="подробный лог (DEBUG)")
    parser.add_argument("--no-color", action="store_true", help="выключить цвета")
    parser.add_argument("--version", action="version", version=f"%(prog)s {PROGRAM_VERSION}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    _disable_quickedit()
    ensure_dirs()

    settings = load_settings()
    if args.in_path: settings.in_path = args.in_path
    if args.out_path: settings.out_path = args.out_path
    if args.core_path: settings.core_path = args.core_path
    if args.workers: settings.workers = args.workers
    if args.batch_size: settings.batch_size = args.batch_size
    if args.timeout: settings.timeout = args.timeout
    if args.startup_timeout: settings.startup_timeout = args.startup_timeout
    if args.target_url: settings.target_url = args.target_url
    if args.no_update: settings.auto_update_core = False
    if args.reports_dir: settings.reports_dir = args.reports_dir
    if args.pipe_rest_minutes is not None: settings.pipe_rest_minutes = args.pipe_rest_minutes
    if args.quiet: settings.log_level = "quiet"
    if args.verbose: settings.log_level = "verbose"
    if args.no_color: settings.use_colors = False
    settings.limit = args.limit if (args.limit is None or args.limit > 0) else None
    settings._coerce()

    console = Console(settings.log_level, settings.use_colors, settings.accent_color)
    session = Session()
    setup_logging(LOG_FILE, args.verbose)
    log.info("=== %s %s ===", PROGRAM_NAME, PROGRAM_VERSION)

    try:
        if args.parse_only:
            return asyncio.run(run_parse_only(settings, console))
        if args.once:
            return asyncio.run(run_once(settings, console, session, mode="once"))
        if args.watch:
            return run_watch(settings, console, session)
        if args.pipe:
            return run_pipeline(settings, console, session)
        app = App(settings=settings, console=console)
        app.session = session
        app.apply()
        return run_menu(app)
    except KeyboardInterrupt:
        # Аварийный путь (второй ^C / прерывание вне прогона): штатная
        # очистка могла не выполниться — прибить зарегистрированных сирот.
        sigint_ignore()
        console.clear_progress()
        console.always()
        console.error("Принудительное прерывание")
        _reap_orphans(console)
        time.sleep(0.8)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
