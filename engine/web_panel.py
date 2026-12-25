"""Local web panel for manually running Bunker Auto-Engine.

The panel is built on the Python standard library only: no Flask/FastAPI
dependency is required.  It starts the normal pipeline in a background
subprocess, streams its log, exposes the generated ``sub/`` files and shows
diagnostics from the latest run.

By default it listens on 127.0.0.1 only.  Binding to a non-loopback address
requires a token (``--token`` or ``BUNKER_PANEL_TOKEN``).
"""
from __future__ import annotations

import argparse
import collections
import hmac
import importlib.util
import ipaddress
import json
import logging
import mimetypes
import os
import platform
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import cores
from .progress import PipelineProgress
from .sub_files import is_public_sub_path

BASE_DIR = Path(__file__).resolve().parent.parent
SUB_DIR = BASE_DIR / "sub"
RUNTIME_DIR = BASE_DIR / ".runtime"
PANEL_DIR = BASE_DIR / "web"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
MAX_LOG_LINES = 4000
MAX_PREVIEW_BYTES = 200_000
_TOKEN_QUERY_RE = re.compile(r"(?i)([?&](?:token|access_token|key|api_key)=)[^&\s\"']*")
REQUIRED_MODULES = ("maxminddb", "requests", "urllib3", "cryptography", "yaml")
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _as_int(value, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return int(value) if isinstance(value, bool) else default
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        try:
            return int(float(value))
        except (TypeError, ValueError, OverflowError):
            return default


def _as_float(value, default: float = 0.0) -> float:
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if result != result or result in (float("inf"), float("-inf")):
        return default
    return result


def read_json(path: Path) -> dict | None:
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def list_sub_files(sub_dir: Path) -> list[dict]:
    """Return a sorted list of public feed files under sub/ (relative paths only)."""
    files: list[dict] = []
    if not sub_dir.is_dir():
        return files
    root = sub_dir.resolve()
    for path in sorted(sub_dir.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            resolved = path.resolve()
            relative = resolved.relative_to(root).as_posix()
            if not is_public_sub_path(relative):
                continue
            stat = path.stat()
        except (OSError, ValueError):
            continue
        files.append(
            {
                "path": relative,
                "size": stat.st_size,
                "mtime": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
            }
        )
    return files


def resolve_under(root: Path, relative_path: str) -> Path | None:
    """Resolve a user supplied relative path and reject escapes/non-feed files."""
    if not relative_path or "\x00" in relative_path:
        return None
    normalized_request = relative_path.replace("\\", "/")
    if normalized_request.startswith("/") or ".." in normalized_request.split("/"):
        return None
    try:
        root_resolved = root.resolve()
        candidate = (root_resolved / relative_path).resolve()
        relative = candidate.relative_to(root_resolved).as_posix()
    except (OSError, ValueError):
        return None
    if not is_public_sub_path(relative):
        return None
    if not candidate.is_file():
        return None
    return candidate


def _module_available(name: str) -> bool:
    if name in sys.modules:
        return sys.modules[name] is not None
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def build_overview(base_dir: Path, sub_dir: Path) -> dict:
    manifest = read_json(sub_dir / "feed_manifest.json") or {}
    timings = read_json(sub_dir / "pipeline_timings.json") or {}
    quality = read_json(sub_dir / "quality_report.json") or {}
    source_health = read_json(sub_dir / "source_health.json") or {}
    feed_history = read_json(sub_dir / "feed_history.json") or {}

    feeds = []
    raw_feeds = manifest.get("feeds", {})
    if isinstance(raw_feeds, dict):
        for name, item in sorted(raw_feeds.items()):
            count = item.get("count", 0) if isinstance(item, dict) else item
            feeds.append({"name": name, "count": _as_int(count, 0)})

    history = []
    raw_history = feed_history.get("entries", [])
    if isinstance(raw_history, list):
        for entry in raw_history[-48:]:
            if not isinstance(entry, dict):
                continue
            raw_counts = entry.get("counts", {})
            counts = {}
            if isinstance(raw_counts, dict):
                for name, value in raw_counts.items():
                    counts[str(name)] = _as_int(value, 0)
            history.append(
                {
                    "generated_at": entry.get("generated_at"),
                    "counts": counts,
                    "total": sum(counts.values()),
                }
            )

    stages = []
    raw_stages = timings.get("stages", {})
    if isinstance(raw_stages, dict):
        for name, item in raw_stages.items():
            if not isinstance(item, dict):
                continue
            stages.append(
                {
                    "name": name,
                    "total_seconds": round(_as_float(item.get("total_seconds"), 0.0), 4),
                    "max_seconds": round(_as_float(item.get("max_seconds"), 0.0), 4),
                    "count": item.get("count"),
                    "failures": _as_int(item.get("failures"), 0),
                }
            )
    stages.sort(key=lambda item: item["total_seconds"], reverse=True)

    return {
        "generated_at": utc_now(),
        "python": sys.version.split()[0],
        "platform": f"{platform.system()} {platform.machine()}".strip(),
        "base_dir": str(base_dir),
        "cores": cores.core_status(),
        "dependencies": {
            name: _module_available(name)
            for name in REQUIRED_MODULES
        },
        "manifest": {
            "generated_at": manifest.get("generated_at"),
            "total": _as_int(manifest.get("total"), 0),
            "feeds": feeds,
        },
        "timings": {
            "generated_at": timings.get("generated_at"),
            "status": timings.get("status"),
            "total_seconds": timings.get("total_seconds"),
            "stages": stages,
        },
        "quality": {
            "generated_at": quality.get("generated_at"),
            "verified_node_count": _as_int(quality.get("verified_node_count"), 0),
        },
        "source_health": {
            "generated_at": source_health.get("generated_at"),
            "summary": source_health.get("summary") or {},
        },
        "history": {
            "entries": history,
        },
        "files": list_sub_files(sub_dir),
    }


class TaskManager:
    """Run one engine/cores subprocess at a time and buffer its log."""

    def __init__(
        self,
        base_dir: Path,
        runtime_dir: Path,
        commands: dict[str, list[str]] | None = None,
    ) -> None:
        self.base_dir = Path(base_dir)
        self.runtime_dir = Path(runtime_dir)
        self.commands = commands or {
            "pipeline": [sys.executable, "-u", "-m", "engine.main"],
            "cores": [sys.executable, "-u", "-m", "engine.cores", "--core", "all"],
        }
        self._lock = threading.RLock()
        self._process: subprocess.Popen | None = None
        self._starting = False
        self._start_complete = threading.Event()
        self._start_complete.set()
        self._stop_requested = False
        self._status = "idle"
        self._kind: str | None = None
        self._returncode: int | None = None
        self._started_at: str | None = None
        self._started_ts: float | None = None
        self._finished_at: str | None = None
        self._finished_ts: float | None = None
        self._logs: collections.deque[dict] = collections.deque(maxlen=MAX_LOG_LINES)
        self._log_seq = 0
        self._progress = PipelineProgress()
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self._load_last_run()

    @property
    def state_path(self) -> Path:
        return self.runtime_dir / "last_run.json"

    def _load_last_run(self) -> None:
        data = read_json(self.state_path)
        if not data:
            return
        status = data.get("status")
        if status == "running":
            status = "failed"
            data["interrupted"] = True
        if status not in {"idle", "success", "failed", "stopped"}:
            return
        self._status = status
        self._kind = data.get("kind") if data.get("kind") in self.commands else None
        self._returncode = data.get("returncode")
        self._started_at = data.get("started_at")
        self._finished_at = data.get("finished_at")
        self._started_ts = data.get("started_ts")
        self._finished_ts = data.get("finished_ts")

    def _save_last_run(self) -> None:
        payload = {
            "status": self._status,
            "kind": self._kind,
            "returncode": self._returncode,
            "started_at": self._started_at,
            "finished_at": self._finished_at,
            "started_ts": self._started_ts,
            "finished_ts": self._finished_ts,
        }
        temporary = self.state_path.with_suffix(".tmp")
        try:
            self.runtime_dir.mkdir(parents=True, exist_ok=True)
            temporary.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            os.replace(temporary, self.state_path)
        except OSError:
            logging.exception("Could not persist web panel run state")

    def _append_log(self, text: str) -> None:
        with self._lock:
            self._log_seq += 1
            self._logs.append(
                {"seq": self._log_seq, "time": utc_now(), "text": text}
            )
            if self._kind == "pipeline":
                self._progress.feed(text)

    def start(self, kind: str) -> tuple[bool, str]:
        if kind not in self.commands:
            return False, f"Unknown task kind: {kind}"
        with self._lock:
            if self._starting or (self._process is not None and self._process.poll() is None):
                return False, "Another task is already running"
            self._starting = True
            self._start_complete.clear()
            self._status = "running"
            self._kind = kind
            self._returncode = None
            self._started_at = utc_now()
            self._started_ts = time.time()
            self._finished_at = None
            self._finished_ts = None
            self._stop_requested = False
            self._logs.clear()
            self._log_seq = 0
            self._progress.reset(active=(kind == "pipeline"))
            self._save_last_run()

        command = list(self.commands[kind])
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env.setdefault("PYTHONIOENCODING", "utf-8")
        try:
            process = subprocess.Popen(
                command,
                cwd=str(self.base_dir),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=env,
                start_new_session=True,
            )
        except OSError as exc:
            with self._lock:
                self._starting = False
                self._start_complete.set()
                self._status = "failed"
                self._returncode = None
                self._finished_at = utc_now()
                self._finished_ts = time.time()
                self._save_last_run()
            self._append_log(f"Не удалось запустить задачу: {exc}")
            return False, f"Could not start task: {exc}"

        with self._lock:
            self._process = process
            self._starting = False
            self._start_complete.set()
        self._append_log(f"▶ Запуск задачи: {kind} (PID {process.pid})")
        thread = threading.Thread(
            target=self._watch_process, args=(process,), daemon=True
        )
        thread.start()
        return True, "started"

    def _watch_process(self, process: subprocess.Popen) -> None:
        try:
            if process.stdout is not None:
                for line in process.stdout:
                    self._append_log(line.rstrip("\r\n"))
        except Exception as exc:  # pragma: no cover - defensive logging path
            self._append_log(f"Ошибка чтения журнала: {exc}")
        finally:
            try:
                if process.stdout is not None:
                    process.stdout.close()
            except OSError:
                pass
            returncode = process.wait()
            with self._lock:
                stopped = self._stop_requested
                self._process = None
                self._returncode = returncode
                self._finished_at = utc_now()
                self._finished_ts = time.time()
                if stopped:
                    self._status = "stopped"
                else:
                    self._status = "success" if returncode == 0 else "failed"
                if self._kind == "pipeline":
                    if self._status == "success":
                        self._progress.complete()
                    elif self._status == "stopped":
                        self._progress.stop()
                    else:
                        self._progress.fail()
                self._save_last_run()
            if stopped:
                self._append_log("■ Задача остановлена пользователем.")
            elif returncode == 0:
                self._append_log("✅ Задача завершена успешно.")
            else:
                self._append_log(f"❌ Задача завершилась с кодом {returncode}.")

    def stop(self) -> tuple[bool, str]:
        with self._lock:
            starting = self._starting
        if starting and not self._start_complete.wait(timeout=10):
            return False, "Task is still starting; retry stop"
        with self._lock:
            process = self._process
            if process is None or process.poll() is not None:
                return False, "No running task"
            self._stop_requested = True
        self._append_log("⏹ Останавливаю задачу...")
        threading.Thread(
            target=self._terminate_process, args=(process,), daemon=True
        ).start()
        return True, "stopping"

    def _terminate_process(self, process: subprocess.Popen) -> None:
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                process.terminate()
            except OSError:
                return
        try:
            process.wait(timeout=5)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                process.kill()
            except OSError:
                pass

    def shutdown(self) -> None:
        with self._lock:
            starting = self._starting
        if starting:
            self._start_complete.wait(timeout=10)
        with self._lock:
            process = self._process
            if process is None or process.poll() is not None:
                return
            self._stop_requested = True
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                process.terminate()
            except OSError:
                pass
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    process.kill()
                except OSError:
                    pass

    def snapshot(self, since: int = 0, limit: int = 500) -> dict:
        limit = max(1, min(int(limit), 1000))
        with self._lock:
            now = time.time()
            if self._status == "running" and self._started_ts is not None:
                elapsed = max(0.0, now - self._started_ts)
            elif self._started_ts is not None and self._finished_ts is not None:
                elapsed = max(0.0, self._finished_ts - self._started_ts)
            else:
                elapsed = 0.0

            reset = since <= 0 or since > self._log_seq
            if reset:
                entries = list(self._logs)[-limit:]
            else:
                entries = [item for item in self._logs if item["seq"] > since][-limit:]
            starting = self._starting
            running = starting or (self._process is not None and self._process.poll() is None)
            progress = None
            if self._kind == "pipeline" and self._progress.started_at is not None:
                progress = self._progress.to_dict()
            return {
                "status": self._status,
                "kind": self._kind,
                "returncode": self._returncode,
                "running": running,
                "starting": starting,
                "stopping": self._stop_requested and running,
                "started_at": self._started_at,
                "finished_at": self._finished_at,
                "elapsed_seconds": round(elapsed, 1),
                "log_seq": self._log_seq,
                "logs": entries,
                "reset": reset,
                "progress": progress,
            }


def _is_loopback_host(host: str) -> bool:
    host = (host or "").strip()
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class PanelHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        base_dir: Path = BASE_DIR,
        sub_dir: Path | None = None,
        runtime_dir: Path | None = None,
        token: str | None = None,
        manager: TaskManager | None = None,
    ) -> None:
        self.base_dir = Path(base_dir)
        self.sub_dir = Path(sub_dir) if sub_dir is not None else self.base_dir / "sub"
        self.runtime_dir = (
            Path(runtime_dir) if runtime_dir is not None else self.base_dir / ".runtime"
        )
        self.panel_dir = self.base_dir / "web"
        self.token = token or None
        self.manager = manager or TaskManager(self.base_dir, self.runtime_dir)
        super().__init__(server_address, PanelRequestHandler)


class PanelRequestHandler(BaseHTTPRequestHandler):
    server: PanelHTTPServer

    server_version = "BunkerPanel/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        if self.path.startswith("/api/job") or self.path.startswith("/api/overview"):
            return
        try:
            message = fmt % args
        except (TypeError, ValueError):
            message = str(fmt)
        message = _TOKEN_QUERY_RE.sub(r"\1***", message)
        sys.stderr.write(
            "%s - - [%s] %s\n"
            % (self.address_string(), self.log_date_time_string(), message)
        )

    def _authorized(self, query: dict[str, list[str]]) -> bool:
        token = self.server.token
        if not token:
            return True
        supplied = self.headers.get("X-Panel-Token", "")
        if not supplied:
            supplied = (query.get("token") or [""])[0]
        return hmac.compare_digest(supplied, token)

    def _send_json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(
        self,
        body: bytes,
        content_type: str,
        status: int = 200,
        download_name: str | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if content_type.startswith("text/html"):
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; connect-src 'self'; img-src 'self' data:; "
                "style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'",
            )
        if download_name:
            quoted = urllib.parse.quote(download_name)
            self.send_header(
                "Content-Disposition", f"attachment; filename*=UTF-8''{quoted}"
            )
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_error_json(self, message: str, status: int) -> None:
        self._send_json({"ok": False, "error": message}, status=status)

    def _check_post_protection(self) -> bool:
        if self.headers.get("X-Bunker-Panel") != "1":
            self._send_error_json("Missing X-Bunker-Panel header", HTTPStatus.FORBIDDEN)
            return False
        origin = self.headers.get("Origin")
        if origin:
            host = self.headers.get("Host", "")
            if origin not in {f"http://{host}", f"https://{host}"}:
                self._send_error_json("Cross-origin request denied", HTTPStatus.FORBIDDEN)
                return False
        return True

    def do_HEAD(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/api/health":
            self._send_json({"ok": True, "time": utc_now()})
            return

        if path in STATIC_FILES:
            filename, content_type = STATIC_FILES[path]
            file_path = self.server.panel_dir / filename
            try:
                body = file_path.read_bytes()
            except OSError:
                self._send_error_json("Panel asset not found", HTTPStatus.NOT_FOUND)
                return
            self._send_bytes(body, content_type)
            return

        if not self._authorized(query):
            if path.startswith("/api/"):
                self._send_error_json("Unauthorized", HTTPStatus.UNAUTHORIZED)
            else:
                body = b"Unauthorized. Pass ?token=... or configure X-Panel-Token.\n"
                self._send_bytes(body, "text/plain; charset=utf-8", HTTPStatus.UNAUTHORIZED)
            return

        if path == "/api/overview":
            self._send_json(build_overview(self.server.base_dir, self.server.sub_dir))
            return

        if path == "/api/job":
            try:
                since = int((query.get("since") or ["0"])[0])
                limit = int((query.get("limit") or ["500"])[0])
            except ValueError:
                self._send_error_json("Invalid query parameters", HTTPStatus.BAD_REQUEST)
                return
            self._send_json(self.server.manager.snapshot(since=since, limit=limit))
            return

        if path == "/api/file":
            rel_path = (query.get("path") or [""])[0]
            file_path = resolve_under(self.server.sub_dir, rel_path)
            if file_path is None:
                self._send_error_json("File not found", HTTPStatus.NOT_FOUND)
                return
            try:
                size = file_path.stat().st_size
                with file_path.open("rb") as handle:
                    raw = handle.read(MAX_PREVIEW_BYTES)
            except OSError as exc:
                self._send_error_json(f"Could not read file: {exc}", HTTPStatus.INTERNAL_SERVER_ERROR)
                return
            self._send_json(
                {
                    "ok": True,
                    "path": rel_path,
                    "size": size,
                    "truncated": size > len(raw),
                    "content": raw.decode("utf-8", errors="replace"),
                }
            )
            return

        if path.startswith("/files/"):
            rel_path = urllib.parse.unquote(path[len("/files/") :])
            file_path = resolve_under(self.server.sub_dir, rel_path)
            if file_path is None:
                self._send_error_json("File not found", HTTPStatus.NOT_FOUND)
                return
            try:
                body = file_path.read_bytes()
            except OSError as exc:
                self._send_error_json(f"Could not read file: {exc}", HTTPStatus.INTERNAL_SERVER_ERROR)
                return
            download = (query.get("download") or ["0"])[0] in {"1", "true", "yes"}
            content_type = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
            if file_path.suffix in {".txt", ".conf"} or content_type.startswith("text/"):
                content_type = "text/plain; charset=utf-8"
            elif file_path.suffix == ".json":
                content_type = "application/json; charset=utf-8"
            self._send_bytes(
                body,
                content_type,
                download_name=file_path.name if download else None,
            )
            return

        self._send_error_json("Not found", HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if not self._authorized(query):
            self._send_error_json("Unauthorized", HTTPStatus.UNAUTHORIZED)
            return
        if not self._check_post_protection():
            return

        # Drain a small request body so keep-alive clients do not get stuck.
        try:
            content_length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            content_length = 0
        if content_length > 0:
            self.rfile.read(min(content_length, 65536))

        if path == "/api/run":
            ok, message = self.server.manager.start("pipeline")
        elif path == "/api/prepare-cores":
            ok, message = self.server.manager.start("cores")
        elif path == "/api/stop":
            ok, message = self.server.manager.stop()
        else:
            self._send_error_json("Not found", HTTPStatus.NOT_FOUND)
            return

        if ok:
            self._send_json({"ok": True, "message": message, "job": self.server.manager.snapshot()})
        else:
            status = HTTPStatus.CONFLICT if "already running" in message else HTTPStatus.BAD_REQUEST
            self._send_json({"ok": False, "error": message}, status=status)


def create_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    base_dir: Path = BASE_DIR,
    sub_dir: Path | None = None,
    runtime_dir: Path | None = None,
    token: str | None = None,
    manager: TaskManager | None = None,
) -> PanelHTTPServer:
    return PanelHTTPServer(
        (host, port),
        base_dir=base_dir,
        sub_dir=sub_dir,
        runtime_dir=runtime_dir,
        token=token,
        manager=manager,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Local web panel for manually running Bunker Auto-Engine."
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help="bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="bind port (default: 8787)")
    parser.add_argument(
        "--token",
        default=os.environ.get("BUNKER_PANEL_TOKEN", ""),
        help="access token (required for non-loopback hosts; env BUNKER_PANEL_TOKEN)",
    )
    parser.add_argument(
        "--base-dir",
        default=str(BASE_DIR),
        help="engine repository directory (default: current repository)",
    )
    args = parser.parse_args(argv)

    if not (1 <= args.port <= 65535):
        parser.error("port must be between 1 and 65535")
    if not _is_loopback_host(args.host) and not args.token:
        parser.error(
            "Refusing to bind a non-loopback address without --token or BUNKER_PANEL_TOKEN"
        )

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        stream=sys.stderr,
    )
    base_dir = Path(args.base_dir).resolve()
    server = create_server(
        host=args.host,
        port=args.port,
        base_dir=base_dir,
        token=args.token or None,
    )
    address = server.server_address
    display_host = address[0]
    if display_host in {"0.0.0.0", "::"}:
        display_host = "127.0.0.1"
    print(f"Bunker Auto-Engine web panel: http://{display_host}:{address[1]}/")
    if args.token:
        print("Access token is enabled (pass ?token=... or X-Panel-Token header).")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping web panel...")
    finally:
        server.manager.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
