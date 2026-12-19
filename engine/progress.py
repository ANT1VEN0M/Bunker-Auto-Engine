"""Parse pipeline log lines into structured progress for the web panel.

The engine writes plain human-readable logs.  This module turns those lines
into stages, counters and percentages so the web panel can render a friendly
"Проверка и отбор" dashboard instead of raw console output.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

STEP_DEFS = (
    ("scrape", "Сбор источников", "📡"),
    ("parse", "Парсинг", "🧩"),
    ("dedupe", "Дедупликация", "🧹"),
    ("select", "Отбор кандидатов", "🎯"),
    ("precheck", "Быстрая проверка", "⚡"),
    ("deep", "Глубокая проверка", "🛡️"),
    ("generate", "Генерация подписок", "📦"),
)

SELECTION_KEYS = (
    ("RU", "RU"),
    ("Hy2", "Hy2"),
    ("VLESS-Reality", "Reality"),
    ("Trojan", "Trojan"),
    ("VLESS-TLS", "TLS"),
    ("VMess", "VMess"),
    ("SS", "SS"),
    ("Other", "Other"),
)

_ABORT_PATTERNS = (
    "No configs scraped! Aborting pipeline.",
    "No alive nodes detected during ping check!",
    "No nodes passed deep proxy verification. Refusing to publish unverified nodes.",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class PipelineProgress:
    """Incrementally derive pipeline progress from log lines."""

    def __init__(self) -> None:
        self.reset(active=False)

    def reset(self, active: bool = True) -> None:
        self.active = active
        self.finished = False
        self.failed = False
        self.stopped = False
        self.current: str | None = None
        self.total_seconds: float | None = None
        self.started_at = _now() if active else None
        self.finished_at: str | None = None
        self._steps: dict[str, dict] = {}
        for step_id, title, icon in STEP_DEFS:
            self._steps[step_id] = {
                "id": step_id,
                "title": title,
                "icon": icon,
                "status": "pending",
                "elapsed": None,
                "detail": "",
                "_started": None,
            }
        self.metrics: dict = {
            "selection": {},
        }

    # -- step helpers -----------------------------------------------------
    def _step(self, step_id: str) -> dict:
        return self._steps[step_id]

    def _start(self, step_id: str, detail: str = "") -> None:
        step = self._step(step_id)
        if step["status"] == "active":
            if detail:
                step["detail"] = detail
            return
        if step["status"] in {"done", "error"}:
            return
        step["status"] = "active"
        step["_started"] = datetime.now(timezone.utc)
        if detail:
            step["detail"] = detail
        self.current = step_id
        self.active = True
        self.finished = False

    def _finish(
        self,
        step_id: str,
        detail: str | None = None,
        elapsed: float | None = None,
    ) -> None:
        step = self._step(step_id)
        step["status"] = "done"
        if detail is not None:
            step["detail"] = detail
        if elapsed is not None:
            step["elapsed"] = round(float(elapsed), 2)
        elif step["_started"] is not None:
            delta = (datetime.now(timezone.utc) - step["_started"]).total_seconds()
            step["elapsed"] = round(max(0.0, delta), 2)
        if self.current == step_id:
            self.current = None

    def _active_step(self) -> dict | None:
        if self.current and self._steps[self.current]["status"] == "active":
            return self._steps[self.current]
        for step in self._steps.values():
            if step["status"] == "active":
                return step
        return None

    def _set_detail(self, detail: str) -> None:
        step = self._active_step()
        if step is not None:
            step["detail"] = detail

    # -- public state transitions ----------------------------------------
    def complete(self) -> None:
        for step in self._steps.values():
            if step["status"] == "active":
                step["status"] = "done"
                if step["elapsed"] is None and step["_started"] is not None:
                    step["elapsed"] = round(
                        max(0.0, (datetime.now(timezone.utc) - step["_started"]).total_seconds()),
                        2,
                    )
        self.current = None
        self.active = False
        self.finished = True
        self.failed = False
        self.stopped = False
        self.finished_at = _now()

    def fail(self, reason: str | None = None) -> None:
        step = self._active_step()
        if step is None:
            for step_id, _, _ in reversed(STEP_DEFS):
                candidate = self._steps[step_id]
                if candidate["status"] == "done":
                    step = candidate
                    break
        if step is not None:
            step["status"] = "error"
            if reason:
                step["detail"] = reason
        self.current = None
        self.active = False
        self.finished = False
        self.failed = True
        self.finished_at = _now()

    def stop(self) -> None:
        step = self._active_step()
        if step is not None:
            step["status"] = "pending"
            step["detail"] = "остановлено"
        self.current = None
        self.active = False
        self.finished = False
        self.stopped = True
        self.finished_at = _now()

    # -- log parsing ------------------------------------------------------
    def feed(self, line: str) -> "PipelineProgress":
        text = line.strip()
        if not text:
            return self

        match = re.search(r"=== STARTING BUNKER AUTO-ENGINE PIPELINE ===", text)
        if match:
            self.reset(active=True)
            self._start("scrape")
            return self

        match = re.search(r"Stage timing: scrape completed in ([\d.]+)s \((\d+) raw configs\)", text)
        if match:
            elapsed, raw = float(match.group(1)), int(match.group(2))
            self.metrics["raw_configs"] = raw
            self._finish("scrape", f"{raw} сырых конфигов", elapsed)
            return self

        match = re.search(r"Parsing (\d+) raw configs", text)
        if match:
            raw = int(match.group(1))
            self.metrics["raw_configs"] = raw
            self._start("parse", f"Разбор {raw} строк…")
            return self

        match = re.search(r"Successfully parsed (\d+) valid configs in ([\d.]+)s", text)
        if match:
            parsed, elapsed = int(match.group(1)), float(match.group(2))
            self.metrics["parsed"] = parsed
            self._finish("parse", f"валидных конфигов: {parsed}", elapsed)
            return self

        match = re.search(r"Deduplicated down to (\d+) unique host:port servers in ([\d.]+)s", text)
        if match:
            unique, elapsed = int(match.group(1)), float(match.group(2))
            self.metrics["unique"] = unique
            self._start("dedupe", f"Уникальных серверов: {unique}")
            self._finish("dedupe", f"уникальных серверов: {unique}", elapsed)
            self._start("select", "Балансировка по протоколам…")
            return self

        match = re.search(r"Selection breakdown: (.+)", text)
        if match:
            selection = {}
            for raw_key, label in SELECTION_KEYS:
                item = re.search(rf"(?:^|\s){re.escape(raw_key)}=(\d+)", match.group(1))
                if item:
                    selection[label] = int(item.group(1))
            self.metrics["selection"] = selection
            return self

        match = re.search(r"Selected (\d+) balanced nodes for health check", text)
        if match:
            selected = int(match.group(1))
            self.metrics["selected"] = selected
            self._finish("select", f"отобрано {selected} кандидатов")
            return self

        match = re.search(r"Starting health & ping check for (\d+) nodes", text)
        if match:
            total = int(match.group(1))
            self.metrics["precheck_total"] = total
            self.metrics.setdefault("precheck_checked", 0)
            self.metrics.setdefault("precheck_alive", 0)
            self._start("precheck", f"Проверка {total} узлов…")
            return self

        match = re.search(
            r"Precheck progress: checked (\d+) / (\d+) \(alive (\d+), tcp (\d+), udp (\d+)\)",
            text,
        )
        if match:
            checked, total, alive, tcp, udp = (int(value) for value in match.groups())
            self.metrics["precheck_checked"] = checked
            self.metrics["precheck_total"] = total
            self.metrics["precheck_alive"] = alive
            self.metrics["precheck_tcp"] = tcp
            self.metrics["precheck_udp"] = udp
            self._set_detail(f"Проверено {checked} / {total} · живых {alive}")
            return self

        match = re.search(
            r"Precheck completed: (\d+) TCP endpoints reachable; (\d+) UDP candidates queued for deep verification \(not counted as alive\); Russian WL Hostings: (\d+)",
            text,
        )
        if match:
            tcp, udp, wl = (int(value) for value in match.groups())
            self.metrics["precheck_tcp"] = tcp
            self.metrics["precheck_udp"] = udp
            self.metrics["precheck_alive"] = tcp + udp
            self.metrics["precheck_wl"] = wl
            if "precheck_total" in self.metrics:
                self.metrics["precheck_checked"] = self.metrics["precheck_total"]
            self._finish("precheck", f"TCP: {tcp} · UDP: {udp} · WL: {wl}")
            return self

        match = re.search(r"Sorted (\d+) alive nodes by Russian bypass priority", text)
        if match:
            self.metrics["alive"] = int(match.group(1))
            return self

        match = re.search(
            r"Starting DEEP verification on (\d+) nodes \(Hy2: (\d+), Other: (\d+)\)",
            text,
        )
        if match:
            total, hy2, other = (int(value) for value in match.groups())
            self.metrics["deep_total"] = total
            self.metrics["hy2_total"] = hy2
            self.metrics["other_total"] = other
            self.metrics.setdefault("hy2_checked", 0)
            self.metrics.setdefault("hy2_verified", 0)
            self.metrics.setdefault("deep_checked", 0)
            self.metrics.setdefault("deep_verified", 0)
            self._start("deep", f"Глубокая проверка {total} узлов…")
            return self

        match = re.search(r"Testing (\d+) Hysteria 2 nodes with sing-box", text)
        if match:
            total = int(match.group(1))
            self.metrics["hy2_total"] = total
            self._set_detail(f"Hysteria 2: проверка {total} узлов…")
            return self

        match = re.search(r"Hy2 check progress: checked (\d+) / (\d+), active (\d+)", text)
        if match:
            checked, total, active = (int(value) for value in match.groups())
            self.metrics["hy2_checked"] = checked
            self.metrics["hy2_total"] = total
            self.metrics["hy2_verified"] = active
            self._set_detail(f"Hysteria 2: {checked} / {total} · рабочих {active}")
            return self

        match = re.search(r"Hysteria 2 verification complete: (\d+) active nodes", text)
        if match:
            active = int(match.group(1))
            self.metrics["hy2_verified"] = active
            if self.metrics.get("hy2_total"):
                self.metrics["hy2_checked"] = self.metrics["hy2_total"]
            return self

        match = re.search(r"Testing (\d+) VLESS/Trojan/VMess nodes with Xray-core", text)
        if match:
            total = int(match.group(1))
            self.metrics["other_total"] = total
            self._set_detail(f"Xray-core: проверка {total} узлов…")
            return self

        match = re.search(
            r"Deep check progress: verified (\d+) working nodes so far \(checked (\d+) / (\d+)\)",
            text,
        )
        if match:
            verified, checked, total = (int(value) for value in match.groups())
            self.metrics["deep_verified"] = verified
            self.metrics["deep_checked"] = checked
            self.metrics["other_total"] = total
            self._set_detail(f"Xray-core: проверено {checked} / {total} · рабочих {verified}")
            return self

        match = re.search(r"Reached target of (\d+) deeply verified working nodes", text)
        if match:
            self._set_detail(f"Достигнута цель: {int(match.group(1))} рабочих узлов")
            return self

        match = re.search(r"DEEP VERIFICATION COMPLETE: (\d+) nodes passed", text)
        if match:
            verified = int(match.group(1))
            self.metrics["verified"] = verified
            self.metrics["deep_verified"] = verified
            if self.metrics.get("deep_total"):
                self.metrics["deep_checked"] = self.metrics["deep_total"]
                if self.metrics.get("hy2_total"):
                    self.metrics["hy2_checked"] = self.metrics["hy2_total"]
            self._finish("deep", f"прошли проверку: {verified}")
            return self

        match = re.search(r"Generating subscription files from (\d+) deeply verified nodes", text)
        if match:
            verified = int(match.group(1))
            self.metrics["verified"] = verified
            self._start("generate", f"Файлы подписок из {verified} узлов…")
            return self

        match = re.search(r"Stage timing: subscription generation completed in ([\d.]+)s", text)
        if match:
            self._finish("generate", "подписки сформированы", float(match.group(1)))
            return self

        match = re.search(r"=== PIPELINE FINISHED SUCCESSFULLY in ([\d.]+)s ===", text)
        if match:
            self.total_seconds = round(float(match.group(1)), 2)
            self.complete()
            return self

        if any(pattern in text for pattern in _ABORT_PATTERNS):
            reason = ""
            if "No configs" in text:
                reason = "не удалось собрать конфиги"
            elif "No alive" in text:
                reason = "нет живых узлов"
            elif "No nodes passed" in text:
                reason = "ни один узел не прошёл глубокую проверку"
            self.fail(reason)
            return self

        return self

    # -- serialization ----------------------------------------------------
    def _fraction(self, step: dict) -> float | None:
        if step["status"] == "done":
            return 1.0
        if step["status"] != "active":
            return None
        step_id = step["id"]
        if step_id == "precheck":
            total = self.metrics.get("precheck_total") or 0
            checked = self.metrics.get("precheck_checked") or 0
            if total:
                return max(0.0, min(1.0, checked / total))
        if step_id == "deep":
            total = self.metrics.get("deep_total") or 0
            if total:
                checked = (self.metrics.get("hy2_checked") or 0) + (
                    self.metrics.get("deep_checked") or 0
                )
                return max(0.0, min(1.0, checked / total))
        return 0.0

    def to_dict(self) -> dict:
        steps = []
        fractions = []
        for step_id, _, _ in STEP_DEFS:
            step = self._steps[step_id]
            fraction = self._fraction(step)
            if fraction is not None:
                fractions.append(fraction)
            else:
                fractions.append(0.0)
            steps.append(
                {
                    "id": step["id"],
                    "title": step["title"],
                    "icon": step["icon"],
                    "status": step["status"],
                    "elapsed": step["elapsed"],
                    "detail": step["detail"],
                    "progress": round(fraction, 4) if fraction is not None else None,
                }
            )

        if self.finished:
            percent = 100.0
        else:
            percent = round(sum(fractions) / len(steps) * 100.0, 1)

        current_step = self._active_step()
        current = None
        if current_step is not None:
            current = {
                "id": current_step["id"],
                "title": current_step["title"],
                "icon": current_step["icon"],
                "detail": current_step["detail"],
            }
        elif self.failed:
            failed_step = next(
                (item for item in steps if item["status"] == "error"), None
            )
            if failed_step is not None:
                current = {
                    "id": failed_step["id"],
                    "title": failed_step["title"],
                    "icon": failed_step["icon"],
                    "detail": failed_step["detail"] or "ошибка",
                }

        metrics = dict(self.metrics)
        metrics["selection"] = dict(self.metrics.get("selection") or {})
        return {
            "applicable": True,
            "active": self.active,
            "finished": self.finished,
            "failed": self.failed,
            "stopped": self.stopped,
            "percent": percent,
            "current": current,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "total_seconds": self.total_seconds,
            "steps": steps,
            "metrics": metrics,
        }
