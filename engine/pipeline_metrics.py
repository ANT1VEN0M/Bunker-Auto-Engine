"""Thread-safe, privacy-safe pipeline timing aggregation."""
from __future__ import annotations
import json, os, threading
from datetime import datetime, timezone

class PipelineMetrics:
    def __init__(self):
        self._lock = threading.Lock()
        self._stages = {}

    def observe(self, name, elapsed, failed=False, count=1):
        with self._lock:
            item = self._stages.setdefault(name, {"count": 0, "total_seconds": 0.0, "max_seconds": 0.0, "failures": 0})
            item["count"] += max(0, int(count))
            item["total_seconds"] += max(0.0, float(elapsed))
            item["max_seconds"] = max(item["max_seconds"], max(0.0, float(elapsed)))
            if failed:
                item["failures"] += max(0, int(count))

    def stage(self, name, elapsed, count=None):
        with self._lock:
            self._stages[name] = {"count": count, "total_seconds": round(max(0.0, float(elapsed)), 4), "max_seconds": round(max(0.0, float(elapsed)), 4), "failures": 0}

    def write(self, path, status, total_seconds):
        with self._lock:
            stages = {name: {**v, "total_seconds": round(v["total_seconds"], 4), "max_seconds": round(v["max_seconds"], 4)} for name, v in sorted(self._stages.items())}
        report = {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(), "status": status, "total_seconds": round(max(0.0, float(total_seconds)), 4), "stages": stages, "notes": ["Durations use a monotonic clock and are diagnostic only.", "No source URLs, hosts, credentials, subscription tokens, or node addresses are stored.", "Concurrent DNS/TCP totals are worker-time sums and can exceed wall-clock stage duration."]}
        os.makedirs(os.path.dirname(path), exist_ok=True)
        temp = path + ".tmp"
        with open(temp, "w", encoding="utf-8") as handle: json.dump(report, handle, indent=2, ensure_ascii=False)
        os.replace(temp, path)
