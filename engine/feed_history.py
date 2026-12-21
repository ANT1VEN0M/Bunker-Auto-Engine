"""Persist a compact rolling history of generated feed counts."""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 1
DEFAULT_MAX_ENTRIES = 48


def build_entry(feed_counts: dict[str, int], generated_at: str | None = None) -> dict:
    timestamp = generated_at or datetime.now(timezone.utc).isoformat()
    return {
        "generated_at": timestamp,
        "counts": {name: int(count) for name, count in sorted(feed_counts.items())},
    }


def update_history(
    path: Path,
    feed_counts: dict[str, int],
    generated_at: str | None = None,
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> dict:
    entries: list[dict] = []
    if path.is_file():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(existing, dict) and isinstance(existing.get("entries"), list):
                entries = [item for item in existing["entries"] if isinstance(item, dict)]
        except (OSError, ValueError):
            entries = []

    entries.append(build_entry(feed_counts, generated_at))
    entries = entries[-max(1, max_entries):]
    history = {
        "schema_version": SCHEMA_VERSION,
        "entries": entries,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(history, indent=2, ensure_ascii=False) + "\n"
    fd, temp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    return history
