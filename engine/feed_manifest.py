"""Build a machine-readable manifest of generated subscription feeds."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 1


def build_manifest(feed_counts: dict[str, int], generated_at: str | None = None) -> dict:
    timestamp = generated_at or datetime.now(timezone.utc).isoformat()
    feeds = {
        name: {"count": int(count)}
        for name, count in sorted(feed_counts.items())
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": timestamp,
        "total": sum(item["count"] for item in feeds.values()),
        "feeds": feeds,
    }


def write_manifest(path: Path, feed_counts: dict[str, int], generated_at: str | None = None) -> dict:
    manifest = build_manifest(feed_counts, generated_at)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return manifest
