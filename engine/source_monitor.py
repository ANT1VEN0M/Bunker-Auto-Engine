"""Privacy-conscious per-source scraping health summaries."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from urllib.parse import urlsplit


def build_source_record(url: str, status: str, config_count: int = 0, error=None) -> dict:
    # Never persist source paths, query strings, credentials, or subscription tokens.
    normalized = (url or "").strip()
    host = ""
    try:
        host = (urlsplit(normalized).hostname or "").lower()
    except ValueError:
        pass
    source_id = hashlib.sha256(normalized.encode("utf-8", errors="ignore")).hexdigest()[:12]
    return {
        "source_id": source_id,
        "host": host[:253],
        "status": status if status in {"ok", "empty", "error"} else "error",
        "configs": max(0, int(config_count or 0)),
        "error_type": type(error).__name__ if error is not None else None,
    }


def build_source_report(records: list[dict]) -> dict:
    sources = sorted(records, key=lambda item: (item.get("host", ""), item.get("source_id", "")))
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total": len(sources),
            "ok": sum(1 for item in sources if item.get("status") == "ok"),
            "empty": sum(1 for item in sources if item.get("status") == "empty"),
            "error": sum(1 for item in sources if item.get("status") == "error"),
        },
        "sources": sources,
        "notes": [
            "Only source host and a one-way source identifier are stored; URL paths, query strings, credentials, and tokens are omitted.",
            "An empty result means no usable configs were returned. Some internal fetch/parse failures are handled by scraper fallbacks and may also appear as empty.",
        ],
    }
