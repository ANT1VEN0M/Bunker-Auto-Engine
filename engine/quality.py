"""Explainable quality scoring for deeply verified proxy nodes.

This score is diagnostic only: it does not change subscription membership or ordering.
"""
from __future__ import annotations

from datetime import datetime, timezone


def score_node(node: dict) -> dict:
    """Return a transparent 0-100 score using measurements already collected."""
    ping = node.get("ping_ms")
    try:
        ping_ms = max(1, int(ping))
    except (TypeError, ValueError, OverflowError):
        ping_ms = None

    # End-to-end HTTP 204 probe latency: 70 points at <=1 ms, declining
    # linearly to zero at 300 ms. Missing/invalid latency earns no points.
    if ping_ms is None or ping_ms >= 300:
        latency_score = 0
    else:
        latency_score = round(70 * (300 - ping_ms) / 299)

    ru_verified = node.get("is_ru_verified") is True
    wl_hosting = node.get("is_wl_hosting") is True
    ru_score = 20 if ru_verified else 0
    hosting_score = 10 if wl_hosting else 0

    return {
        "score": min(100, latency_score + ru_score + hosting_score),
        "latency_score": latency_score,
        "ru_verified_bonus": ru_score,
        "whitelist_hosting_bonus": hosting_score,
        "ping_ms": ping_ms,
    }


def build_quality_report(nodes: list[dict], limit: int = 100) -> dict:
    """Build a safe, compact report without publishing raw proxy credentials."""
    entries = []
    for node in nodes:
        if node.get("deep_verified") is not True:
            continue
        scored = score_node(node)
        entries.append({
            "host": str(node.get("host") or node.get("ip") or "")[:253],
            "port": node.get("port"),
            "protocol": str(node.get("proto") or "unknown"),
            "country": str(node.get("country") or "UN"),
            "deep_verified": True,
            "is_ru_verified": node.get("is_ru_verified") is True,
            "is_wl_hosting": node.get("is_wl_hosting") is True,
            **scored,
        })

    entries.sort(key=lambda item: (-item["score"], item["ping_ms"] if item["ping_ms"] is not None else 10**9))
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scoring": {
            "latency": "0-70 points; measured end-to-end HTTP 204 proxy probe, linear decay to 0 at 300 ms",
            "ru_verified": "20-point bonus when is_ru_verified is true",
            "whitelist_hosting": "10-point bonus when is_wl_hosting is true",
            "note": "Diagnostic ranking only. It does not affect subscription inclusion or ordering. No throughput or repeat-stability measurement is currently collected.",
        },
        "verified_node_count": len(entries),
        "nodes": entries[:max(0, limit)],
    }
