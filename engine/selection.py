"""Candidate selection for the deep health-check pipeline.

Shadowsocks nodes are intentionally excluded: the project does not publish or
check them.  The default candidate budget is 100 000 nodes.
"""
from __future__ import annotations

import collections

DEFAULT_MAX_CANDIDATES = 100000

BUCKET_ORDER = (
    "hy2",
    "vless_reality",
    "trojan",
    "vless_tls",
    "vmess",
    "other",
)


def _bucket_for(cfg: dict) -> str:
    proto = str(cfg.get("proto", "")).lower()
    raw_l = str(cfg.get("raw", "")).lower()
    if proto in ("hy2", "hysteria2"):
        return "hy2"
    if proto == "vless":
        if "security=reality" in raw_l:
            return "vless_reality"
        return "vless_tls"
    if proto == "trojan":
        return "trojan"
    if proto == "vmess":
        return "vmess"
    return "other"


def select_balanced_nodes(unique_configs: list[dict], max_total: int = DEFAULT_MAX_CANDIDATES) -> list[dict]:
    """Select up to ``max_total`` candidates without starving any protocol.

    Verified RU seeds go first, then the remaining budget is distributed
    round-robin between protocol buckets.  Shadowsocks is never selected.
    """
    try:
        max_total = max(0, int(max_total))
    except (TypeError, ValueError):
        max_total = 0
    selected = []
    seen = set()

    def key_for(node: dict) -> str:
        key = node.get("fingerprint") or node.get("raw") or (
            f"{node.get('proto', '')}:{node.get('host', '')}:{node.get('port', '')}"
        )
        return str(key)

    def add_unique(node: dict) -> bool:
        if len(selected) >= max_total:
            return False
        key = key_for(node)
        if key in seen:
            return True
        seen.add(key)
        selected.append(node)
        return True

    buckets: dict[str, collections.deque] = {
        name: collections.deque() for name in BUCKET_ORDER
    }

    for cfg in unique_configs:
        proto = str(cfg.get("proto", "")).lower()
        if proto in ("ss", "shadowsocks"):
            continue
        if cfg.get("is_ru_verified"):
            if not add_unique(cfg):
                return selected
        buckets[_bucket_for(cfg)].append(cfg)

    # Round-robin so a large VLESS pool cannot consume the whole budget before
    # Hysteria 2 / Trojan / VMess get their share.
    while len(selected) < max_total:
        progressed = False
        for name in BUCKET_ORDER:
            bucket = buckets[name]
            while bucket:
                node = bucket.popleft()
                key = key_for(node)
                if key in seen:
                    continue
                seen.add(key)
                selected.append(node)
                progressed = True
                break
            if len(selected) >= max_total:
                break
        if not progressed:
            break

    return selected
