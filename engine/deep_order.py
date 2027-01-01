"""Preserve whitelist priority without starving less numerous Xray protocols."""
from collections import deque


def fair_xray_order(nodes: list[dict]) -> list[dict]:
    priority = []
    buckets = {}
    for node in nodes:
        if node.get("previous_critical_candidate") or node.get("is_ru_verified") or node.get("is_wl_hosting"):
            priority.append(node)
        else:
            proto = str(node.get("proto", "unknown")).lower()
            buckets.setdefault(proto, deque()).append(node)
    while any(buckets.values()):
        for bucket in buckets.values():
            if bucket:
                priority.append(bucket.popleft())
    return priority
