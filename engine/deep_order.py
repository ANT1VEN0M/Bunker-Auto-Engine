"""Preserve whitelist priority without starving less numerous Xray protocols."""
from collections import deque


def telegram_candidate(node: dict) -> bool:
    """The generator's existing eligibility rule, not proof of Telegram access."""
    raw = str(node.get("raw", "")).lower()
    reality = "security=reality" in raw or node.get("is_reality", False)
    whitelist = node.get("is_wl_hosting", False)
    return bool((whitelist or (
        node.get("country") in ("NL", "DE", "FI", "SE", "GB", "PL", "RU", "BY")
        and reality
    )) and node.get("port") in (443, 80, 53))


def fair_xray_order(nodes: list[dict]) -> list[dict]:
    # Spend the bounded verification budget on distinct output endpoints first.
    # Keep alternate credentials/transports as fallback candidates, never drop them.
    distinct = []
    alternatives = []
    seen = set()
    for node in nodes:
        host = str(node.get("ip") or node.get("host") or "").lower()
        key = (str(node.get("proto", "unknown")).lower(), host, node.get("port"))
        if not host or key not in seen or node.get("previous_critical_candidate"):
            distinct.append(node)
            seen.add(key)
        else:
            alternatives.append(node)
    nodes = distinct + alternatives
    priority = []
    whitelist = []
    telegram = []
    buckets = {}
    for node in nodes:
        if node.get("previous_critical_candidate") or node.get("is_ru_verified"):
            priority.append(node)
        elif node.get("is_wl_hosting") and len(whitelist) < 160:
            whitelist.append(node)
        elif telegram_candidate(node) and len(telegram) < 160:
            telegram.append(node)
        else:
            proto = str(node.get("proto", "unknown")).lower()
            buckets.setdefault(proto, deque()).append(node)
    priority.extend(whitelist)
    priority.extend(telegram)
    while any(buckets.values()):
        for bucket in buckets.values():
            if bucket:
                priority.append(bucket.popleft())
    return priority
