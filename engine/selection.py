"""Candidate selection for the deep health-check pipeline.

Shadowsocks nodes are intentionally excluded: the project does not publish or
check them.  The default candidate budget is 100 000 nodes.
"""
from __future__ import annotations

import collections

DEFAULT_MAX_CANDIDATES = 100000

def select_balanced_nodes(unique_configs: list[dict], max_total: int = DEFAULT_MAX_CANDIDATES) -> list[dict]:
    # Group by protocol to guarantee balanced representation without starving any protocol
    by_proto = collections.defaultdict(list)
    for c in unique_configs:
        proto = c.get("proto", "").lower()
        raw_l = c.get("raw", "").lower()
        if proto in ("ss", "shadowsocks"):
            # Shadowsocks is intentionally excluded from checking and publication.
            continue
        if proto in ("hy2", "hysteria2"):
            by_proto["hy2"].append(c)
        elif proto == "vless":
            if "security=reality" in raw_l:
                by_proto["vless_reality"].append(c)
            else:
                by_proto["vless_tls"].append(c)
        elif proto == "trojan":
            by_proto["trojan"].append(c)
        elif proto == "vmess":
            by_proto["vmess"].append(c)
        else:
            by_proto["other"].append(c)

    selected = []
    seen = set()

    def add_unique(nodes):
        for node in nodes:
            key = node.get("fingerprint") or node.get("raw") or (
                f"{node.get('proto', '')}:{node.get('host', '')}:{node.get('port', '')}"
            )
            if key in seen:
                continue
            seen.add(key)
            selected.append(node)
            if len(selected) >= max_total:
                return

    # Prioritize RU seed candidates, but they still require a live deep check.
    verified_ru = [c for c in unique_configs if c.get("is_ru_verified")]
    add_unique(verified_ru)

    # Balanced protocol quotas; each node is selected only once.
    add_unique(by_proto["hy2"][:600])
    add_unique(by_proto["vless_reality"][:1500])
    add_unique(by_proto["trojan"][:600])
    add_unique(by_proto["vless_tls"][:500])
    add_unique(by_proto["vmess"][:300])

    if len(selected) < max_total:
        for nodes in by_proto.values():
            add_unique(nodes)
            if len(selected) >= max_total:
                break

    return selected[:max_total]
