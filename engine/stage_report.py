"""Credential-free protocol funnel counters for diagnosing selection losses."""
import collections
import json
from pathlib import Path


def record_stage(path, stage, nodes):
    from .deep_order import telegram_candidate
    path = Path(path)
    data = json.loads(path.read_text()) if path.exists() else {"schema_version": 1, "stages": {}}
    counts = collections.Counter(str(n.get("proto", "unknown")).lower() for n in nodes)
    data["stages"][stage] = {
        "total": len(nodes), "protocols": dict(sorted(counts.items())),
        "previous_critical_candidates": sum(bool(n.get("previous_critical_candidate")) for n in nodes),
        "whitelist_candidates": sum(bool(n.get("is_wl_hosting")) for n in nodes),
        "telegram_candidates": sum(telegram_candidate(n) for n in nodes),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")
