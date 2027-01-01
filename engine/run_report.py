"""Aggregate existing privacy-safe diagnostics without copying proxy URIs."""
from __future__ import annotations

import json
from pathlib import Path

from .publication_guard import CORE_FEEDS, count_configs, validate


def build_report(sub: Path, baseline: Path, pipeline_outcome: str) -> dict:
    try:
        previous = json.loads(baseline.read_text(encoding="utf-8"))
        if not isinstance(previous, dict):
            previous = {}
    except (OSError, ValueError):
        previous = {}
    # Guard uses the repository sub/ tree; this module's CLI uses that same tree.
    feeds = {}
    for name in CORE_FEEDS:
        current = count_configs(sub / name)
        old = previous.get(name)
        if not isinstance(old, int) or isinstance(old, bool) or old < 0:
            old = None
        feeds[name] = {"previous": old, "current": current,
                       "delta": current - old if old is not None else None}
    reports = {}
    for name in ("pipeline_timings", "source_health", "quality_report"):
        path = sub / f"{name}.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            # Use aggregate fields only, never arbitrary report payloads.
            reports[name] = {key: data[key] for key in (
                "schema_version", "generated_at", "status", "summary", "verified_node_count"
            ) if key in data}
        except (OSError, ValueError, TypeError):
            reports[name] = {"available": False}
    return {
        "schema_version": 1,
        "pipeline_outcome": pipeline_outcome,
        "baseline_available": all(feeds[name]["previous"] is not None for name in CORE_FEEDS),
        "feeds": feeds,
        "reports": reports,
        "note": "Counts are candidate outputs, not proof of publication. Previous counts are the checkout baseline.",
    }


def main() -> None:
    import os
    from .publication_guard import ROOT

    baseline = Path("/tmp/bunker-feed-baseline.json")
    report = build_report(ROOT / "sub", baseline, os.environ.get("PIPELINE_OUTCOME", "unknown"))
    if report["baseline_available"]:
        ok, problems = validate(baseline, no_regression=True)
    else:
        ok, problems = False, ["Published baseline unavailable or invalid; publication must remain blocked"]
    report["publication_guard"] = {"passed": ok, "problems": problems}
    Path("/tmp/bunker-run-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")


if __name__ == "__main__":
    main()
