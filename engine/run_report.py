"""Aggregate existing privacy-safe diagnostics without copying proxy URIs."""
from __future__ import annotations

import json
from pathlib import Path

from .publication_guard import CORE_FEEDS, count_configs, validate


def build_report(sub: Path, baseline: Path, pipeline_outcome: str) -> dict:
    previous = json.loads(baseline.read_text(encoding="utf-8"))
    # Guard uses the repository sub/ tree; this module's CLI uses that same tree.
    feeds = {}
    for name in CORE_FEEDS:
        current = count_configs(sub / name)
        old = int(previous[name])
        feeds[name] = {"previous": old, "current": current, "delta": current - old}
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
        "feeds": feeds,
        "reports": reports,
        "note": "Counts are candidate outputs, not proof of publication. Previous counts are the checkout baseline.",
    }


def main() -> None:
    import os
    from .publication_guard import ROOT

    baseline = Path("/tmp/bunker-feed-baseline.json")
    report = build_report(ROOT / "sub", baseline, os.environ.get("PIPELINE_OUTCOME", "unknown"))
    ok, problems = validate(baseline, no_regression=True)
    report["publication_guard"] = {"passed": ok, "problems": problems}
    Path("/tmp/bunker-run-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")


if __name__ == "__main__":
    main()
