"""Guard subscription publication against catastrophic feed shrinkage.

The previous committed feeds are the baseline. If a new run unexpectedly
loses most entries from a core feed, the workflow fails before committing,
leaving the last known-good subscriptions live on GitHub.
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE_FEEDS = (
    "gold.txt",
    "mix.txt",
    "bs.txt",
    "fast.txt",
    "tg.txt",
    "factory.txt",
    "youtube.txt",
    "discord.txt",
)
SUPPORTED_PREFIXES = (
    "vless://",
    "vmess://",
    "trojan://",
    "hy2://",
    "hysteria2://",
)


def count_configs(path: Path) -> int:
    if not path.is_file():
        return 0
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return 0
    return sum(1 for line in lines if line.strip().lower().startswith(SUPPORTED_PREFIXES))


def snapshot(output: Path) -> dict[str, int]:
    counts = {name: count_configs(ROOT / "sub" / name) for name in CORE_FEEDS}
    output.write_text(json.dumps(counts, indent=2) + "\n", encoding="utf-8")
    return counts


def validate(baseline_file: Path, minimum_ratio: float = 0.35, minimum_drop: int = 5,
             no_regression: bool = False) -> tuple[bool, list[str]]:
    baseline = json.loads(baseline_file.read_text(encoding="utf-8"))
    problems: list[str] = []
    for name in CORE_FEEDS:
        previous = int(baseline.get(name, 0))
        current = count_configs(ROOT / "sub" / name)
        if no_regression and current < previous:
            problems.append(f"{name}: {current} configs now, {previous} previously (regression forbidden)")
            continue
        if previous < minimum_drop:
            continue
        required = max(1, math.ceil(previous * minimum_ratio))
        if current < required:
            problems.append(
                f"{name}: {current} configs now, {previous} previously "
                f"(minimum safe count: {required})"
            )
    return not problems, problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("snapshot", "validate"))
    parser.add_argument("--baseline", type=Path, default=Path("/tmp/bunker-feed-baseline.json"))
    parser.add_argument("--no-regression", action="store_true",
                        help="Reject any core feed count decrease; preserve the entire previous publication.")
    args = parser.parse_args()

    if args.mode == "snapshot":
        counts = snapshot(args.baseline)
        print("Previous core feed counts: " + json.dumps(counts, sort_keys=True))
        return 0

    ok, problems = validate(args.baseline, no_regression=args.no_regression)
    if not ok:
        print("PUBLICATION BLOCKED: unexpected core subscription feed shrinkage.")
        for problem in problems:
            print(" - " + problem)
        print("The workflow will not commit these generated feeds. Previous published files remain unchanged.")
        return 1
    print("Publication guard passed: no catastrophic shrinkage in core feeds.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
