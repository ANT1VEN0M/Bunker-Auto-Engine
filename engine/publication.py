"""Fail closed when generated outputs advanced after this run's checkout."""
from __future__ import annotations

import subprocess


def changed_publication_paths(base: str, remote: str = "origin/main") -> list[str]:
    """Compare trees, not commit messages; never resolve generated-file conflicts."""
    subprocess.run(["git", "merge-base", "--is-ancestor", base, remote], check=True)
    result = subprocess.run(
        ["git", "diff", "--name-only", "-z", base, remote, "--", "sub/", "README.md"],
        check=True, capture_output=True,
    )
    return [path.decode("utf-8", errors="replace") for path in result.stdout.split(b"\0") if path]


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base")
    args = parser.parse_args()
    if changed_publication_paths(args.base):
        print("PUBLICATION BLOCKED: published outputs changed since checkout; keep newer feeds and generate again.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
