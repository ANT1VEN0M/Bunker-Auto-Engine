"""Reuse published URIs only as untrusted candidates for full revalidation."""
from pathlib import Path

from .publication_guard import SUPPORTED_PREFIXES


def load_previous_candidates(sub: Path) -> list[str]:
    candidates = []
    seen = set()
    for name in ("bs.txt", "factory.txt", "tg.txt"):
        path = sub / name
        if not path.is_file():
            continue
        # Bound ingestion independently of repository contents.
        with path.open("rb") as stream:
            content = stream.read(2_000_000).decode("utf-8", errors="ignore")
        for line in content.splitlines():
            line = line.strip()
            if line.lower().startswith(SUPPORTED_PREFIXES) and line not in seen:
                candidates.append(line)
                seen.add(line)
    return candidates
