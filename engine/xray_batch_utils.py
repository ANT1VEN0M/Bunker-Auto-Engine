"""Dependency-free helpers for salvaging valid Xray validation batches."""


def retain_valid_xray_groups(items: list[tuple[int, dict]], validator, group_size: int = 8) -> list[tuple[int, dict]]:
    """Keep valid groups in bulk; isolate individual entries only in failing groups."""
    retained = []
    size = max(1, int(group_size))
    for start in range(0, len(items), size):
        group = items[start:start + size]
        if validator(group):
            retained.extend(group)
            continue
        for item in group:
            if validator([item]):
                retained.append(item)
    return retained
