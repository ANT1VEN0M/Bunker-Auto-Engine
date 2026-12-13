# Source health report

Every scraping run writes `sub/source_health.json`.

Each configured source has a privacy-safe record containing:

- a short one-way source identifier and hostname only;
- current status: `ok`, `empty`, or `error`;
- current usable config count and exception class, when applicable;
- consecutive empty/error run counters;
- total observed pipeline runs;
- last successful config count and timestamp;
- previous run status.

The report carries forward history from the previous committed `sub/source_health.json`. A successful run resets failure streaks. The summary also counts sources with at least two consecutive empty results or errors, making recurring failures easy to spot.

It intentionally does **not** store source URL paths, query strings, credentials, or subscription tokens. Source identifiers are one-way hashes of configured URLs; changing a source URL creates a new history entry.

An `empty` result means no usable configs were returned. Some internal request and parsing failures are handled by existing fallback logic and may also appear as empty.

This is observational only. It does not disable sources, change their priority, gate publication, or affect subscription generation. Streaks count pipeline runs in which the source was included.
