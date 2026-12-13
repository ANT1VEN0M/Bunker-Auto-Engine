# Source health report

Every scraping run writes `sub/source_health.json`.

The report records one row per top-level configured source:

- a short one-way source identifier;
- hostname only;
- status: `ok`, `empty`, or `error`;
- number of usable configs returned;
- exception class only when an exception escapes the scraper worker.

It intentionally does **not** store source URL paths, query strings, credentials, or subscription tokens. `empty` means the source returned no usable configs; because some internal request and parsing failures are handled by existing fallback logic, those may also be counted as empty rather than hard errors.

This is observational only. It does not disable sources, change their priority, or affect subscription generation.
