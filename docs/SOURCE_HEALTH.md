# Source health report

Every scraping run writes `sub/source_health.json`.

Each configured source has a privacy-safe record containing:

- a short one-way source identifier and hostname only;
- current status: `ok`, `empty`, or `error`;
- current usable config count and exception class, when applicable;
- consecutive empty/error run counters;
- total observed pipeline runs;
- last successful config count and timestamp;
- previous run status;
- Happ and standard-client fetch attempt outcomes, including the exception class when a request fails;
- individual curated Telegram channel outcomes.

The report carries forward history from the previous committed `sub/source_health.json`. A successful run resets failure streaks. The summary also counts sources with at least two consecutive empty results or errors, making recurring failures easy to spot.

Attempt diagnostics store only fixed stage names, status, config count, and exception class. They intentionally do **not** store source URL paths, query strings, credentials, or subscription tokens. Source identifiers are one-way hashes of configured URLs; changing a source URL creates a new history entry.

An `empty` result means no usable configs were returned. Attempt-level diagnostics distinguish Happ and standard-client request failures from successful requests that returned no usable configs. Telegram channels are tracked individually. Failures inside nested custom-subscription links may still be reflected only in the enclosing source result.

This is observational only. It does not disable sources, change their priority, gate publication, or affect subscription generation. Streaks count pipeline runs in which the source was included.
