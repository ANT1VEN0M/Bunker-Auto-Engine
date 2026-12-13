# Quality report

The pipeline writes a diagnostic ranking to `sub/quality_report.json` after deep proxy verification.

## Score (0–100)

- **Latency: 0–70 points.** Uses the measured end-to-end HTTP 204 proxy probe latency already recorded as `ping_ms`. The score declines linearly and reaches zero at 300 ms.
- **Russian verification: +20 points.** Applied only when `is_ru_verified` is explicitly true.
- **Russian whitelist hosting: +10 points.** Applied only when `is_wl_hosting` is explicitly true.

Only nodes with `deep_verified=true` appear in the report. The JSON includes host, port, protocol, country, measured latency, and score components. Raw subscription URIs and credentials are deliberately excluded.

**Important:** this is a diagnostic ranking only. It does not alter feed membership, filtering, or ordering. The current pipeline does not collect reliable throughput measurements or repeat-check history, so neither speed nor long-term stability is claimed by this score.
