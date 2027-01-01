# Quality report

The pipeline writes a diagnostic ranking to `sub/quality_report.json` after deep proxy verification.

## Score (0–100)

- **Latency: 0–70 points.** Uses the measured end-to-end HTTP 204 proxy probe latency already recorded as `ping_ms`. The score declines linearly and reaches zero at 300 ms.
- **Russian verification: +20 points.** Applied only when `is_ru_verified` is explicitly true.
- **Russian whitelist hosting: +10 points.** Applied only when `is_wl_hosting` is explicitly true.

Only nodes with `deep_verified=true` appear in the report. The JSON includes host, port, protocol, country, measured latency, and score components. Raw subscription URIs and credentials are deliberately excluded.

**Important:** this is a diagnostic ranking only. It does not alter feed membership, filtering, or ordering. The current pipeline does not collect reliable throughput measurements or repeat-check history, so neither speed nor long-term stability is claimed by this score.

## Deep-verification priority

The deep-check candidate queue prioritizes explicitly verified RU nodes first, then Russian whitelist-hosting endpoints (standard feed ports before other ports), followed by the global Reality and Hysteria 2 pools. This prevents the global candidate pool from consuming the success limit before Russian whitelist candidates are tested. A node is still published only after passing the real proxy-through-core HTTP 204 check and the existing Russia-Safe feed filters; priority alone never marks a node as verified or publishable.

The default deep-verification success budget is 700 nodes (`BUNKER_MAX_VERIFIED` can override it). This expands coverage across the prioritized whitelist and global pools without relaxing verification: every included node must still pass the real proxy-through-core HTTP 204 probe. The workflow retains its existing 30-minute hard timeout.
