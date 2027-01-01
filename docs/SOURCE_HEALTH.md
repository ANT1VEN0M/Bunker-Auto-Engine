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

Public static feeds hosted on GitHub Raw, Gist Raw, and jsDelivr now try the standard client first, avoiding an unnecessary Happ request when the public feed is already readable. If that pass returns no usable configs or fails, Happ emulation is still attempted. Other sources retain Happ-first order. Attempt diagnostics store only fixed stage names, status, config count, and exception class. They intentionally do **not** store source URL paths, query strings, credentials, or subscription tokens. Source identifiers are one-way hashes of configured URLs; changing a source URL creates a new history entry.

An `empty` result means at least one configured fetch attempt completed without usable configs, but the source returned no configs overall. An `error` result is used when every attempted fetch method failed at the transport/request stage. If one method fails and a fallback completes with no configs, the overall result remains `empty`; attempt-level diagnostics preserve both outcomes. Telegram channels are tracked individually. Telegram posts can contain nested subscription URLs. Those URLs are now collected during channel scraping, deduplicated across channels, and fetched concurrently (up to eight at a time) after channel pages finish. A failed nested feed is isolated and does not discard other results. Nested URL details are not written to the health report.

The Telegram public-channel collector scans up to 90 configured channels per run (previously 45). Each channel page uses a 10-second timeout and retries transient network failures, HTTP 429, and HTTP 5xx responses up to two additional times with a short backoff. Permanent HTTP errors are not retried. A channel that fails all attempts remains an error in the privacy-safe report; it is never counted as a successful empty fetch.

This is observational only. It does not disable sources, change their priority, gate publication, or affect subscription generation. Streaks count pipeline runs in which the source was included.


## Pipeline timing report

Each pipeline run writes `sub/pipeline_timings.json` with wall durations for source fetching, GeoIP initialization, precheck, deep verification, and subscription generation. DNS resolution and TCP connection work are aggregated separately, including failure counts. Because checks run concurrently, their summed worker time can exceed the wall-clock precheck duration.

Per-source fetch durations are stored as `elapsed_seconds` in `sub/source_health.json`. Timing reports contain no source URLs, hostnames, node addresses, credentials, or subscription tokens. This is diagnostic only and does not change candidate ordering, verification criteria, or publication decisions.


## Concurrent DNS lookup deduplication

The precheck resolver shares an in-flight DNS lookup between workers checking the same hostname. Concurrent entries for one domain therefore wait for the same result instead of issuing duplicate DNS requests. Successful and failed results remain cached for the lifetime of the engine process, matching the existing cache policy. This does not change the resolved address selection or node verification criteria.


## Source intelligence

Schema version 3 introduced an `attention` list for individual sources with at least two consecutive failed or empty pipeline runs. Repeated transport/request failures are listed separately from successful requests that returned no usable configurations. Each entry contains only the privacy-safe source identifier, hostname, streak length, last successful timestamp, and a Russian diagnostic recommendation. This is observational only: the engine does not disable, remove, or reprioritize sources, and publication safeguards remain unchanged.

## Host-level diagnostic summary

The JSON report also includes a `hosts` summary grouped by hostname, with counts of healthy, empty, failed, and repeatedly failing source URLs. This is strictly diagnostic: each URL retains its own source identifier and history. Multiple URLs on one host are never merged, disabled, or removed based on the host summary.


## Failure cause classification

Schema version 4 introduced a privacy-safe `failure_category` on each source and a `failure_categories` counter map in the summary. Schema version 5 adds allow-listed URL validation reason codes to distinguish DNS resolution failures from non-public address rejections. Categories cover HTTP 403/404/429/5xx, timeouts, network/DNS failures, blocked non-public addresses, invalid sources, generic request/parser failures, and completed requests with no usable configs. Only exception class names, numeric HTTP status codes, and fixed reason codes are stored; response bodies, full URLs, credentials, and tokens are never recorded. The classification is diagnostic only and does not change retry, source selection, verification, or publication behavior.


## URL validation diagnostics

Schema version 5 adds an allow-listed `failure_reason` to validation attempts. It distinguishes DNS resolution failures from hostnames or resolved IP addresses rejected by the public-address policy. The corresponding categories are `dns_resolution_failed` and `blocked_non_public_address`. Other safe reason codes describe malformed URLs, unsupported schemes, and embedded credentials. No raw URL, path, query, DNS answer, or credential is stored. The public-address and redirect checks remain deny-by-default; diagnostics do not relax SSRF protection or change source fetching.


## Host-level failure categories

Schema version 6 adds per-host counts of failure categories and includes each source's current failure category in the attention list. Schema version 7 adds a conservative Russian `recommended_action` to each host summary, based on its dominant failure category (for example, DNS, HTTP 404/5xx, rate limiting, or no usable configs). Recommendations are diagnostic hints only: they never remove, disable, reprioritize, or rewrite individual sources. A host with mixed results is not treated as wholly broken; each source keeps its own history. Full source URLs, paths, query strings, credentials, and tokens remain excluded.
