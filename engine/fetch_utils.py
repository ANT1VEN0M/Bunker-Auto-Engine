"""Small dependency-free helpers for concurrent URL collection."""

import concurrent.futures
import logging


def fetch_unique_http_urls(urls, fetcher, max_workers=8):
    """Fetch distinct HTTP(S) URLs concurrently, isolating individual failures."""
    unique_urls = list(dict.fromkeys(
        url.strip() for url in urls
        if isinstance(url, str) and url.strip().startswith(("http://", "https://"))
    ))
    if not unique_urls:
        return []

    def fetch(url):
        try:
            return fetcher(url) or []
        except Exception as error:
            logging.warning(
                "Nested subscription fetch failed; continuing: %s",
                type(error).__name__,
            )
            return []

    workers = min(max(1, int(max_workers)), len(unique_urls))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        batches = executor.map(fetch, unique_urls)
        return [item for batch in batches for item in batch]
