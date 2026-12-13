"""Small dependency-free helpers for concurrent URL collection."""

import concurrent.futures
import logging
from urllib.parse import urlsplit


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


_PUBLIC_STATIC_HOSTS = {
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "cdn.jsdelivr.net",
    "fastly.jsdelivr.net",
}


def source_fetch_order(url):
    """Prefer the ordinary client for public static feeds; retain Happ fallback."""
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower()
        is_github_raw = host == "github.com" and "/raw/" in parsed.path
        if host in _PUBLIC_STATIC_HOSTS or is_github_raw:
            return ("standard", "happ")
    except (TypeError, ValueError):
        pass
    return ("happ", "standard")
