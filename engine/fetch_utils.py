"""Small dependency-free helpers for concurrent URL collection."""

import concurrent.futures
import ipaddress
import logging
import socket
import urllib.error
import urllib.request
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


_BLOCKED_HOST_SUFFIXES = (".local", ".localhost", ".internal", ".home.arpa")


def _is_public_ip(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast:
        return False
    if ip.is_reserved or ip.is_unspecified:
        return False
    return ip.is_global


def public_http_url_rejection_reason(url: str) -> str | None:
    """Return a safe reason code when an HTTP(S) URL fails public-address validation.

    This is diagnostic only. Every rejection remains a rejection; no URL is
    fetched unless all resolved addresses are public.
    """
    if not isinstance(url, str):
        return "invalid_url_type"
    value = url.strip()
    if not value or any(ch.isspace() for ch in value):
        return "empty_or_whitespace_url"
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https"):
            return "unsupported_scheme"
        if parsed.username is not None or parsed.password is not None:
            return "embedded_credentials"
        host = parsed.hostname
        if not host:
            return "missing_hostname"
        port = parsed.port
    except ValueError:
        return "malformed_url"
    host = host.rstrip(".").lower()
    if not host or host in {"localhost", "localhost.localdomain"}:
        return "blocked_hostname"
    if host.endswith(_BLOCKED_HOST_SUFFIXES):
        return "blocked_hostname"
    try:
        infos = socket.getaddrinfo(host, port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError:
        return "dns_resolution_failed"
    if not infos:
        return "dns_no_addresses"
    addresses = set()
    for info in infos:
        try:
            address = info[4][0]
        except (IndexError, TypeError):
            return "malformed_dns_result"
        addresses.add(address)
    if not addresses:
        return "dns_no_addresses"
    if not all(_is_public_ip(address) for address in addresses):
        return "non_public_ip"
    return None


def is_public_http_url(url: str) -> bool:
    """Validate HTTP(S) URLs and reject every non-public or unresolved target."""
    return public_http_url_rejection_reason(url) is None

class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not is_public_http_url(newurl):
            raise urllib.error.URLError("Blocked redirect to non-public address")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_SAFE_OPENER = urllib.request.build_opener(_SafeRedirectHandler)


def safe_urlopen(req, timeout: float = 10):
    """Open an HTTP(S) request after validating URL and redirect targets."""
    url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
    if not is_public_http_url(url):
        raise ValueError("Refusing to fetch non-public URL")
    return _SAFE_OPENER.open(req, timeout=timeout)


def read_limited_response(response, max_bytes: int) -> bytes:
    """Read at most *max_bytes* from a response, failing if the limit is hit."""
    chunks = []
    total = 0
    while True:
        chunk = response.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"Response exceeds {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)
