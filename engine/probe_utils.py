"""HTTP probe helpers with deterministic response cleanup."""


def is_http_204(opener, request, timeout: float) -> bool:
    """Return whether a proxied request returned HTTP 204 and always close it."""
    with opener.open(request, timeout=timeout) as response:
        return response.status == 204
