"""Helpers for deterministic proxy probe resource and startup handling."""

import socket
import time


def is_http_204(opener, request, timeout: float) -> bool:
    """Return whether a proxied request returned HTTP 204 and always close it."""
    with opener.open(request, timeout=timeout) as response:
        return response.status == 204


def wait_for_local_listeners(ports, process, timeout: float = 2.0,
                             poll_interval: float = 0.05) -> bool:
    """Wait until every local proxy listener accepts TCP connections.

    Return False immediately if the child process exits, or when the bounded
    startup timeout expires. Every readiness socket is closed immediately.
    """
    ports = tuple(ports)
    if not ports:
        return False

    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        if process.poll() is not None:
            return False

        all_ready = True
        for port in ports:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            try:
                with socket.create_connection(
                    ("127.0.0.1", port), timeout=min(0.1, remaining)
                ):
                    pass
            except OSError:
                all_ready = False
                break

        if all_ready:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(min(poll_interval, max(0.0, deadline - time.monotonic())))
