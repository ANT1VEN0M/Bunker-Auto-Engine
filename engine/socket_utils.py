"""Small socket helpers that can be tested without loading GeoIP dependencies."""

import socket


def tcp_connect(ip: str, port: int, timeout: float) -> None:
    """Open a TCP endpoint and always release the socket on every outcome."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((ip, port))
