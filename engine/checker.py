import asyncio
import socket
import time
import logging
import concurrent.futures
from .geo import resolve_host_to_ip, get_country_code, get_asn_info, is_russian_wl_hosting
from .socket_utils import tcp_connect

UDP_PROTOS = ("hy2", "hysteria2", "tuic", "wireguard")


def _is_numeric_ip(host: str) -> bool:
    host = (host or "").strip().strip("[]")
    if not host:
        return False
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, host)
        return True
    except (OSError, AttributeError):
        return False


def _enrich_alive_result(cfg: dict, ip: str, ping_ms: int, precheck: str | None = None) -> dict:
    result = dict(cfg)
    result["ip"] = ip
    result["ping_ms"] = ping_ms
    if precheck:
        result["precheck"] = precheck
    country = get_country_code(ip)
    asn, org = get_asn_info(ip)
    is_wl, wl_name = is_russian_wl_hosting(ip, asn=asn)
    result["country"] = country
    result["asn"] = asn
    result["org"] = org
    result["is_wl_hosting"] = is_wl
    result["wl_hosting"] = wl_name
    return result


def check_single_node(cfg: dict, timeout: float = 2.0, metrics=None) -> dict | None:
    host = cfg.get("host", "")
    port = cfg.get("port", 0)
    
    if not (1 <= port <= 65535):
        return None
    
    dns_started = time.perf_counter()
    ip = resolve_host_to_ip(host)
    if metrics is not None:
        metrics.observe('dns_resolution', time.perf_counter() - dns_started, failed=not bool(ip))
    if not ip:
        return None
    
    start_t = time.perf_counter()
    proto = cfg.get("proto", "").lower()
    try:
        if proto in UDP_PROTOS:
            # UDP has no handshake: connect()/send() cannot confirm that a
            # remote VPN service is listening. Keep it as a deep-check
            # candidate, but never report this as a successful ping.
            return _enrich_alive_result(cfg, ip, 9999, precheck="udp_unconfirmed")
        else:
            tcp_started = time.perf_counter()
            try:
                tcp_connect(ip, port, timeout)
            except Exception:
                if metrics is not None: metrics.observe('tcp_connect', time.perf_counter() - tcp_started, failed=True)
                raise
            else:
                if metrics is not None: metrics.observe('tcp_connect', time.perf_counter() - tcp_started)
        elapsed = time.perf_counter() - start_t
        ping_ms = max(1, int(elapsed * 1000))
        return _enrich_alive_result(cfg, ip, ping_ms)
    except (socket.timeout, socket.error, OSError, OverflowError, ValueError):
        return None


async def _async_resolve_host(host, loop, executor, dns_cache, dns_inflight):
    if host in dns_cache:
        return dns_cache[host]
    future = dns_inflight.get(host)
    if future is None:
        future = loop.create_future()
        dns_inflight[host] = future

        async def resolve_once():
            resolved = None
            try:
                resolved = await loop.run_in_executor(executor, resolve_host_to_ip, host)
            except Exception:
                resolved = None
            dns_cache[host] = resolved
            dns_inflight.pop(host, None)
            if not future.done():
                future.set_result(resolved)

        loop.create_task(resolve_once())
    return await asyncio.shield(future)


async def _async_tcp_connect(ip: str, port: int, timeout: float) -> None:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setblocking(False)
    try:
        loop = asyncio.get_running_loop()
        await asyncio.wait_for(loop.sock_connect(sock, (ip, port)), timeout=timeout)
    finally:
        try:
            sock.close()
        except OSError:
            pass


async def _async_check_single_node(cfg, timeout, metrics, loop, executor, dns_cache, dns_inflight):
    host = cfg.get("host", "")
    port = cfg.get("port", 0)
    if not (1 <= port <= 65535):
        return None

    dns_started = time.perf_counter()
    normalized_host = (host or "").strip().strip("[]")
    if _is_numeric_ip(normalized_host):
        ip = normalized_host
    else:
        ip = await _async_resolve_host(host, loop, executor, dns_cache, dns_inflight)
    if metrics is not None:
        metrics.observe('dns_resolution', time.perf_counter() - dns_started, failed=not bool(ip))
    if not ip:
        return None

    proto = cfg.get("proto", "").lower()
    if proto in UDP_PROTOS:
        return _enrich_alive_result(cfg, ip, 9999, precheck="udp_unconfirmed")

    tcp_started = time.perf_counter()
    try:
        await _async_tcp_connect(ip, port, timeout)
    except (asyncio.TimeoutError, socket.timeout, OSError, OverflowError, ValueError):
        if metrics is not None:
            metrics.observe('tcp_connect', time.perf_counter() - tcp_started, failed=True)
        return None
    if metrics is not None:
        metrics.observe('tcp_connect', time.perf_counter() - tcp_started)
    ping_ms = max(1, int((time.perf_counter() - tcp_started) * 1000))
    return _enrich_alive_result(cfg, ip, ping_ms)


def _cap_concurrency(requested: int) -> int:
    """Keep the async precheck below the process file-descriptor limit."""
    requested = max(1, int(requested))
    try:
        import resource
        soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft and soft > 0:
            return max(16, min(requested, int(soft) - 64))
    except Exception:
        pass
    return requested


def _run_async_precheck(configs, concurrency, timeout, metrics):
    total = len(configs)
    alive_nodes = []
    checked = 0
    tcp_count = 0
    udp_count = 0
    last_report = time.perf_counter()
    dns_cache = {}
    dns_inflight = {}

    async def runner():
        nonlocal checked, tcp_count, udp_count, last_report
        loop = asyncio.get_running_loop()
        dns_threads = max(16, min(256, concurrency))
        executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=dns_threads, thread_name_prefix="bunker-dns"
        )
        try:
            iterator = iter(configs)

            async def worker():
                nonlocal checked, tcp_count, udp_count, last_report
                while True:
                    try:
                        cfg = next(iterator)
                    except StopIteration:
                        return
                    try:
                        res = await _async_check_single_node(
                            cfg, timeout, metrics, loop, executor, dns_cache, dns_inflight
                        )
                    except Exception:
                        res = None
                    checked += 1
                    if res:
                        alive_nodes.append(res)
                        if res.get("precheck") == "udp_unconfirmed":
                            udp_count += 1
                        else:
                            tcp_count += 1
                    now = time.perf_counter()
                    if total and (checked == total or checked % 200 == 0 or now - last_report >= 2.0):
                        logging.info(
                            f"Precheck progress: checked {checked} / {total} "
                            f"(alive {tcp_count + udp_count}, tcp {tcp_count}, udp {udp_count})"
                        )
                        last_report = now

            await asyncio.gather(*(worker() for _ in range(concurrency)))
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    asyncio.run(runner())
    return alive_nodes


def check_all_nodes(configs: list[dict], max_workers: int = 120, timeout: float = 2.0, metrics=None, concurrency: int | None = None) -> list[dict]:
    total = len(configs)
    concurrency = _cap_concurrency(concurrency if concurrency is not None else max_workers)
    concurrency = max(1, min(concurrency, max(1, total)))
    logging.info(
        f"Starting health & ping check for {total} nodes "
        f"(workers={concurrency}, timeout={timeout}s)..."
    )
    alive_nodes = []
    if configs:
        alive_nodes = _run_async_precheck(configs, concurrency, timeout, metrics)

    udp_candidates = sum(1 for n in alive_nodes if n.get("precheck") == "udp_unconfirmed")
    tcp_confirmed = len(alive_nodes) - udp_candidates
    wl_count = sum(1 for n in alive_nodes if n.get("is_wl_hosting"))
    logging.info(
        f"Precheck completed: {tcp_confirmed} TCP endpoints reachable; "
        f"{udp_candidates} UDP candidates queued for deep verification "
        f"(not counted as alive); Russian WL Hostings: {wl_count}."
    )
    return alive_nodes
