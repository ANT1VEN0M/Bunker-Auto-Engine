import socket
import time
import logging
import concurrent.futures
from .geo import resolve_host_to_ip, get_country_code, get_asn_info, is_russian_wl_hosting
from .socket_utils import tcp_connect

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
        if proto in ("hy2", "hysteria2", "tuic", "wireguard"):
            # UDP has no handshake: connect()/send() cannot confirm that a
            # remote VPN service is listening. Keep it as a deep-check
            # candidate, but never report this as a successful ping.
            result = dict(cfg)
            result["ip"] = ip
            result["ping_ms"] = 9999
            result["precheck"] = "udp_unconfirmed"
            country = get_country_code(ip)
            asn, org = get_asn_info(ip)
            is_wl, wl_name = is_russian_wl_hosting(ip, asn=asn)
            result["country"] = country
            result["asn"] = asn
            result["org"] = org
            result["is_wl_hosting"] = is_wl
            result["wl_hosting"] = wl_name
            return result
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
        
        country = get_country_code(ip)
        asn, org = get_asn_info(ip)
        is_wl, wl_name = is_russian_wl_hosting(ip, asn=asn)
        
        result = dict(cfg)
        result["ip"] = ip
        result["ping_ms"] = ping_ms
        result["country"] = country
        result["asn"] = asn
        result["org"] = org
        result["is_wl_hosting"] = is_wl
        result["wl_hosting"] = wl_name
        return result
    except (socket.timeout, socket.error, OSError, OverflowError, ValueError):
        return None

def check_all_nodes(configs: list[dict], max_workers: int = 120, timeout: float = 2.0, metrics=None) -> list[dict]:
    total = len(configs)
    logging.info(f"Starting health & ping check for {total} nodes (workers={max_workers}, timeout={timeout}s)...")
    alive_nodes = []
    checked = 0
    tcp_count = 0
    udp_count = 0
    last_report = time.perf_counter()
    
    max_pending = max(1, max_workers * 2)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        pending = {}
        iterator = iter(configs)

        def fill_window():
            while len(pending) < max_pending:
                try:
                    cfg = next(iterator)
                except StopIteration:
                    return
                future = executor.submit(check_single_node, cfg, timeout, metrics)
                pending[future] = cfg

        fill_window()
        while pending:
            done, _ = concurrent.futures.wait(
                pending, return_when=concurrent.futures.FIRST_COMPLETED
            )
            for future in done:
                pending.pop(future, None)
                checked += 1
                try:
                    res = future.result()
                    if res:
                        alive_nodes.append(res)
                        if res.get("precheck") == "udp_unconfirmed":
                            udp_count += 1
                        else:
                            tcp_count += 1
                except Exception:
                    pass
                now = time.perf_counter()
                if total and (checked == total or checked % 200 == 0 or now - last_report >= 2.0):
                    logging.info(
                        f"Precheck progress: checked {checked} / {total} "
                        f"(alive {tcp_count + udp_count}, tcp {tcp_count}, udp {udp_count})"
                    )
                    last_report = now
                fill_window()
    
    udp_candidates = sum(1 for n in alive_nodes if n.get("precheck") == "udp_unconfirmed")
    tcp_confirmed = len(alive_nodes) - udp_candidates
    wl_count = sum(1 for n in alive_nodes if n.get("is_wl_hosting"))
    logging.info(
        f"Precheck completed: {tcp_confirmed} TCP endpoints reachable; "
        f"{udp_candidates} UDP candidates queued for deep verification "
        f"(not counted as alive); Russian WL Hostings: {wl_count}."
    )
    return alive_nodes
