import os
import json
import base64
import ipaddress
import re
import socket
import time
import tempfile
import logging
import threading
import urllib.request
import subprocess
import concurrent.futures
from functools import lru_cache
from urllib.parse import parse_qs, unquote
from .cores import XRAY_BIN, SINGBOX_BIN, binary_works, ensure_xray, ensure_singbox
from .fetch_utils import _is_public_ip
from .geo import get_country_code
from .xray_batch_utils import retain_valid_xray_groups
from .probe_utils import is_http_204, wait_for_local_listeners

_PROBE_URLS = (
    "http://connect.rom.miui.com/generate_204",
    "http://connectivitycheck.gstatic.com/generate_204",
)

_PORT_LOCK = threading.Lock()
_PORT_SLOTS = {"xray": 0, "singbox": 0}


def _allocate_base_port(core: str, batch_size: int, default_base: int) -> int:
    """Give every concurrently running core process a non-overlapping port range."""
    stride = max(int(batch_size) + 10, 50)
    max_slots = max(1, (62000 - default_base) // stride)
    with _PORT_LOCK:
        slot = _PORT_SLOTS[core] % max_slots
        _PORT_SLOTS[core] += 1
    return default_base + slot * stride


def _tail_text(text: str, limit: int = 300) -> str:
    return " ".join((text or "").split())[-limit:]


def _looks_like_exec_failure(detail: str) -> bool:
    low = (detail or "").lower()
    return any(
        marker in low
        for marker in (
            "exec format error",
            "no such file or directory",
            "permission denied",
            "cannot execute",
            "executable file not found",
        )
    )


def _start_core_process(cmd: list[str], prefix: str):
    """Start a core with stderr captured to a temp file for failure diagnostics."""
    fd, log_path = tempfile.mkstemp(prefix=prefix, suffix=".log")
    os.close(fd)
    try:
        with open(log_path, "wb") as log_file:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=log_file)
    except BaseException:
        try:
            os.remove(log_path)
        except OSError:
            pass
        raise
    return proc, log_path


def _read_log_tail(log_path: str) -> str:
    try:
        with open(log_path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - 4096))
            data = handle.read().decode("utf-8", errors="replace")
        return _tail_text(data)
    except OSError:
        return ""


def _remove_quietly(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def _stop_process(proc) -> None:
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


def _run_core_check(cmd: list[str], timeout: float = 15.0) -> tuple[int, str]:
    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
        detail = _tail_text(result.stderr or result.stdout)
        return result.returncode, detail
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)


_BLOCKED_OUTBOUND_SUFFIXES = (".local", ".localhost", ".internal", ".home.arpa")


@lru_cache(maxsize=2048)
def _is_safe_outbound_host(host: str) -> bool:
    """Reject loopback/private/link-local node hosts before handing them to cores.

    Scraped configurations are untrusted input: a node pointing at 127.0.0.1,
    a LAN address or the cloud metadata endpoint would turn the local Xray /
    sing-box listener into an SSRF pivot.
    """
    if not isinstance(host, str):
        return False
    value = host.strip().strip("[]").rstrip(".").lower()
    if not value or any(ch.isspace() for ch in value):
        return False
    if "/" in value or "@" in value or ":" in value and value.count(":") == 1:
        return False
    if value in {"localhost", "localhost.localdomain"} or value.endswith(_BLOCKED_OUTBOUND_SUFFIXES):
        return False
    try:
        ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        pass
    else:
        return _is_public_ip(value)
    try:
        infos = socket.getaddrinfo(value, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    addresses = []
    for info in infos:
        try:
            addresses.append(info[4][0])
        except (IndexError, TypeError):
            return False
    return bool(addresses) and all(_is_public_ip(address) for address in addresses)


def _probe_timeout() -> float:
    try:
        return max(0.3, float(os.environ.get("BUNKER_PROBE_TIMEOUT", "1.5") or 1.5))
    except ValueError:
        return 1.5


def _probe_local_proxy(port_and_cfg: tuple[int, dict], timeout: float | None = None) -> dict | None:
    local_port, c = port_and_cfg
    if timeout is None:
        timeout = _probe_timeout()
    proxy_handler = urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{local_port}"})
    opener = urllib.request.build_opener(proxy_handler)
    attempts = [(url, timeout) for url in _PROBE_URLS]
    # A transient slow response must not permanently evict a previously
    # published critical candidate. Retry through the same core, never TCP-only.
    if c.get("previous_critical_candidate"):
        attempts.extend((url, max(timeout, 4.5)) for url in _PROBE_URLS)
    for test_url, attempt_timeout in attempts:
        try:
            t0 = time.perf_counter()
            req = urllib.request.Request(test_url, headers={"User-Agent": "curl/7.88.1"})
            if is_http_204(opener, req, timeout=attempt_timeout):
                real_ping = max(1, int((time.perf_counter() - t0) * 1000))
                verified = dict(c)
                verified["ping_ms"] = real_ping
                verified["deep_verified"] = True
                return verified
        except Exception:
            continue
    return None

def uri_to_outbound(uri: str, tag: str) -> dict | None:
    uri = uri.strip()
    try:
        if uri.startswith("vless://"):
            match = re.match(r"^vless://([^@]+)@([^:/?#]+):(\d+)(.*)$", uri)
            if not match:
                return None
            uuid, host, port_str, rest = match.groups()
            port = int(port_str)
            if not (1 <= port <= 65535):
                return None
            if not _is_safe_outbound_host(host):
                return None

            query_str = rest.split("#", 1)[0]
            if query_str.startswith("?"):
                query_str = query_str[1:]
            q = parse_qs(query_str)

            flow = q.get("flow", [""])[0]
            sec = q.get("security", ["none"])[0]
            net = q.get("type", ["tcp"])[0]
            sni = q.get("sni", [""])[0]
            fp = q.get("fp", ["chrome"])[0]
            pbk = q.get("pbk", [""])[0]
            sid = q.get("sid", [""])[0]
            path = q.get("path", ["/"])[0]
            host_header = q.get("host", [""])[0]
            service_name = q.get("serviceName", [""])[0]

            if sec == "reality":
                # Xray REALITY only supports tcp/raw, h2, grpc, xhttp
                if net not in ["tcp", "raw", "grpc", "h2", "xhttp"]:
                    return None
                if not pbk or not sni:
                    return None

            if flow == "xtls-rprx-vision" and net not in ["tcp", "raw"]:
                flow = ""

            stream = {"network": net, "security": sec}
            if sec == "reality":
                stream["realitySettings"] = {
                    "serverName": sni,
                    "fingerprint": fp,
                    "show": False,
                    "publicKey": pbk,
                    "shortId": sid,
                    "spiderX": ""
                }
            if net == "grpc":
                stream["grpcSettings"] = {
                    "serviceName": service_name,
                    "multiMode": False
                }
            elif net in ["xhttp", "splithttp"]:
                stream["xhttpSettings"] = {
                    "path": path,
                    "mode": q.get("mode", ["auto"])[0] or "auto",
                    "headers": {"Host": host_header or sni or host}
                }
            elif net == "ws":
                stream["wsSettings"] = {
                    "path": path,
                    "headers": {"Host": host_header or sni or host}
                }

            if sec == "tls":
                stream["tlsSettings"] = {
                    "serverName": sni or host,
                    "allowInsecure": True
                }

            return {
                "tag": tag,
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": host,
                        "port": port,
                        "users": [{
                            "id": uuid,
                            "encryption": "none",
                            "flow": flow
                        }]
                    }]
                },
                "streamSettings": stream
            }

        elif uri.startswith("vmess://"):
            b64_part = uri[8:]
            pad = len(b64_part) % 4
            if pad:
                b64_part += "=" * (4 - pad)
            data = json.loads(base64.b64decode(b64_part).decode("utf-8", errors="ignore"))
            net = data.get("net", "tcp")
            sec = data.get("tls", "none")
            port = int(data.get("port", 0))
            if not (1 <= port <= 65535):
                return None
            vmess_host = data.get("add")
            if not isinstance(vmess_host, str) or not _is_safe_outbound_host(vmess_host):
                return None

            stream = {"network": net, "security": "tls" if sec == "tls" else "none"}
            if sec == "tls":
                stream["tlsSettings"] = {
                    "serverName": data.get("sni") or data.get("host") or data.get("add"),
                    "allowInsecure": True
                }
            if net == "ws":
                stream["wsSettings"] = {
                    "path": data.get("path", "/"),
                    "headers": {"Host": data.get("host", "")}
                }

            return {
                "tag": tag,
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": data.get("add"),
                        "port": port,
                        "users": [{
                            "id": data.get("id"),
                            "alterId": int(data.get("aid", 0)),
                            "security": "auto"
                        }]
                    }]
                },
                "streamSettings": stream
            }

        elif uri.startswith("trojan://"):
            match = re.match(r"^trojan://([^@]+)@([^:/?#]+):(\d+)(.*)$", uri)
            if not match:
                return None
            password, host, port_str, rest = match.groups()
            port = int(port_str)
            if not (1 <= port <= 65535):
                return None
            if not _is_safe_outbound_host(host):
                return None

            query_str = rest.split("#", 1)[0]
            if query_str.startswith("?"):
                query_str = query_str[1:]
            q = parse_qs(query_str)
            sni = q.get("sni", [""])[0]
            net = q.get("type", ["tcp"])[0]
            path = q.get("path", ["/"])[0]
            host_header = q.get("host", [""])[0]

            stream = {
                "network": net,
                "security": "tls",
                "tlsSettings": {
                    "serverName": sni or host,
                    "allowInsecure": True
                }
            }
            if net == "ws":
                stream["wsSettings"] = {
                    "path": path,
                    "headers": {"Host": host_header or sni or host}
                }
            elif net == "grpc":
                stream["grpcSettings"] = {
                    "serviceName": q.get("serviceName", [""])[0],
                    "multiMode": False
                }

            return {
                "tag": tag,
                "protocol": "trojan",
                "settings": {
                    "servers": [{
                        "address": host,
                        "port": port,
                        "password": password
                    }]
                },
                "streamSettings": stream
            }

        elif uri.startswith("hy2://") or uri.startswith("hysteria2://"):
            # Official Xray-core does not support Hysteria 2 outbounds
            return None

        elif uri.startswith("ss://"):
            main = uri[5:].split("#")[0]
            if "@" in main:
                auth, hostport = main.split("@", 1)
                pad = len(auth) % 4
                if pad:
                    auth += "=" * (4 - pad)
                method, password = base64.b64decode(auth).decode("utf-8", errors="ignore").split(":", 1)
            else:
                pad = len(main) % 4
                if pad:
                    main += "=" * (4 - pad)
                dec = base64.b64decode(main).decode("utf-8", errors="ignore")
                auth, hostport = dec.split("@", 1)
                method, password = auth.split(":", 1)
            parts = hostport.split(":")
            host = parts[0].strip("[]")
            port = int(parts[1])
            if not (1 <= port <= 65535):
                return None
            if not _is_safe_outbound_host(host):
                return None

            return {
                "tag": tag,
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [{
                        "address": host,
                        "port": port,
                        "method": method,
                        "password": password
                    }]
                }
            }
    except Exception:
        pass
    return None

def _build_xray_batch_config(items: list[tuple[int, dict]]) -> dict | None:
    inbounds = []
    outbounds = []
    rules = []
    for index, (port, cfg) in enumerate(items):
        tag = f"out_{index}"
        in_tag = f"in_{index}"
        outbound = uri_to_outbound(cfg["raw"], tag)
        if not outbound:
            continue
        inbounds.append({
            "tag": in_tag,
            "port": port,
            "protocol": "http",
            "settings": {}
        })
        outbounds.append(outbound)
        rules.append({
            "inboundTag": [in_tag],
            "outboundTag": tag
        })
    if not outbounds:
        return None
    return {
        "log": {"loglevel": "none"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules}
    }


def _validate_xray_items(items: list[tuple[int, dict]], config_path: str) -> bool:
    config = _build_xray_batch_config(items)
    if config is None:
        return False
    with open(config_path, "w") as config_file:
        json.dump(config, config_file)
    returncode, _ = _run_core_check([XRAY_BIN, "run", "-test", "-c", config_path])
    return returncode == 0


def test_xray_batch(batch: list[dict], base_port: int | None = None) -> list[dict]:
    if base_port is None:
        base_port = _allocate_base_port("xray", len(batch), 11000)
    inbounds = []
    outbounds = []
    rules = []
    valid_items = []

    for i, cfg in enumerate(batch):
        tag = f"out_{i}"
        in_tag = f"in_{i}"
        port = base_port + i
        outbound = uri_to_outbound(cfg["raw"], tag)
        if not outbound:
            continue
        
        inbounds.append({
            "tag": in_tag,
            "port": port,
            "protocol": "http",
            "settings": {}
        })
        outbounds.append(outbound)
        rules.append({
            "inboundTag": [in_tag],
            "outboundTag": tag
        })
        valid_items.append((port, cfg))

    if not outbounds:
        return []

    config = {
        "log": {"loglevel": "none"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules}
    }

    config_path = os.path.join(tempfile.gettempdir(), f"xray_batch_{base_port}.json")
    with open(config_path, "w") as f:
        json.dump(config, f)

    # Validate the full batch first. If one item breaks it, retry small groups
    # and isolate only entries in failing groups instead of spawning one Xray
    # validation process for every node in the original batch.
    test_rc, test_detail = _run_core_check(
        [XRAY_BIN, "run", "-test", "-c", config_path]
    )
    if test_rc != 0:
        if _looks_like_exec_failure(test_detail):
            logging.error("Xray-core cannot start (%s); skipping batch.", test_detail or "exec error")
            _remove_quietly(config_path)
            return []
        logging.warning(
            "Xray batch validation failed (%s); isolating invalid nodes in groups of 8.",
            test_detail or f"exit code {test_rc}",
        )
        safe_valid_items = retain_valid_xray_groups(
            valid_items,
            lambda group: _validate_xray_items(group, config_path),
            group_size=8,
        )
        if not safe_valid_items:
            _remove_quietly(config_path)
            return []

        config = _build_xray_batch_config(safe_valid_items)
        if config is None:
            _remove_quietly(config_path)
            return []
        with open(config_path, "w") as f:
            json.dump(config, f)
        valid_items = safe_valid_items

    try:
        proc, log_path = _start_core_process(
            [XRAY_BIN, "run", "-c", config_path], "bunker-xray-"
        )
    except OSError as exc:
        logging.error("Failed to launch Xray-core: %s", exc)
        _remove_quietly(config_path)
        return []
    verified_nodes = []
    if not wait_for_local_listeners(
        [port for port, _ in valid_items], proc, timeout=2.0
    ):
        exit_code = proc.poll()
        _stop_process(proc)
        detail = _read_log_tail(log_path)
        _remove_quietly(log_path)
        _remove_quietly(config_path)
        logging.warning(
            "Xray batch listeners did not become ready (exit=%s%s); skipping this batch.",
            exit_code,
            f", stderr: {detail}" if detail else "",
        )
        return []

    try:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(40, len(valid_items))
        ) as executor:
            results = executor.map(_probe_local_proxy, valid_items)
            for r in results:
                if r:
                    verified_nodes.append(r)
    finally:
        _stop_process(proc)
        _remove_quietly(log_path)
        _remove_quietly(config_path)

    return verified_nodes

def _build_singbox_batch_config(items: list[tuple[int, dict]]) -> tuple[dict | None, list[tuple[int, dict]]]:
    inbounds = []
    outbounds = []
    rules = []
    valid_items = []

    for idx, (local_port, cfg) in enumerate(items):
        raw = cfg.get("raw", "")
        m = re.match(r"^(?:hy2|hysteria2)://([^@]+)@(\[[^\]]+\]|[^:/?#]+):(\d+)(.*)$", raw)
        if not m:
            continue
        pwd, host, port_str, rest = m.groups()
        host = host.strip("[]")
        port = int(port_str)
        if not (1 <= port <= 65535):
            continue
        if not _is_safe_outbound_host(host):
            continue

        q_str = rest.split("#", 1)[0].lstrip("?")
        q = parse_qs(q_str)
        sni = (q.get("sni") or q.get("peer") or [""])[0]
        obfs = (q.get("obfs") or [""])[0].strip().lower()
        obfs_pwd = (
            q.get("obfs-password")
            or q.get("obfspassword")
            or q.get("obfs-param")
            or [""]
        )[0]
        if obfs and (obfs != "salamander" or not obfs_pwd):
            # Unsupported/partial obfuscation would make sing-box reject the whole batch.
            continue

        in_tag = f"in_sb_{idx}"
        out_tag = f"out_sb_{idx}"

        inbounds.append({
            "type": "http",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": local_port
        })
        outbound = {
            "type": "hysteria2",
            "tag": out_tag,
            "server": host,
            "server_port": port,
            "password": unquote(pwd),
            "tls": {
                "enabled": True,
                "server_name": sni or host,
                "insecure": True
            }
        }
        if obfs == "salamander" and obfs_pwd:
            outbound["obfs"] = {"type": "salamander", "password": obfs_pwd}
        outbounds.append(outbound)
        rules.append({"inbound": in_tag, "outbound": out_tag})
        valid_items.append((local_port, cfg))

    if not outbounds:
        return None, []
    sb_cfg = {
        "log": {"level": "panic"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules}
    }
    return sb_cfg, valid_items


def _validate_singbox_items(items: list[tuple[int, dict]], config_path: str) -> bool:
    sb_cfg, _ = _build_singbox_batch_config(items)
    if sb_cfg is None:
        return False
    with open(config_path, "w") as f:
        json.dump(sb_cfg, f)
    returncode, _ = _run_core_check([SINGBOX_BIN, "check", "-c", config_path])
    return returncode == 0


def test_singbox_batch(batch: list[dict], base_port: int | None = None) -> list[dict]:
    if not ensure_singbox():
        logging.error("sing-box is unavailable; skipping Hysteria 2 deep verification (UDP reachability is not proof of a working proxy).")
        return []
    if base_port is None:
        base_port = _allocate_base_port("singbox", len(batch), 12000)

    initial_items = [(base_port + i, cfg) for i, cfg in enumerate(batch)]
    sb_cfg, valid_items = _build_singbox_batch_config(initial_items)
    if not valid_items or sb_cfg is None:
        return []

    config_path = os.path.join(tempfile.gettempdir(), f"sb_batch_{base_port}.json")
    with open(config_path, "w") as f:
        json.dump(sb_cfg, f)

    check_rc, check_detail = _run_core_check([SINGBOX_BIN, "check", "-c", config_path])
    if check_rc != 0:
        if _looks_like_exec_failure(check_detail):
            logging.error(
                "sing-box cannot start (%s); skipping Hysteria 2 batch.",
                check_detail or "exec error",
            )
            _remove_quietly(config_path)
            return []
        logging.warning(
            "sing-box batch validation failed (%s); isolating invalid nodes in groups of 8.",
            check_detail or f"exit code {check_rc}",
        )
        safe_items = retain_valid_xray_groups(
            valid_items,
            lambda group: _validate_singbox_items(group, config_path),
            group_size=8,
        )
        if not safe_items:
            _remove_quietly(config_path)
            return []
        sb_cfg, valid_items = _build_singbox_batch_config(safe_items)
        if not valid_items or sb_cfg is None:
            _remove_quietly(config_path)
            return []
        with open(config_path, "w") as f:
            json.dump(sb_cfg, f)

    try:
        proc, log_path = _start_core_process(
            [SINGBOX_BIN, "run", "-c", config_path], "bunker-singbox-"
        )
    except OSError as exc:
        logging.error("Failed to launch sing-box: %s", exc)
        _remove_quietly(config_path)
        return []

    verified_nodes = []
    if not wait_for_local_listeners(
        [port for port, _ in valid_items], proc, timeout=4.0
    ):
        exit_code = proc.poll()
        _stop_process(proc)
        detail = _read_log_tail(log_path)
        _remove_quietly(log_path)
        _remove_quietly(config_path)
        logging.warning(
            "sing-box batch listeners did not become ready (exit=%s%s); skipping this batch.",
            exit_code,
            f", stderr: {detail}" if detail else "",
        )
        return []

    try:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(40, len(valid_items))
        ) as executor:
            results = executor.map(_probe_local_proxy, valid_items)
            for r in results:
                if r:
                    verified_nodes.append(r)
    finally:
        _stop_process(proc)
        _remove_quietly(log_path)
        _remove_quietly(config_path)

    return verified_nodes


def _deep_concurrency(total_batches: int) -> int:
    try:
        requested = int(os.environ.get("BUNKER_DEEP_CONCURRENCY", "4") or 4)
    except ValueError:
        requested = 4
    return max(1, min(requested, max(1, total_batches)))


def deep_check_nodes(candidate_nodes: list[dict], batch_size: int = 40, max_verified: int = 350) -> list[dict]:
    from .deep_order import fair_xray_order
    candidate_nodes = [
        n for n in candidate_nodes
        if str(n.get("proto", "")).lower() not in ("ss", "shadowsocks")
    ]
    hy2_candidates = [n for n in candidate_nodes if n.get("proto") in ("hy2", "hysteria2")]
    other_candidates = [n for n in candidate_nodes if n.get("proto") not in ("hy2", "hysteria2")]
    other_candidates = fair_xray_order(other_candidates)

    # Avoid downloading or initializing a core when this run has no candidates for it.
    xray_ready = ensure_xray() if other_candidates else False
    singbox_ready = ensure_singbox() if hy2_candidates else False

    logging.info(f"Starting DEEP verification on {len(candidate_nodes)} nodes (Hy2: {len(hy2_candidates)}, Other: {len(other_candidates)})...")
    verified = []
    
    # 1. Check Hysteria 2 with sing-box
    if hy2_candidates and singbox_ready:
        logging.info(f"Testing {len(hy2_candidates)} Hysteria 2 nodes with sing-box...")
        try:
            max_hy2_verified = int(os.environ.get("BUNKER_MAX_HY2_VERIFIED", "0") or 0)
        except ValueError:
            max_hy2_verified = 0
        batches = [
            hy2_candidates[i : i + batch_size]
            for i in range(0, len(hy2_candidates), batch_size)
        ]
        concurrency = _deep_concurrency(len(batches))
        processed = 0
        stop = False
        if concurrency <= 1:
            for batch in batches:
                base_port = _allocate_base_port("singbox", len(batch), 12000)
                v = test_singbox_batch(batch, base_port=base_port)
                verified.extend(v)
                hy2_verified = len([n for n in verified if n.get("proto") in ("hy2", "hysteria2")])
                processed += len(batch)
                logging.info(
                    f"Hy2 check progress: checked {min(processed, len(hy2_candidates))} / {len(hy2_candidates)}, active {hy2_verified}"
                )
                if max_hy2_verified > 0 and hy2_verified >= max_hy2_verified:
                    break
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
                pending = {}
                iterator = iter(batches)

                def submit_next_hy2() -> bool:
                    if stop:
                        return False
                    try:
                        batch = next(iterator)
                    except StopIteration:
                        return False
                    base_port = _allocate_base_port("singbox", len(batch), 12000)
                    future = executor.submit(test_singbox_batch, batch, base_port)
                    pending[future] = len(batch)
                    return True

                for _ in range(concurrency):
                    if not submit_next_hy2():
                        break
                while pending:
                    done, _ = concurrent.futures.wait(
                        pending, return_when=concurrent.futures.FIRST_COMPLETED
                    )
                    for future in done:
                        size = pending.pop(future)
                        processed += size
                        try:
                            v = future.result()
                        except Exception as exc:
                            logging.warning("sing-box batch failed with an internal error: %s", exc)
                            v = []
                        verified.extend(v)
                        hy2_verified = len([n for n in verified if n.get("proto") in ("hy2", "hysteria2")])
                        logging.info(
                            f"Hy2 check progress: checked {min(processed, len(hy2_candidates))} / {len(hy2_candidates)}, active {hy2_verified}"
                        )
                        if max_hy2_verified > 0 and hy2_verified >= max_hy2_verified:
                            stop = True
                    if stop:
                        for future in list(pending):
                            future.cancel()
                        break
                    while len(pending) < concurrency and submit_next_hy2():
                        pass
        hy2_total = len([n for n in verified if n.get("proto") in ("hy2", "hysteria2")])
        logging.info(f"Hysteria 2 verification complete: {hy2_total} active nodes!")
    elif hy2_candidates:
        logging.warning("sing-box unavailable; Hysteria 2 nodes are skipped rather than marked alive by UDP probes.")

    # 2. Check VLESS / Trojan / VMess / SS with Xray
    if other_candidates and xray_ready:
        logging.info(f"Testing {len(other_candidates)} VLESS/Trojan/VMess nodes with Xray-core...")
        batches = [
            other_candidates[i : i + batch_size]
            for i in range(0, len(other_candidates), batch_size)
        ]
        concurrency = _deep_concurrency(len(batches))
        processed = 0
        stop = False
        if concurrency <= 1:
            for batch in batches:
                if len(verified) >= max_verified:
                    logging.info(f"Reached target of {max_verified} deeply verified working nodes.")
                    break
                base_port = _allocate_base_port("xray", len(batch), 11000)
                v = test_xray_batch(batch, base_port=base_port)
                verified.extend(v)
                processed += len(batch)
                logging.info(f"Deep check progress: verified {len(verified)} working nodes so far (checked {min(processed, len(other_candidates))} / {len(other_candidates)})...")
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
                pending = {}
                iterator = iter(batches)

                def submit_next_xray() -> bool:
                    if stop or len(verified) >= max_verified:
                        return False
                    try:
                        batch = next(iterator)
                    except StopIteration:
                        return False
                    base_port = _allocate_base_port("xray", len(batch), 11000)
                    future = executor.submit(test_xray_batch, batch, base_port)
                    pending[future] = len(batch)
                    return True

                for _ in range(concurrency):
                    if not submit_next_xray():
                        break
                while pending:
                    done, _ = concurrent.futures.wait(
                        pending, return_when=concurrent.futures.FIRST_COMPLETED
                    )
                    for future in done:
                        size = pending.pop(future)
                        processed += size
                        try:
                            v = future.result()
                        except Exception as exc:
                            logging.warning("Xray batch failed with an internal error: %s", exc)
                            v = []
                        verified.extend(v)
                        logging.info(f"Deep check progress: verified {len(verified)} working nodes so far (checked {min(processed, len(other_candidates))} / {len(other_candidates)})...")
                        if len(verified) >= max_verified:
                            stop = True
                    if stop:
                        for future in list(pending):
                            future.cancel()
                        break
                    while len(pending) < concurrency and submit_next_xray():
                        pass
            if len(verified) >= max_verified:
                logging.info(f"Reached target of {max_verified} deeply verified working nodes.")
    elif other_candidates:
        logging.warning("Xray-core unavailable; non-Hysteria nodes are skipped rather than published unverified.")

    logging.info(f"DEEP VERIFICATION COMPLETE: {len(verified)} nodes passed the configured HTTP 204 proxy test.")
    return verified
