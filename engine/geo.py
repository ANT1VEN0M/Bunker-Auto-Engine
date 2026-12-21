import os
import socket
import logging
import tempfile
import urllib.request
import threading
import maxminddb

socket.setdefaulttimeout(1.5)

COUNTRY_MMDB_URL = "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country.mmdb"
COUNTRY_MMDB_PATH = os.path.join(os.path.dirname(__file__), "Country.mmdb")

ASN_MMDB_URL = "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/GeoLite2-ASN.mmdb"
ASN_MMDB_PATH = os.path.join(os.path.dirname(__file__), "GeoLite2-ASN.mmdb")

WL_HOSTINGS_FILE = os.path.join(os.path.dirname(__file__), "wl_hostings.txt")
WL_HOSTINGS_URL = "https://raw.githubusercontent.com/RKPchannel/RKP_bypass_configs/refs/heads/main/wl_hostings.txt"

_country_reader = None
_asn_reader = None
_dns_cache = {}
_dns_inflight = {}
_wl_hostings_cache = None
_lock = threading.Lock()

MMDB_MAX_BYTES = 128 * 1024 * 1024
WL_HOSTINGS_MAX_BYTES = 5 * 1024 * 1024


def _download_atomic(url: str, dest: str, max_bytes: int, timeout: int = 30) -> bool:
    """Download *url* into *dest* atomically with a strict size limit."""
    if not url.startswith("https://"):
        return False
    directory = os.path.dirname(os.path.abspath(dest)) or "."
    os.makedirs(directory, exist_ok=True)
    tmp_path = None
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "Bunker-Auto-Engine/1.0"})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            fd, tmp_path = tempfile.mkstemp(prefix=".download-", dir=directory)
            total = 0
            with os.fdopen(fd, "wb") as handle:
                while True:
                    chunk = response.read(64 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(f"download exceeds {max_bytes} bytes")
                    handle.write(chunk)
            if total == 0:
                raise ValueError("empty download")
        os.replace(tmp_path, dest)
        tmp_path = None
        return True
    except Exception as exc:
        logging.warning("Failed to download %s: %s", url, exc)
        return False
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _open_mmdb(path: str):
    try:
        return maxminddb.open_database(path)
    except Exception as exc:
        logging.warning("Could not open MMDB database %s: %s", os.path.basename(path), exc)
        try:
            os.remove(path)
        except OSError:
            pass
        return None


def init_geo():
    global _country_reader, _asn_reader
    if _country_reader is not None and _asn_reader is not None:
        return _country_reader, _asn_reader
    with _lock:
        if _country_reader is None:
            if not os.path.exists(COUNTRY_MMDB_PATH):
                logging.info("Downloading Country.mmdb for fast offline IP geolocation...")
                if _download_atomic(COUNTRY_MMDB_URL, COUNTRY_MMDB_PATH, MMDB_MAX_BYTES):
                    logging.info("Country.mmdb downloaded successfully.")
            if os.path.exists(COUNTRY_MMDB_PATH):
                _country_reader = _open_mmdb(COUNTRY_MMDB_PATH)

        if _asn_reader is None:
            if not os.path.exists(ASN_MMDB_PATH):
                logging.info("Downloading GeoLite2-ASN.mmdb for fast offline ASN resolution...")
                if _download_atomic(ASN_MMDB_URL, ASN_MMDB_PATH, MMDB_MAX_BYTES):
                    logging.info("GeoLite2-ASN.mmdb downloaded successfully.")
            if os.path.exists(ASN_MMDB_PATH):
                _asn_reader = _open_mmdb(ASN_MMDB_PATH)

        return _country_reader, _asn_reader

def get_wl_hostings() -> dict[int, str]:
    global _wl_hostings_cache
    if _wl_hostings_cache is not None:
        return _wl_hostings_cache
    with _lock:
        if _wl_hostings_cache is not None:
            return _wl_hostings_cache
        
        hostings = {}
        if not os.path.exists(WL_HOSTINGS_FILE):
            logging.info("Fetching wl_hostings.txt from remote...")
            _download_atomic(WL_HOSTINGS_URL, WL_HOSTINGS_FILE, WL_HOSTINGS_MAX_BYTES)

        if os.path.exists(WL_HOSTINGS_FILE):
            try:
                with open(WL_HOSTINGS_FILE, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        parts = line.split("\t") if "\t" in line else line.split()
                        if parts and parts[0].isdigit():
                            asn = int(parts[0])
                            name = " ".join(parts[1:]) if len(parts) > 1 else f"AS{asn}"
                            hostings[asn] = name
            except Exception as e:
                logging.warning(f"Error reading wl_hostings.txt: {e}")

        _wl_hostings_cache = hostings
        return _wl_hostings_cache

def resolve_host_to_ip(host: str) -> str | None:
    host = host.strip("[]").strip()
    if not host:
        return None

    # Numeric IPs are already resolved: avoid taking the global DNS lock.
    try:
        socket.inet_aton(host)
        return host
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, host)
        return host
    except (OSError, AttributeError):
        pass

    # Collapse simultaneous lookups for the same hostname into one DNS request.
    # This matters when many subscription entries share a CDN or server domain.
    with _lock:
        if host in _dns_cache:
            return _dns_cache[host]
        pending = _dns_inflight.get(host)
        if pending is None:
            pending = threading.Event()
            _dns_inflight[host] = pending
            is_resolver = True
        else:
            is_resolver = False

    if not is_resolver:
        pending.wait()
        with _lock:
            return _dns_cache.get(host)

    resolved = None
    try:
        try:
            resolved = socket.gethostbyname(host)
        except Exception:
            resolved = None
    finally:
        with _lock:
            _dns_cache[host] = resolved
            _dns_inflight.pop(host, None)
            pending.set()

    return resolved

def get_country_code(ip_or_host: str) -> str:
    ip = resolve_host_to_ip(ip_or_host)
    if not ip:
        return "UN"
    
    try:
        init_geo()
        if _country_reader:
            res = _country_reader.get(ip)
            if res:
                iso = res.get("country", {}).get("iso_code")
                if iso:
                    return iso.upper()
    except Exception:
        pass
    return "UN"

def get_asn_info(ip_or_host: str) -> tuple[int | None, str | None]:
    ip = resolve_host_to_ip(ip_or_host)
    if not ip:
        return None, None
    try:
        init_geo()
        if _asn_reader:
            res = _asn_reader.get(ip)
            if res:
                asn = res.get("autonomous_system_number")
                org = res.get("autonomous_system_organization")
                return asn, org
    except Exception:
        pass
    return None, None

def is_russian_wl_hosting(ip_or_host: str, asn: int | None = None) -> tuple[bool, str | None]:
    if asn is None:
        asn, _ = get_asn_info(ip_or_host)
    if not asn:
        return False, None
    
    wl_map = get_wl_hostings()
    if asn in wl_map:
        return True, wl_map[asn]
    return False, None

def get_flag_emoji(country_code: str) -> str:
    code = (country_code or "UN").upper()
    if len(code) == 2 and code.isalpha():
        return "".join(chr(127397 + ord(c)) for c in code)
    return "🌐"
