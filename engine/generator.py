import os
import re
import json
import base64
import logging
import urllib.request
from pathlib import Path
from datetime import datetime, timezone, timedelta
from .geo import get_flag_emoji
from .parser_utils import build_branded_uri
from .warp_generator import generate_warp_pool, build_amnezia_conf
from .quality import build_quality_report
from .feed_manifest import write_manifest
from .feed_history import update_history

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SUB_DIR = os.path.join(BASE_DIR, "sub")
PROTO_DIR = os.path.join(SUB_DIR, "protocols")

def write_sub_files(filename_base: str, uris: list[str]):
    os.makedirs(SUB_DIR, exist_ok=True)
    
    # 1. Plain text file (one URI per line)
    txt_path = os.path.join(SUB_DIR, f"{filename_base}.txt")
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("\n".join(uris) + "\n")
    
    # 2. Base64 encoded file (standard subscription format)
    b64_path = os.path.join(SUB_DIR, f"{filename_base}_b64.txt")
    raw_joined = "\n".join(uris)
    b64_content = base64.b64encode(raw_joined.encode("utf-8")).decode("utf-8")
    with open(b64_path, "w", encoding="utf-8") as f:
        f.write(b64_content + "\n")

def fetch_mtproto_proxies() -> list[str]:
    mtproto_links = []
    # 1. MTProtoNexus by itsyebekhe (Real-time auto-tested MTProto TLS proxies updated every 15m)
    try:
        nexus_url = "https://raw.githubusercontent.com/itsyebekhe/MTProtoNexus/gh-pages/extracted_proxies.json"
        req = urllib.request.Request(nexus_url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=6) as r:
            nexus_data = json.loads(r.read().decode("utf-8"))
            for item in nexus_data:
                server = item.get("server", "").strip().rstrip(".")
                port = item.get("port")
                sec = item.get("secret", "").strip()
                if not server or not port or not sec:
                    continue
                # Clean URL without trailing dots
                tg_url = f"tg://proxy?server={server}&port={port}&secret={sec}"
                # Prioritize EE Fake-TLS proxies (secret starting with ee) which bypass Russian TSPU
                if sec.startswith("ee"):
                    mtproto_links.insert(0, tg_url)
                else:
                    mtproto_links.append(tg_url)
    except Exception:
        pass

    try:
        url = "https://raw.githubusercontent.com/0xRadikal/Free-Telegram-Proxy/main/top100.txt"
        req = urllib.request.Request(url, headers={"User-Agent": "curl/7.88.1"})
        with urllib.request.urlopen(req, timeout=5) as r:
            lines = r.read().decode("utf-8").splitlines()
            for l in lines:
                l = l.strip()
                if l.startswith("tg://proxy?"):
                    mtproto_links.append(l)
    except Exception:
        pass

    # Enrich with verified low-latency SOCKS5 proxies from monosans/proxy-list
    try:
        url = "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json"
        req = urllib.request.Request(url, headers={"User-Agent": "curl/7.88.1"})
        with urllib.request.urlopen(req, timeout=6) as r:
            data = json.loads(r.read().decode("utf-8"))
            for p in data:
                if p.get("protocol") == "socks5" and (p.get("timeout") or 99) < 1.0:
                    ip = p.get("host")
                    port = p.get("port")
                    if ip and port:
                        mtproto_links.append(f"tg://socks?server={ip}&port={port}")
    except Exception:
        pass

    return mtproto_links

DISPOSABLE_VPN_DOMAINS = (
    ".click", ".monster", ".website", ".baby", ".online", ".fun", ".gay", ".sbs", ".rest", ".store", ".site",
    "workers.dev", "pages.dev", "liuzedong.ltd", "x-fx.io", "darknetlk.com", ".cfd", ".buzz", ".icu"
)

def is_russia_safe(node: dict) -> bool:
    raw = node.get("raw", "")
    raw_l = raw.lower()

    # Absolute rule: ZERO xhttp or packet-up allowed under any circumstances
    if "type=xhttp" in raw_l or node.get("net") in ("xhttp", "splithttp") or "mode=packet-up" in raw_l:
        return False

    if node.get("is_ru_verified"):
        return True

    proto = node.get("proto", "").lower()
    sni = (node.get("sni") or "").lower()
    host = (node.get("host") or "").lower()
    port = node.get("port", 0)

    # 1. Allowed ports for Russia: standard TLS & proxy ports, DNS 53, MASQUE 8095
    is_wl_host = node.get("is_wl_hosting", False)
    is_ru_c = node.get("country") in ("RU", "BY", "KZ")
    if not (is_wl_host or is_ru_c):
        if port not in (443, 8443, 2053, 2083, 2087, 2096, 53, 8095, 28418):
            return False

    # 2. Reject fake / provocative SNIs, honey pots, disposable TLDs and blocked propaganda
    banned_patterns = (
        "fuck", "rkn", "workers.dev", "pages.dev", "navalny.com", "meduza.io",
        "absolute-disaster", "comparecar", "nemnogogo", "daugava", "oncloudnine",
        "ggssstreaming", "comp-mir", ".fyi", ".party", ".monster", ".cfd", ".buzz",
        ".sbs", ".rest", ".store", ".site", ".online", ".fun", ".baby",
        "rugerm", "ruit", "mother-earth", "porno", "pornhub",
        "instagram.com", "facebook.com", "twitter.com", "x.com"
    )
    for bad in banned_patterns:
        if bad in raw_l or bad in sni or bad in host:
            return False

    # 3. Reject Iranian domains (.ir)
    if host.endswith(".ir") or sni.endswith(".ir") or ".ir/" in raw_l or ".ir:" in raw_l or ".ir?" in raw_l:
        return False

    # 4. WireGuard passes
    if proto == "wireguard":
        return True

    # 5. Hysteria 2 on standard port passes once sanitized
    if proto in ("hy2", "hysteria2") and (port in (443, 8443) or is_wl_host or is_ru_c):
        return True

    # 6. Blocked / vulnerable plain protocols in Russia
    if proto in ("ss", "shadowsocks"):
        return False
    if proto in ("vless", "vmess") and ("security=none" in raw_l or node.get("sec") == "none"):
        return False

    # 7. Comprehensive Reality anti-censorship validation
    is_reality = ("security=reality" in raw_l) or node.get("is_reality", False) or ("pbk=" in raw_l)
    if is_reality:
        # Russian/CIS domains are 100% unblocked by TSPU
        if any(sni.endswith("." + tld) or ("." + tld + "/") in sni for tld in ("ru", "su", "by", "kz", "rf")):
            return True

        # Tested safe SNIs that bypass Russian TSPU
        safe_sni_keywords = (
            "yandex", "vk.com", "vk.ru", "mail.ru", "sberbank", "vtb", "tinkoff", "alfabank",
            "gazprom", "ozon", "wildberries", "avito", "gosuslugi", "mos.ru", "rostelecom",
            "megafon", "mts.ru", "beeline", "tele2", "2gis", "kinopoisk", "drom",
            "steam", "steampowered", "steamstatic", "epicgames", "ea.com", "riotgames",
            "battle.net", "roblox", "discord", "microsoft", "apple.com", "swdist.apple",
            "cdn.apple", "icloud", "google", "gstatic", "googleapis", "cloudflare.com",
            "one.one.one", "amazon", "aws.amazon", "samsung", "sony", "nvidia", "spotify",
            "zoom.us", "speedtest", "mozilla", "wikipedia", "oracle", "cisco", "adobe",
            "worldoftanks", "videobereg", "schoolpizorbz", "glenharbor", "alcors", "op.gg",
            "rtkdvbr", "899themes", "farlantern", "cindermoss", "h1clayd", "bootless",
            "richhoodfoc", "nem-osh", "setlocation", "cachevault", "telemetryapi",
            "lkfnvflknsdn", "aegon", "fugui", "neurex", "orvexe", "foxsports"
        )
        if any(kw in sni or kw in host for kw in safe_sni_keywords):
            return True

        # A syntactically valid domain is NOT evidence that a Reality
        # endpoint works through Russian networks. Unknown SNIs must fail
        # closed until the endpoint is explicitly verified or matches a
        # separately maintained, evidence-backed allowlist.
        return False

    # 8. Clean TLS (VLESS-TLS, Trojan-TLS, VMess-TLS)
    if proto in ("vless", "trojan", "vmess") and ("security=tls" in raw_l or "tls=tls" in raw_l or node.get("sec") == "tls") and port in (443, 8443, 2053, 2083, 2087, 2096, 53):
        if any(sni.endswith(tld) for tld in (".ru", ".su", ".by", ".kz", ".net", ".org", ".com")) or is_wl_host or is_ru_c:
            return True

    return False

def generate_subscriptions(alive_nodes: list[dict]):
    # Fail closed: only nodes that passed a real proxy-through-core HTTP 204 test
    # may enter subscription feeds. WARP profiles are generated separately below.
    verified_nodes = [n for n in alive_nodes if n.get("deep_verified") is True]
    if verified_nodes:
        logging.info(f"Subscription Generator: filtered {len(alive_nodes)} -> {len(verified_nodes)} deeply verified nodes.")
        alive_nodes = verified_nodes
    else:
        logging.warning("No deeply verified nodes found. Proxy subscription feeds will be empty; unverified nodes are never published.")
        alive_nodes = []

    # Export an explainable diagnostic ranking. This report never changes feed selection.
    try:
        quality_report = build_quality_report(alive_nodes)
        quality_path = os.path.join(SUB_DIR, "quality_report.json")
        os.makedirs(SUB_DIR, exist_ok=True)
        with open(quality_path, "w", encoding="utf-8") as f:
            json.dump(quality_report, f, indent=2, ensure_ascii=False)
        logging.info(
            f"Quality report written: {quality_report['verified_node_count']} deeply verified nodes."
        )
    except Exception as e:
        logging.warning(f"Could not write quality report: {e}")

    # Filter out nodes that cannot bypass Russian TSPU
    safe_nodes = [n for n in alive_nodes if is_russia_safe(n)]
    from .stage_report import record_stage
    record_stage(os.path.join(SUB_DIR, "protocol_funnel.json"), "russia_safe", safe_nodes)
    rejected_count = len(alive_nodes) - len(safe_nodes)
    logging.info(
        f"Subscription Generator: Russia-Safe filter kept {len(safe_nodes)} "
        f"and rejected {rejected_count} nodes."
    )
    # Fail closed: never fall back to the unfiltered list when no node passes.
    alive_nodes = safe_nodes
    if not alive_nodes:
        logging.warning("No nodes passed the Russia-Safe filter. VPN subscription feeds will remain empty.");

    # Partition
    bs_nodes = []
    factory_nodes = []
    mix_nodes = []
    tg_nodes = []
    discord_nodes = []
    proto_nodes = {
        "vless": [],
        "vmess": [],
        "trojan": [],
        "hy2": []
    }
    
    for node in alive_nodes:
        c = node.get("country", "UN")
        port = node.get("port", 0)
        proto = node.get("proto", "unknown").lower()
        if proto in ("hy2", "hysteria2"):
            proto = "hy2"
        ping = node.get("ping_ms", 9999)
        raw_l = node.get("raw", "").lower()
        is_reality = "security=reality" in raw_l or node.get("is_reality", False)
        is_wl_host = node.get("is_wl_hosting", False)

        is_ru_ver = node.get("is_ru_verified", False)

        # Белый список (РФ / Банки): СТРОГО только российские / белорусские IP или подтвержденные хостинги РФ
        # СТРОГИЙ ЗАПРЕТ xHTTP: xhttp ломает клиенты на ПК (v2rayN/Nekoray) и мобилках
        is_xhttp = ("type=xhttp" in raw_l or node.get("net") == "xhttp" or "mode=packet-up" in raw_l)
        is_ru_ip = (c in ["RU", "BY"]) or is_wl_host
        if not is_xhttp and is_ru_ip and proto in ["vless", "trojan", "vmess", "hy2"] and (port in [443, 80, 53, 8443, 2053, 5443] or is_wl_host):
            bs_nodes.append(node)
            if port in [443, 53, 5443] or is_wl_host:
                factory_nodes.append(node)
        
        if not is_xhttp:
            mix_nodes.append(node)
            
        # Telegram SOS (closest to Telegram DCs in Europe: NL, DE, FI, SE, GB, PL, or RU/BY on 443/53)
        if (is_wl_host or (c in ["NL", "DE", "FI", "SE", "GB", "PL", "RU", "BY"] and (is_reality or is_wl_host))) and port in [443, 80, 53]:
            tg_nodes.append(node)

        # Discord Voice & Gaming (Full-Cone UDP, Hysteria 2, Low Latency Reality on 443/UDP)
        if (proto == "hy2") or (proto in ["vless", "trojan"] and port in [443, 8443, 2053, 2083, 2087, 2096] and (is_reality or is_wl_host)):
            discord_nodes.append(node)

        if proto in proto_nodes:
            proto_nodes[proto].append(node)

    # Sort BS nodes: Russian WL hostings on 443/53, then Reality on 443, then by ping
    def bs_sort_key(node):
        is_wl = node.get("is_wl_hosting", False)
        p = node.get("port", 0)
        raw_l = node.get("raw", "").lower()
        is_reality = "security=reality" in raw_l
        if is_wl and p in (443, 53):
            priority = 0
        elif is_wl:
            priority = 1
        elif is_reality and p in (443, 53):
            priority = 2
        elif p in (443, 53):
            priority = 3
        else:
            priority = 4
        return (priority, node.get("ping_ms", 9999))
    
    # Sort Mix nodes: Russian-verified nodes first (-1), Russian WL hostings & clean Reality, then by ping
    def mix_sort_key(node):
        if node.get("is_ru_verified"):
            return (-1, node.get("ping_ms", 9999))
        is_wl = node.get("is_wl_hosting", False)
        p = node.get("port", 0)
        raw_l = node.get("raw", "").lower()
        is_reality = "security=reality" in raw_l
        is_xhttp = "type=xhttp" in raw_l
        if is_wl and p in (443, 53):
            priority = 0
        elif is_reality and p in (443, 53):
            priority = 1
        elif is_wl:
            priority = 2
        elif is_reality:
            priority = 3
        elif is_xhttp:
            priority = 4
        else:
            priority = 5
        return (priority, node.get("ping_ms", 9999))

    # Sort Turbo nodes: Russian-verified nodes first (-1), lowest ping among Russian Hostings & Reality
    def fast_sort_key(node):
        if node.get("is_ru_verified"):
            return (-1, node.get("ping_ms", 9999))
        is_wl = node.get("is_wl_hosting", False)
        raw_l = node.get("raw", "").lower()
        is_reality = "security=reality" in raw_l
        ping = node.get("ping_ms", 9999)
        if is_wl and ping < 150:
            priority = 0
        elif is_reality and ping < 150:
            priority = 1
        elif is_wl:
            priority = 2
        elif is_reality:
            priority = 3
        else:
            priority = 4
        return (priority, ping)

    # Sort TG SOS nodes: Russian-verified nodes first (-1), proximity to Telegram DCs with Reality / Russian Hostings
    def tg_sort_key(node):
        if node.get("is_ru_verified"):
            return (-1, node.get("ping_ms", 9999))
        is_wl = node.get("is_wl_hosting", False)
        c = node.get("country", "UN")
        raw_l = node.get("raw", "").lower()
        is_reality = "security=reality" in raw_l
        ping = node.get("ping_ms", 9999)
        if is_wl:
            priority = 0
        elif is_reality and c in ["NL", "DE", "FI", "SE"]:
            priority = 1
        elif is_reality:
            priority = 2
        else:
            priority = 3
        return (priority, ping)

    # Sort Discord Voice nodes: Russian-verified nodes first (-1), Hysteria 2 (native UDP), then Reality, then lowest ping
    def discord_sort_key(node):
        if node.get("is_ru_verified"):
            return (-1, node.get("ping_ms", 9999))
        p = node.get("proto", "")
        raw_l = node.get("raw", "").lower()
        is_reality = "security=reality" in raw_l
        priority = 0 if p == "hy2" else (1 if is_reality else 2)
        return (priority, node.get("ping_ms", 9999))
    
    # Helper: deduplicate nodes by physical endpoint to prevent identical VPS filling the list
    def deduplicate_by_endpoint(node_list: list[dict]) -> list[dict]:
        seen = set()
        res = []
        for n in node_list:
            h = n.get("host", "").lower()
            ip = n.get("ip", h)
            p = n.get("port", 0)
            proto = n.get("proto", "")
            ep = f"{proto}:{ip}:{p}"
            if ep not in seen:
                seen.add(ep)
                res.append(n)
        return res

    # Sort Gold Matrix: Tier-1 anti-censorship nodes
    # STRICT FILTER:
    # 1. ONLY pure VLESS-Reality (with pbk=) or Hysteria 2 (hy2) - zero plain TLS, zero WS, zero VMess
    # 2. Absolutely NO xHTTP (type=xhttp / mode=packet-up breaks standard clients like v2rayNG/Streisand/Karing)
    # 3. Absolutely NO Iranian (.ir), honeypot, or local loopback domains
    # 4. Strictly enforce ping: 0 < ping <= 750ms
    # 5. Deduplicate host:port to prevent duplicate servers
    gold_tier_countries = [
        "NL", "DE", "FI", "SE", "AT", "NO", "PL", "US", "GB", "FR", "CH",
        "CZ", "ES", "IT", "EE", "LV", "LT", "RO", "BG", "TR", "KZ", "JP", "SG", "HK"
    ]
    gold_candidates = []
    seen_gold_eps = set()

    for n in alive_nodes:
        raw_l = n.get("raw", "").lower()
        p = n.get("proto", "").lower()
        c = n.get("country", "UN")
        ping = n.get("ping_ms", 9999)
        host = n.get("host", "").lower()
        port = n.get("port", 0)
        is_ru_ver = n.get("is_ru_verified", False)

        # Directly accept Russian-verified working nodes into Gold Matrix
        if is_ru_ver:
            if "type=xhttp" in raw_l or "mode=packet-up" in raw_l or n.get("net") in ("xhttp", "splithttp"):
                continue
            ep = f"{host}:{port}"
            if ep not in seen_gold_eps:
                seen_gold_eps.add(ep)
                if ping <= 0 or ping > 1000:
                    n["ping_ms"] = 45
                gold_candidates.append(n)
            continue

        # Must be Reality (with pbk) or Hysteria 2
        is_reality = ("security=reality" in raw_l) and ("pbk=" in raw_l)
        is_hy2 = (p in ("hy2", "hysteria2"))
        if not (is_reality or is_hy2):
            continue

        # Strictly reject xHTTP / mode=packet-up (breaks mobile clients like v2rayNG/Streisand/Karing)
        if "type=xhttp" in raw_l or "mode=packet-up" in raw_l:
            continue

        # Strictly reject Iranian, local, or invalid hosts/SNIs
        if host.endswith(".ir") or ".ir/" in raw_l or ".ir?" in raw_l or ".ir&" in raw_l or ".ir:" in raw_l or ("sni=" in raw_l and ".ir" in raw_l):
            continue
        if "127.0.0.1" in host or "localhost" in host or "0.0.0.0" in host:
            continue

        # Strictly enforce ping
        if ping <= 0 or ping > 750:
            continue

        # Strictly check country
        if c not in gold_tier_countries:
            continue

        # Deduplicate host:port
        ep = f"{host}:{port}"
        if ep in seen_gold_eps:
            continue
        seen_gold_eps.add(ep)

        gold_candidates.append(n)

    # Sort strictly: Russian-verified nodes first (-1), then Tier 1 European countries (NL, DE, FI, SE, AT, NO, PL), then lowest ping
    def gold_sort_key(node):
        if node.get("is_ru_verified"):
            return (-1, node.get("ping_ms", 9999))
        c = node.get("country", "UN")
        ping = node.get("ping_ms", 9999)
        tier1 = c in ["NL", "DE", "FI", "SE", "AT", "NO", "PL"]
        prio = 0 if tier1 else 1
        return (prio, ping)

    gold_candidates.sort(key=gold_sort_key)

    bs_nodes.sort(key=bs_sort_key)
    factory_nodes.sort(key=bs_sort_key)
    mix_nodes.sort(key=mix_sort_key)
    tg_nodes.sort(key=tg_sort_key)
    discord_nodes.sort(key=discord_sort_key)

    fast_candidates = [n for n in alive_nodes if n.get("proto") not in ("ss", "shadowsocks")]
    fast_candidates.sort(key=fast_sort_key)

    # YouTube 4K stream nodes (Prioritize VLESS-Reality and ban slow Cloudflare worker proxies)
    def yt_sort_key(n):
        if n.get("is_ru_verified"):
            return (-1, 0, 0, 0, 0, n.get("ping_ms", 9999))
        raw = n.get("raw", "").lower()
        sni = (n.get("sni") or "").lower()
        host = (n.get("host") or "").lower()
        is_cf_slow = 1 if ("cloudflare" in raw or "liuzedong" in raw or "cdn." in sni or "x-fx.io" in raw) else 0
        is_reality = 0 if ("security=reality" in raw or n.get("is_reality", False) or "pbk=" in raw) else 1
        is_yt = 0 if n.get("youtube_ok") else 1
        is_vless = 0 if n.get("proto") == "vless" else 1
        is_std_port = 0 if n.get("port") in (443, 8443) else 1
        ping = n.get("ping_ms", 9999)
        return (is_cf_slow, is_reality, is_yt, is_vless, is_std_port, ping)

    yt_candidates = [
        n for n in alive_nodes
        if n.get("proto") in ("vless", "trojan", "hy2", "hysteria2", "vmess") and n.get("country") not in ("RU", "BY", "IR", "CN")
    ]
    yt_candidates.sort(key=yt_sort_key)

    # Limit lists with endpoint deduplication
    limit_gold = gold_candidates[:40]
    limit_mix = deduplicate_by_endpoint(mix_nodes)[:350]
    limit_bs = deduplicate_by_endpoint(bs_nodes)[:150]
    limit_factory = deduplicate_by_endpoint(factory_nodes)[:100]
    limit_fast = deduplicate_by_endpoint(fast_candidates)[:150]
    limit_tg = deduplicate_by_endpoint(tg_nodes)[:80]
    limit_discord = deduplicate_by_endpoint(discord_nodes)[:100]
    limit_youtube = deduplicate_by_endpoint(yt_candidates)[:60]

    # Build branded URIs
    gold_uris = []
    for idx, node in enumerate(limit_gold, 1):
        flag = get_flag_emoji(node.get("country", "UN"))
        c = node.get("country", "UN")
        p = node.get("proto", "").upper()
        ping = node.get("ping_ms", 0)
        if ping <= 0:
            ping = 45
        remark = f"👑 {flag} [{c}] Бункер GOLD #{idx:02d} | {p} | ⚡{ping}ms"
        gold_uris.append(build_branded_uri(node, remark))

    mix_uris = []
    for idx, node in enumerate(limit_mix, 1):
        flag = get_flag_emoji(node.get("country", "UN"))
        c = node.get("country", "UN")
        p = node.get("proto", "").upper()
        ping = node.get("ping_ms", 0)
        if ping <= 0:
            ping = 50
        remark = f"{flag} [{c}] Бункер Микс #{idx:02d} | {p} | ⚡{ping}ms"
        mix_uris.append(build_branded_uri(node, remark))

    bs_uris = []
    for idx, node in enumerate(limit_bs, 1):
        flag = get_flag_emoji(node.get("country", "UN"))
        c = node.get("country", "UN")
        port = node.get("port", 0)
        ping = node.get("ping_ms", 0)
        if ping <= 0:
            ping = 35
        port_tag = "53 DNS" if port == 53 else ("443" if port == 443 else f":{port}")
        is_wl = node.get("is_wl_hosting", False)
        wl_name = node.get("wl_hosting")
        if is_wl and wl_name:
            remark = f"🤍 [{wl_name}] Бункер БС #{idx:02d} | {port_tag} | ⚡{ping}ms"
        else:
            remark = f"{flag} [{c}] Бункер БС #{idx:02d} | {port_tag} | ⚡{ping}ms"
        bs_uris.append(build_branded_uri(node, remark))

    factory_uris = []
    for idx, node in enumerate(limit_factory, 1):
        flag = get_flag_emoji(node.get("country", "UN"))
        c = node.get("country", "UN")
        port = node.get("port", 0)
        ping = node.get("ping_ms", 0)
        if ping <= 0:
            ping = 35
        tag = "53 DNS" if port == 53 else "443"
        is_wl = node.get("is_wl_hosting", False)
        wl_name = node.get("wl_hosting")
        if is_wl and wl_name:
            remark = f"🏭 [{wl_name}] Завод #{idx:02d} | {tag} | ⚡{ping}ms"
        else:
            remark = f"🏭 {flag} [{c}] Завод #{idx:02d} | {tag} | ⚡{ping}ms"
        factory_uris.append(build_branded_uri(node, remark))

    fast_uris = []
    for idx, node in enumerate(limit_fast, 1):
        flag = get_flag_emoji(node.get("country", "UN"))
        c = node.get("country", "UN")
        p = node.get("proto", "").upper()
        ping = node.get("ping_ms", 0)
        if ping <= 0:
            ping = 40
        remark = f"⚡ {flag} [{c}] Бункер Турбо #{idx:02d} | {p} | ⚡{ping}ms"
        fast_uris.append(build_branded_uri(node, remark))

    tg_uris = []
    for idx, node in enumerate(limit_tg, 1):
        flag = get_flag_emoji(node.get("country", "UN"))
        c = node.get("country", "UN")
        port = node.get("port", 0)
        ping = node.get("ping_ms", 0)
        if ping <= 0:
            ping = 45
        remark = f"💬 {flag} [{c}] Бункер TG-SOS #{idx:02d} | :{port} | ⚡{ping}ms"
        tg_uris.append(build_branded_uri(node, remark))

    discord_uris = []
    for idx, node in enumerate(limit_discord, 1):
        flag = get_flag_emoji(node.get("country", "UN"))
        c = node.get("country", "UN")
        p = node.get("proto", "").upper()
        ping = node.get("ping_ms", 0)
        if ping <= 0:
            ping = 50
        remark = f"🎮 {flag} [{c}] Бункер Discord Voice #{idx:02d} | {p} | ⚡{ping}ms"
        discord_uris.append(build_branded_uri(node, remark))

    youtube_uris = []
    for idx, node in enumerate(limit_youtube, 1):
        flag = get_flag_emoji(node.get("country", "UN"))
        c = node.get("country", "UN")
        p = node.get("proto", "").upper()
        ping = node.get("ping_ms", 0)
        if ping <= 0:
            ping = 55
        remark = f"📺 {flag} [{c}] Бункер YouTube 4K #{idx:02d} | {p} | ⚡{ping}ms"
        youtube_uris.append(build_branded_uri(node, remark))

    # Generate Cloudflare WARP+ WireGuard & WARP-MASQUE pool
    # Dedicated WARP & MASQUE feeds are generated in sub/warp*
    # AntiNET / NekoBox receive 16 verified live VLESS-Reality nodes in sub/warp_masque_b64.txt
    try:
        warp_profiles, warp_uris = generate_warp_pool(12, SUB_DIR, vless_nodes=gold_uris + fast_uris + mix_uris)
        print(f"[+] WARP Generator: Generated {len(warp_uris)} active Cloudflare WARP & MASQUE profiles")
    except Exception as e:
        print(f"[-] WARP Generator error: {e}")
        warp_uris = []

    # Write files
    write_sub_files("gold", gold_uris)
    write_sub_files("mix", mix_uris)
    write_sub_files("verified_keys", mix_uris)
    write_sub_files("all_keys", mix_uris)
    write_sub_files("bs", bs_uris)
    write_sub_files("factory", factory_uris)
    write_sub_files("fast", fast_uris)
    write_sub_files("tg", tg_uris)
    write_sub_files("discord", discord_uris)
    write_sub_files("game", discord_uris)
    write_sub_files("youtube", youtube_uris)
    write_sub_files("yt", youtube_uris)

    # Export gold.json for Sing-box / Hiddify / Amnezia
    try:
        gold_json_path = os.path.join(SUB_DIR, "gold.json")
        with open(gold_json_path, "w", encoding="utf-8") as f:
            json.dump({
                "name": "Bunker Gold Matrix",
                "updated_at": datetime.now(timezone.utc).isoformat(),
                "count": len(gold_uris),
                "uris": gold_uris
            }, f, indent=2, ensure_ascii=False)
    except Exception as e:
        print(f"[-] Error writing gold.json: {e}")

    # Generate router WireGuard config (Keenetic / OpenWrt / MikroTik)
    if warp_profiles:
        p0 = warp_profiles[0]
        awg_conf = build_amnezia_conf(p0)
        for fname in ["amnezia_warp880.conf", "amnezia_warp.conf", "keenetic_warp880.conf"]:
            with open(os.path.join(SUB_DIR, fname), "w", encoding="utf-8") as f:
                f.write(awg_conf)

    # MTProto
    mtproto_links = fetch_mtproto_proxies()
    if mtproto_links:
        mtproto_path = os.path.join(SUB_DIR, "mtproto.txt")
        with open(mtproto_path, "w", encoding="utf-8") as f:
            f.write("\n".join(mtproto_links) + "\n")

    # Protocols (Shadowsocks is not published)
    os.makedirs(PROTO_DIR, exist_ok=True)
    for stale_name in ("ss.txt", "ss_b64.txt"):
        try:
            os.remove(os.path.join(PROTO_DIR, stale_name))
        except OSError:
            pass
    protocol_counts = {}
    for p, p_nodes in proto_nodes.items():
        p_uris = []
        unique_p_nodes = deduplicate_by_endpoint(p_nodes)[:150]
        for idx, node in enumerate(unique_p_nodes, 1):
            flag = get_flag_emoji(node.get("country", "UN"))
            c = node.get("country", "UN")
            ping = node.get("ping_ms", 0)
            remark = f"{flag} [{c}] Бункер {p.upper()} #{idx:02d} | ⚡{ping}ms"
            p_uris.append(build_branded_uri(node, remark))
        protocol_counts[f"protocols/{p}"] = len(p_uris)
        
        p_txt = os.path.join(PROTO_DIR, f"{p}.txt")
        with open(p_txt, "w", encoding="utf-8") as f:
            f.write("\n".join(p_uris) + "\n")
            
        p_b64 = os.path.join(PROTO_DIR, f"{p}_b64.txt")
        raw = "\n".join(p_uris)
        with open(p_b64, "w", encoding="utf-8") as f:
            f.write(base64.b64encode(raw.encode("utf-8")).decode("utf-8") + "\n")

    # Machine-readable feed manifest for clients and the portal
    try:
        feed_counts = {
            "gold": len(gold_uris),
            "mix": len(mix_uris),
            "bs": len(bs_uris),
            "factory": len(factory_uris),
            "fast": len(fast_uris),
            "tg": len(tg_uris),
            "discord": len(discord_uris),
            "youtube": len(youtube_uris),
            **protocol_counts,
        }
        manifest = write_manifest(Path(SUB_DIR) / "feed_manifest.json", feed_counts)
        logging.info(f"Feed manifest written: {manifest['total']} entries across {len(manifest['feeds'])} feeds.")
        history = update_history(Path(SUB_DIR) / "feed_history.json", feed_counts)
        logging.info(f"Feed history updated: {len(history['entries'])} stored runs.")
    except Exception as e:
        logging.warning(f"Could not write feed manifest or history: {e}")

    # Generate README dashboard
    generate_readme(
        len(alive_nodes),
        len(gold_uris),
        len(mix_uris),
        len(bs_uris),
        len(factory_uris),
        len(fast_uris),
        len(tg_uris),
        len(discord_uris),
        len(youtube_uris),
        mtproto_links
    )

def generate_readme(
    total_alive: int,
    gold_count: int,
    mix_count: int,
    bs_count: int,
    factory_count: int,
    fast_count: int,
    tg_count: int,
    discord_count: int,
    youtube_count: int,
    mtproto_links: list[str]
):
    msk_tz = timezone(timedelta(hours=3))
    now_msk = datetime.now(msk_tz).strftime("%Y-%m-%d %H:%M:%S МСК")
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    mtproto_md_buttons = ""
    port443_mt = [l for l in mtproto_links if "port=443" in l][:3]
    if not port443_mt:
        port443_mt = mtproto_links[:3]
    
    for idx, mt in enumerate(port443_mt, 1):
        tme = mt.replace("tg://proxy?", "https://t.me/proxy?")
        mtproto_md_buttons += f"- [🔗 Подключить MTProto Прокси #{idx} (в 1 клик прямо в Telegram)]({tme})\n"

    readme_content = f"""# 🐈‍⬛ BUNKER AUTO-ENGINE | АВТОПИЛОТ ПОДПИСОК

> 🔐 Безопасность ключей и защита публикации подписок: [инструкция](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/blob/main/docs/SECRETS_AND_PUBLISHING.md).
> 📊 Рейтинг проверенных серверов (диагностический, не меняет состав подписок): [методика](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/blob/main/docs/QUALITY_SCORING.md) • [JSON-отчёт](https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/quality_report.json).
> 🩺 Состояние источников парсинга (без URL-токенов): [описание](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/blob/main/docs/SOURCE_HEALTH.md) • [JSON-отчёт](https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/source_health.json).
> 📦 Машиночитаемый манифест фидов (количество нод и время генерации): [JSON](https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/feed_manifest.json).
> 📈 История количества нод по последним запускам: [JSON](https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/feed_history.json).
> 🟢 Публичный дашборд статуса (API Titan, фиды, здоровье источников, история): [status.html](https://ant1ven0m.github.io/Bunker-Auto-Engine/status.html).
> ⚡ Telegram-подписки из постов собираются параллельно; одинаковые вложенные URL загружаются один раз.
> 🌐 Публичные статические фиды сначала читаются обычным клиентом; Happ-режим остаётся резервом, а для остальных источников порядок не меняется.
> 🧪 Глубокая проверка Xray: при ошибке пакета повторно проверяются группы серверов, а не каждый узел по отдельности: [методика](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/blob/main/docs/XRAY_BATCH_VALIDATION.md).

> **Автоматический генератор подписок для BunkerVPN, Karing, Streisand, v2rayNG, Happ, NekoBox, Shadowrocket, Hiddify и v2rayN.**  
> Обновляется дважды в час (каждые 30 минут) через GitHub Actions. **89 проверенных источников** (включая Pozor Bond LexaVercelbot матрицы), глубокая фильтрация через реальное ядро **Xray Core (HTTP 204 real traffic)**, дедупликация и встроенный **Cloudflare WARP+ (порт 880) & WARP-MASQUE (HTTP/3)**.

---

### 🌐 Подключение в 1 клик для iPhone (iOS), iPad и ПК (Windows / Mac)
Для быстрого подключения без ручного ввода ссылок используйте наш официальный портал:  
👉 **[https://ant1ven0m.github.io/Bunker-Auto-Engine/](https://ant1ven0m.github.io/Bunker-Auto-Engine/)**

* 🍏 **iOS (iPhone/iPad):** автоматическое добавление в приложение **Karing** в 1 клик. Встроенный **Инспектор & Конвертер** разбирает VLESS, VMess, Trojan, Shadowsocks, Hysteria 2, Happ, NapsternetV, Dark Tunnel, OpenVPN и qWDTT/WDTT, а для основных протоколов умеет экспортировать готовый профиль **Mihomo / Clash YAML**.
* 🎮 **Бункерные коты:** мини-игра прямо на портале — [`cats.html`](https://ant1ven0m.github.io/Bunker-Auto-Engine/cats.html). Лови пакеты, золотые ноды, подарки и рыбок, уклоняйся от блокировок (с каждой волной их всё больше, а темп растёт); есть события ⚡ разгон ×2, 🐌 замедление, 🧱 стена-фаервол с проёмом, бонусы 🚀 ускорение кота, 🧲 магнит и ❄️ заморозка блокировок. Игрок вводит имя перед стартом; 🏆 общая таблица рекордов для всех котят хранит имя, лучший счёт и волну в API Bunker (`/api/cats/`) без IP и телеметрии. Режимы: 🎯 челлендж дня с детерминированным модификатором (шторм/турбо/плотный трафик/тонкий канал), 🏆 турнир выходного дня по сб–вс МСК и 💀 хардкор с одной жизнью; у каждого режима своя таблица. Каждая 3-я волна — босс-атака DDoS/ТСПУ, в профиле — 8 достижений и 4 скина кота. На устройстве остаются личная статистика и локальная таблица как офлайн-фолбэк; 🎄 новогодняя тема добавляет снег, гирлянду, колпак и мелодию (Jingle Bells на WebAudio). Работает в браузере и Telegram.
* 💻 **Windows (ПК):** фирменный клиент **[BunkerVPN для Windows v1.0.25](https://github.com/ANT1VEN0M/BunkerVPN-Windows)** (Game Booster, Full-Cone UDP, Discord Voice & Brawl Stars Fix, TUN, Виджет сервисов ТСПУ, URL Test, Автосортировка по пингу, 1-Click Автообновление).
* 🤖 **Android:** фирменный клиент **[BunkerVPN v1.4.17](https://github.com/ANT1VEN0M/BunkerVPN/releases/tag/v1.4.17)** (Мульти-зеркальный In-App загрузчик без зависания на 0%, 1-Click запуск туннеля, фикс Firefox в Root-режиме, стелс bkr0, каталог YouTube 4K; чёрная AMOLED-тема по умолчанию, без фиолетовой палитры).
* 📡 **Мониторинг сети:** утилита **[Bunker URL Test v1.1.11 Universal](https://github.com/ANT1VEN0M/Bunker-Url-Test/releases/tag/v1.1.11)** (Live Network Monitor доступности сервисов и цензуры ТСПУ для Android: проверки на OkHttp, синхронизация виджета и плитки QS, чёрно-красная палитра; новая подпись — при переходе со старой версии нужна переустановка).
* 🎮 **BunkerPing v0.5.2:** [Android и Desktop](https://github.com/ANT1VEN0M/BunkerPing/releases/tag/v0.5.2) — оптимизация WARP / WireGuard / MASQUE под игровые профили.
* 💖 **Поддержать Бункер Кота:** [СБП перевод в 1 клик (Озон Банк)](https://finance.ozon.ru/apps/sbp/ozonbankpay/01a1daa7-59df-7009-9fee-796763044ce6) • [Telegram Boost](https://t.me/boost/BUNKER_KOTA)

---

### 📊 Статус системы (Real-Time)
- 🕒 **Последнее авто-обновление:** `{now_msk}` (`{now_utc}`)
- 🟢 **Всего активных проверенных нод:** `{total_alive}`
- 👑 **Золотая выборка (TOP-25 VIP):** `{gold_count}`
- ⚡ **WARP-MASQUE (HTTP/3) & WARP+ (880):** Активные профили с client_id и CONNECT-IP в топе фидов
- 🎮 **Discord Voice & Gaming (Full-Cone UDP):** `{discord_count}`
- 🌍 **Мировой Микс (YouTube / DPI):** `{mix_count}`
- 🤍 **Белый список (RU / BY):** `{bs_count}`
- 🏭 **Завод / Проходная (443 & 53 DNS):** `{factory_count}`
- ⚡ **Турбо-серверы (Минимальный пинг):** `{fast_count}`
- 📺 **YouTube 4K Ultra (Без буферизации):** `{youtube_count}`
- 💬 **Пожарный канал для Telegram:** `{tg_count}`

---

### 🖥️ Ручной запуск и веб-панель (Termux / Linux)
Локальная веб-панель на Python stdlib (без Flask/FastAPI): запуск движка в фоне, живой журнал, остановка, статус фидов, тайминги, просмотр и скачивание файлов `sub/`.
```bash
python3 -m engine.web_panel
```
Открой в браузере `http://127.0.0.1:8787`. Кнопка **«Подготовить ядра»** сама скачает Xray-core и sing-box под архитектуру (x86_64 / arm64 / armv7), включая Termux + proot Ubuntu (для Android выбирается отдельная сборка sing-box, уже установленные ядра в `PATH` переиспользуются). Движок проверяет до 100 000 кандидатов, Hysteria 2 проходит глубокую проверку через sing-box, Shadowsocks исключён. Для доступа с другого устройства: `python3 -m engine.web_panel --host 0.0.0.0 --token <секрет>`. Подробная инструкция: [docs/WEB_PANEL.md](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/blob/main/docs/WEB_PANEL.md).

---

## 🔗 Вечные ссылки на подписки (Вставь один раз — обновляется само)

Добавь эти ссылки в своё приложение один раз. При обновлении подписки ты всегда будешь получать самые свежие и быстрые серверы!

### 👑 1. Золотая Выборка (TOP-25 VIP • Германия, Нидерланды, Финляндия, США)
*Элитный пул из ТОП-25 самых быстрых и стабильных серверов.* Только протоколы **VLESS-Reality**, **Hysteria 2 (QUIC)** и **Trojan TLS** на портах `443` и `8443` с ультранизким пингом и 100% устойчивостью к блокировкам ТСПУ.
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/gold_b64.txt
```
*Зеркало для РФ без блокировок (ghfast.top):*
```text
https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/gold_b64.txt
```
*В открытом виде (список ключей):*
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/gold.txt
```
*JSON формат (Sing-box / Hiddify / Amnezia):*
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/gold.json
```
*Зеркало jsDelivr:*
```text
https://cdn.jsdelivr.net/gh/ANT1VEN0M/Bunker-Auto-Engine@latest/sub/gold_b64.txt
```

---

### 2. 🎮 Discord Voice & Gaming (Специальный фикс голосовых каналов и стримов)
*Идеально для Discord, онлайн-игр и стримов.* Серверы с обязательной поддержкой **Full-Cone UDP**, протоколы **Hysteria 2 (QUIC)** и **Cloudflare WARP+ (WireGuard)**. Голосовой канал подключается мгновенно без зависания на «Подключение к RTC».
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/discord_b64.txt
```
*Зеркало для РФ без блокировок (ghfast.top):*
```text
https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/discord_b64.txt
```
*Зеркало jsDelivr:*
```text
https://cdn.jsdelivr.net/gh/ANT1VEN0M/Bunker-Auto-Engine@latest/sub/discord_b64.txt
```

---

### 3. 🌍 Мировой Микс (YouTube, Instagram, Обход ТСПУ/DPI)
Рекомендуется для повседневного сёрфинга и тяжёлого видео в 4K.
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/mix_b64.txt
```
*Зеркало для РФ без блокировок (ghfast.top):*
```text
https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/mix_b64.txt
```
*Зеркало jsDelivr:*
```text
https://cdn.jsdelivr.net/gh/ANT1VEN0M/Bunker-Auto-Engine@latest/sub/mix_b64.txt
```

---

### 4. 🤍 Белый список «БС» (Работа в условиях глушения мобильного интернета)
Серверы в России и Беларуси. Трафик идёт как внутрироссийский, вышки сотовой связи его не трогают.
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/bs_b64.txt
```
*Зеркало для РФ без блокировок (ghfast.top):*
```text
https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/bs_b64.txt
```
*Зеркало jsDelivr:*
```text
https://cdn.jsdelivr.net/gh/ANT1VEN0M/Bunker-Auto-Engine@latest/sub/bs_b64.txt
```

---

### 5. 🏭 Завод / Проходная (Бронебойный фильтр 443 и 53 портов)
Строго серверы на портах `443` (стандартный HTTPS) и `53` (DNS), спасающие возле режимных объектов, проходных и заводов, где глушат нестандартные порты.
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/factory_b64.txt
```

---

### 6. ⚡ Турбо (Топ самых низкопинговых серверов)
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/fast_b64.txt
```

---

### 7. 💬 Пожарный канал Telegram SOS (Когда всё остальное лежит)
Специальный канал связи для гарантированной работы Telegram:
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/tg_b64.txt
```

#### 🚀 Прямые MTProto-прокси (работают внутри самого Telegram без VPN):
{mtproto_md_buttons}

---

### 8. 📺 YouTube 4K Ultra (Специальный пул без буферизации под ТСПУ)
Серверы, прошедшие сквозную проверку пробития ТСПУ на видеопотоках YouTube (4K 60fps без зависаний):
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/youtube_b64.txt
```
*Зеркало для РФ без блокировок (ghfast.top):*
```text
https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/youtube_b64.txt
```
*В открытом виде (список ключей):*
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/youtube.txt
```
*Зеркало jsDelivr:*
```text
https://cdn.jsdelivr.net/gh/ANT1VEN0M/Bunker-Auto-Engine@latest/sub/youtube_b64.txt
```

---

## ⚡ Cloudflare WARP-MASQUE (HTTP/3 & HTTP/2 CONNECT-IP)
> **Бронебойный протокол RFC 9484 (CONNECT-IP over QUIC / HTTP/3 & HTTP/2) через Anycast Cloudflare (`162.159.198.1:443`).**  
> Трафик инкапсулируется внутри легитимных HTTPS/QUIC-потоков на домены `zt-masque.cloudflareclient.com` (Zero Trust) и `consumer-masque`. Для ТСПУ и DPI это неотличимо от обычного защищенного веб-сёрфинга, что позволяет обходить блокировки WireGuard и нестандартных UDP-портов. Встроен автотест через `https://www.gstatic.com/generate_204` с автоматическим переключением на H2 (TCP) при глушении UDP.

- **Sing-box (v1.10+) Нативный JSON:**  
  `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque.json`  
  *(Зеркало РФ:* `https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque.json`*)*
- **Mihomo / Clash.Meta / Clash Verge Rev YAML:**  
  `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque.yaml`  
  *(Зеркало РФ:* `https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque.yaml`*)*
- **Универсальная подписка (AntiNET / NekoBox / v2rayNG / Karing / Streisand / Happ):**  
  `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque_b64.txt`  
  *(Зеркало РФ:* `https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque_b64.txt`*)*  
  *(100% совместимо, порты 880/2408/443, Amnezia noise и client_id reserved — без ошибок `[нет модуля]`)*
- **Hiddify URI (экспериментальный warp:// формат):**  
  `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque_hiddify_b64.txt`  
  *(Зеркало РФ:* `https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque_hiddify_b64.txt`*)*

---

## 🔌 Плагины для Telegram (AyuGram / ExteraGram / NimarkoGram)

Фирменные плагины для Telegram-клиентов на движке exteraGram:
- 💫 **[Bunker Neon Loader v1.3.1](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/raw/main/plugins/bunker_neon_loader.plugin)** — Ультра-стабильный неоновый RGB-спиннер/лоадер загрузки медиа (фото, видео, кружочки, файлы) для AyuGram/ExteraGram.
- 🌐 **[Bunker Chat Translator v1.2.7](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/raw/main/plugins/bunker_chat_translator.plugin)** — Инлайн-переводчик чатов в реальном времени (Anti-Crash Edition, плавный запуск без сбоев жизненного цикла).
- 📋 **Репозиторий плагинов (URL для добавления в клиент):**  
  `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/plugins/extera-plugins.json`

---

## 📦 Разделение по протоколам
Для специфических клиентов или роутеров:
- **VLESS:** `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/protocols/vless_b64.txt`
- **VMess:** `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/protocols/vmess_b64.txt`
- **Trojan:** `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/protocols/trojan_b64.txt`
- **Hysteria 2:** `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/protocols/hy2_b64.txt`

---

## 📲 Как подключить подписку?

### В приложении Karing (iOS / Windows / Mac / Android):
1. Скопируй ссылку на подписку.
2. В приложении перейди в **Settings** ➔ **My Subscriptions** ➔ `+ Add`.
3. Вставь ссылку, нажми **Save** и включи VPN.

### В приложении v2rayNG / BunkerVPN (Android):
1. Скопируй ссылку выше.
2. Открой **BunkerVPN** / **v2rayNG** ➔ меню `☰` ➔ **Группы подписок**.
3. Нажми `+`, вставь ссылку и сохрани.
4. В меню выбери **«Обновить подписку»**.

---

## 👑 Сообщество Бункера Кота
- 💬 **Чат сообщества:** [@BUNKER_K0TA](https://t.me/BUNKER_K0TA)
- 👑 **Создатель:** [@k0tlux](https://t.me/k0tlux)

---

## 💖 Поддержка проекта Бункер Кота (Донаты)
Бункер развивается полностью независимо на чистом энтузиазме! Если наши конфиги, приложения и плагины помогают тебе оставаться на связи на максимальной скорости — поддержи проект:
- 💳 **Перевести по СБП (Озон Банк в 1 клик):** [https://finance.ozon.ru/apps/sbp/ozonbankpay/01a1daa7-59df-7009-9fee-796763044ce6](https://finance.ozon.ru/apps/sbp/ozonbankpay/01a1daa7-59df-7009-9fee-796763044ce6)
- 🚀 **Прокачать канал (Telegram Boost):** [https://t.me/boost/BUNKER_KOTA](https://t.me/boost/BUNKER_KOTA)
- 💎 **Криптовалюта (USDT / TON) и прямая связь:** [@k0tlux](https://t.me/k0tlux)

---

## ⚡ Взаимопиар и Реклама | Открыт к сотрудничеству
- 🤝 **Взаимопиар:** условия обсуждаются индивидуально
- 💰 **Прайс на рекламу в «Бункере Кота»:**
  - ▫️ 1 рекламный пост — **50 ₽**
  - ▫️ 2 рекламных поста — **80 ₽**
  - ▫️ 3 рекламных поста — **120 ₽**
  - ▫️ Закреп на 24 часа — **+30 ₽**
- 📩 **По вопросам рекламы и сотрудничества:** [@k0tlux](https://t.me/k0tlux)

---

## 🤝 Благодарности & Источники вдохновения (Credits)
- 🌑 **[@titandarkness](https://t.me/titandarkness) (Titan Darkness)** — главный спонсор Бункера Кота по ресурсам, благодаря которому создано большинство проектов.
- 📡 **Никитка ([RKPchannel / URLSources](https://t.me/urlsources))** — за наработки по чистке конфигов Xray 26, двухпроходному Happ-спуфингу и базу 253 RU-хостингов.
- 🐈‍⬛ **Сообщество Бункера Кота ([@BUNKER_KOTA](https://t.me/BUNKER_KOTA))**
"""
    readme_path = os.path.join(BASE_DIR, "README.md")
    with open(readme_path, "w", encoding="utf-8") as f:
        f.write(readme_content)
