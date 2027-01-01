import collections
import os
import sys
import logging
import time
from .scraper import scrape_all_sources
from .parser_utils import parse_config, deduplicate_configs
from .checker import check_all_nodes
from .xray_checker import deep_check_nodes
from .generator import generate_subscriptions
from .geo import init_geo
from .pipeline_metrics import PipelineMetrics
from .selection import DEFAULT_MAX_CANDIDATES, select_balanced_nodes
from .live_console import LiveConsole, LiveConsoleHandler, LOG_FORMAT, is_live_supported
from .download_export import export_subscriptions


def configure_logging():
    """Configure stdout logging; enable the live terminal panel on a TTY."""
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    for handler in list(root.handlers):
        root.removeHandler(handler)
    formatter = logging.Formatter(LOG_FORMAT)
    if is_live_supported():
        console = LiveConsole()
        handler = LiveConsoleHandler(console)
        handler.setFormatter(formatter)
        root.addHandler(handler)
        return console.close
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    root.addHandler(handler)
    return None


def run_pipeline() -> bool:
    pipeline_started = time.perf_counter()
    logging.info("=== STARTING BUNKER AUTO-ENGINE PIPELINE ===")
    metrics = PipelineMetrics()
    report_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "sub", "pipeline_timings.json"))

    # 1. Scrape
    stage_started = time.perf_counter()
    raw_configs = scrape_all_sources()
    scrape_elapsed = time.perf_counter() - stage_started
    metrics.stage("source_fetch_total", scrape_elapsed, len(raw_configs))
    logging.info(f"Stage timing: scrape completed in {scrape_elapsed:.2f}s ({len(raw_configs)} raw configs).")
    if not raw_configs:
        logging.error("No configs scraped! Aborting pipeline.")
        metrics.write(report_path, "failed", time.perf_counter() - pipeline_started)
        return False

    # 2. Parse
    from pathlib import Path
    from .previous_candidates import load_previous_candidates
    previous = load_previous_candidates(Path(report_path).parent)
    previous_set = set(previous)
    raw_configs = previous + list(raw_configs)
    stage_started = time.perf_counter()
    logging.info(f"Parsing {len(raw_configs)} raw configs...")
    parsed = []
    for r in raw_configs:
        cfg = parse_config(r)
        if cfg and cfg.get("proto", "").lower() not in ("ss", "shadowsocks"):
            if r in previous_set:
                cfg["previous_critical_candidate"] = True
            parsed.append(cfg)
    parse_elapsed = time.perf_counter() - stage_started
    metrics.stage("parsing", parse_elapsed, len(raw_configs))
    logging.info(f"Successfully parsed {len(parsed)} valid configs in {parse_elapsed:.2f}s.")

    # 3. Deduplicate
    stage_started = time.perf_counter()
    unique = deduplicate_configs(parsed)
    dedupe_elapsed = time.perf_counter() - stage_started
    metrics.stage("deduplication", dedupe_elapsed, len(parsed))
    logging.info(f"Deduplicated down to {len(unique)} unique host:port servers in {dedupe_elapsed:.2f}s.")

    # 4. Initialize GeoIP database
    stage_started = time.perf_counter()
    init_geo()
    metrics.stage("geo_database_init", time.perf_counter() - stage_started)

    # 5. Balanced node selection (Hy2, VLESS-Reality, Trojan, VLESS-TLS, VMess; SS excluded)
    selection_started = time.perf_counter()
    try:
        max_candidates = max(1, int(os.environ.get("BUNKER_MAX_CANDIDATES", DEFAULT_MAX_CANDIDATES)))
    except ValueError:
        max_candidates = DEFAULT_MAX_CANDIDATES
    nodes_to_check = select_balanced_nodes(unique, max_total=max_candidates)
    from .stage_report import record_stage
    funnel_path = os.path.join(os.path.dirname(__file__), "..", "sub", "protocol_funnel.json")
    from pathlib import Path
    Path(funnel_path).unlink(missing_ok=True)
    record_stage(funnel_path, "selected", nodes_to_check)
    metrics.stage("candidate_selection", time.perf_counter() - selection_started, len(unique))
    logging.info(f"Selected {len(nodes_to_check)} balanced nodes for health check.")
    selection_counts = collections.Counter()
    for node in nodes_to_check:
        proto = node.get("proto", "").lower()
        raw_l = node.get("raw", "").lower()
        if proto in ("hy2", "hysteria2"):
            selection_counts["Hy2"] += 1
        elif proto == "vless" and "security=reality" in raw_l:
            selection_counts["VLESS-Reality"] += 1
        elif proto == "vless":
            selection_counts["VLESS-TLS"] += 1
        elif proto == "trojan":
            selection_counts["Trojan"] += 1
        elif proto == "vmess":
            selection_counts["VMess"] += 1
        else:
            selection_counts["Other"] += 1
    ru_count = sum(1 for node in nodes_to_check if node.get("is_ru_verified"))
    logging.info(
        "Selection breakdown: RU=%d Hy2=%d VLESS-Reality=%d Trojan=%d "
        "VLESS-TLS=%d VMess=%d Other=%d",
        ru_count,
        selection_counts["Hy2"],
        selection_counts["VLESS-Reality"],
        selection_counts["Trojan"],
        selection_counts["VLESS-TLS"],
        selection_counts["VMess"],
        selection_counts["Other"],
    )

    # 6. Pre-Filter Health & Ping (TCP / UDP level)
    stage_started = time.perf_counter()
    try:
        precheck_workers = max(1, int(os.environ.get("BUNKER_PRECHECK_WORKERS", "800") or 800))
    except ValueError:
        precheck_workers = 800
    try:
        precheck_timeout = max(0.2, float(os.environ.get("BUNKER_PRECHECK_TIMEOUT", "1.5") or 1.5))
    except ValueError:
        precheck_timeout = 1.5
    alive = check_all_nodes(
        nodes_to_check,
        max_workers=precheck_workers,
        timeout=precheck_timeout,
        metrics=metrics,
    )
    precheck_elapsed = time.perf_counter() - stage_started
    record_stage(funnel_path, "precheck", alive)
    metrics.stage("precheck_wall", precheck_elapsed, len(nodes_to_check))
    logging.info(f"Stage timing: precheck completed in {precheck_elapsed:.2f}s.")

    if not alive:
        logging.warning("No alive nodes detected during ping check!")
        metrics.write(report_path, "failed", time.perf_counter() - pipeline_started)
        return False

    # Sort alive nodes so that high-potential anti-censorship nodes are tested first
    def deep_candidate_priority(cfg):
        if cfg.get("previous_critical_candidate"):
            return -2
        if cfg.get("is_ru_verified"):
            return -1
        is_wl = cfg.get("is_wl_hosting", False)
        p = cfg.get("port", 0)
        proto = cfg.get("proto", "").lower()
        raw = cfg.get("raw", "")
        raw_l = raw.lower()

        is_reality = (proto == "vless" and "security=reality" in raw_l and "pbk=" in raw_l)
        is_xhttp = ("type=xhttp" in raw_l or "mode=packet-up" in raw_l)

        # Prioritize Russian whitelist endpoints before the broad global pools.
        # Deep verification stops after max_verified successes; leaving WL nodes
        # behind tens of thousands of Reality/Hy2 candidates starves BS/Factory.
        # Priority 0: Russian whitelist hostings on the feed's standard ports.
        if is_wl and p in (443, 53):
            return 0
        # Priority 1: Other Russian whitelist hostings.
        if is_wl:
            return 1
        # Priority 2: Clean VLESS Reality on 443.
        if is_reality and not is_xhttp and p == 443:
            return 2
        # Priority 3: Hysteria 2 (native UDP anti-censorship).
        if proto in ("hy2", "hysteria2"):
            return 3
        # Priority 4: Other clean VLESS Reality.
        if is_reality and not is_xhttp:
            return 4
        # Priority 5: Fresh feeds (CloudFront doroguuuuu, NPVS decrypted, etc.)
        if "cloudfront" in raw or "doroguuuuu" in raw or "wergmb" in raw:
            return 5
        # Priority 6: Trojan on port 443 or 8443
        if proto == "trojan" and p in (443, 8443):
            return 6
        # Priority 7: VLESS / Trojan on standard TLS ports
        if proto in ("vless", "trojan") and p in (53, 8443, 2053, 2083, 2087, 2096):
            return 7
        # Priority 8: VMess on standard TLS ports
        if proto == "vmess" and p in (443, 8443):
            return 8
        # Priority 9: Any other VLESS / Trojan / VMess
        if proto in ("vless", "trojan", "vmess"):
            return 9
        return 10

    alive.sort(key=deep_candidate_priority)
    logging.info(f"Sorted {len(alive)} alive nodes by Russian bypass priority for deep verification.")

    # 7. DEEP XRAY & SING-BOX CORE VERIFICATION (Real HTTP 204 Traffic Test)
    # Tests candidates through actual Xray Core & sing-box and records only successful HTTP 204 probes.
    stage_started = time.perf_counter()
    try:
        deep_batch_size = max(1, int(os.environ.get("BUNKER_DEEP_BATCH_SIZE", "40") or 40))
    except ValueError:
        deep_batch_size = 40
    try:
        deep_max_verified = max(1, int(os.environ.get("BUNKER_MAX_VERIFIED", "700") or 700))
    except ValueError:
        deep_max_verified = 700
    real_working = deep_check_nodes(
        alive, batch_size=deep_batch_size, max_verified=deep_max_verified
    )
    deep_elapsed = time.perf_counter() - stage_started
    record_stage(funnel_path, "deep_verified", real_working)
    metrics.stage("deep_check_wall", deep_elapsed, len(alive))
    logging.info(f"Stage timing: deep verification completed in {deep_elapsed:.2f}s.")

    if not real_working:
        logging.error("No nodes passed deep proxy verification. Refusing to publish unverified nodes.")
        metrics.write(report_path, "failed", time.perf_counter() - pipeline_started)
        return False

    # 8. Generate subscriptions and dashboard
    logging.info(f"Generating subscription files from {len(real_working)} deeply verified nodes...")
    stage_started = time.perf_counter()
    generate_subscriptions(real_working)
    metrics.stage("subscription_generation", time.perf_counter() - stage_started, len(real_working))
    sub_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "sub"))
    try:
        export_subscriptions(sub_dir)
    except Exception as exc:
        logging.warning("Could not export feeds to Download: %s", exc)
    total_elapsed = time.perf_counter() - pipeline_started
    metrics.write(report_path, "success", total_elapsed)
    logging.info(f"Pipeline timing report written: {report_path}")
    logging.info(f"Stage timing: subscription generation completed in {time.perf_counter() - stage_started:.2f}s.")
    logging.info(f"=== PIPELINE FINISHED SUCCESSFULLY in {total_elapsed:.2f}s ===")
    return True

if __name__ == "__main__":
    cleanup = configure_logging()
    try:
        success = run_pipeline()
    except KeyboardInterrupt:
        logging.warning("Pipeline interrupted by user (Ctrl+C).")
        success = False
    finally:
        if cleanup is not None:
            cleanup()
    if not success:
        sys.exit(1)
