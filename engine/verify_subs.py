import sys
import base64
import urllib.parse
from engine.xray_checker import test_xray_batch

MAX_SUBSCRIPTION_BYTES = 10 * 1024 * 1024
SKIPPED_SCHEMES = ("ss://", "shadowsocks://", "ssr://")


def _load_lines(filepath, max_bytes=MAX_SUBSCRIPTION_BYTES):
    with open(filepath, "rb") as f:
        raw = f.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"file exceeds {max_bytes} bytes")
    text = raw.decode("utf-8", errors="ignore")
    lines = [l.strip() for l in text.splitlines() if l.strip() and not l.startswith("#")]
    if len(lines) == 1 and not lines[0].startswith(("vless://", "vmess://", "trojan://")):
        try:
            decoded = base64.b64decode(lines[0], validate=False).decode("utf-8", errors="ignore")
            decoded_lines = [l.strip() for l in decoded.splitlines() if l.strip()]
            if decoded_lines:
                lines = decoded_lines
        except Exception:
            pass
    return [
        line for line in lines
        if not line.lower().startswith(SKIPPED_SCHEMES)
    ]


def verify_file(filepath, sample_size=20):
    lines = _load_lines(filepath)

    print(f"Total links in {filepath}: {len(lines)}")
    if sample_size <= 0 or not lines:
        print("Nothing to verify.")
        return
    sample = lines[:sample_size]
    cfgs = []
    for line in sample:
        try:
            u = urllib.parse.urlsplit(line)
            port = u.port or 443
            if not (1 <= port <= 65535):
                continue
            cfgs.append({
                "proto": u.scheme.lower(),
                "raw": line,
                "server": u.hostname,
                "port": port,
                "name": urllib.parse.unquote(u.fragment),
            })
        except ValueError:
            continue

    if not cfgs:
        print("No parsable nodes in sample.")
        return
    working = test_xray_batch(cfgs)
    percent = len(working) * 100 // len(cfgs)
    print(f"--- Verification result for {filepath} ---")
    print(f"Tested {len(cfgs)} nodes: {len(working)} PASSED HTTP 204 ({percent}%)")
    for w in working[:5]:
        print(f"  [OK] {w.get('name')} | ping: {w.get('ping_ms')}ms")


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "sub/mix.txt"
    verify_file(path)
