# Bunker RKP Parser

Standalone Termux parser module. It is isolated from the existing Auto-Engine.

## Install (Termux)

```bash
pkg update -y
pkg install -y python curl
cd ~/Bunker-Auto-Engine
python -m pip install -r rkp_parser/requirements.txt
python rkp_parser/main.py --help
```

Add source URLs to `rkp_parser/sources.txt`. Optional direct links can be added to `tg.txt` only when they are HTTP(S) subscription URLs; Telegram channel scraping/authentication is not part of this first release.

## Run

```bash
python rkp_parser/main.py --engine both
```

Modes:
- `--engine xray`: Xray only (VLESS, VMess, Trojan)
- `--engine mihomo`: Mihomo only (VLESS, VMess, Trojan, Hysteria2)
- `--engine both`: two independent passes, never a mixed core process

Optional:
- `--workers 4` (default 4; increase carefully on Android)
- `--timeout 8` (TCP timeout, seconds)
- `--limit 0` (0 = unlimited)
- `--no-tcp-prefilter` skips the quick TCP stage
- `--install-cores` downloads matching Linux/Android ARM64 or x86_64 releases into `rkp_parser/cores`

Results are written to `rkp_parser/output/`: `all.txt`, `xray.txt`, `mihomo.txt`, `report.json`, and `failed.txt`.

## Design

- HTTP source downloads are concurrent and bounded.
- Supports VLESS, VMess, Trojan and Hysteria2 URI records; Base64 subscriptions; JSON/Xray exports; Clash YAML proxies.
- Shadowsocks is deliberately discarded.
- Deduplication ignores display names and normalizes URI query ordering.
- TCP prefilter is only a cheap reachability filter, not a proof that a tunnel works.
- GeoIP uses optional local MaxMind database when supplied; otherwise it uses a bounded public lookup fallback and caches results.
- Core checks are isolated: one Xray process or one Mihomo process per candidate, with cleanup in `finally`. `both` runs the engines sequentially as separate passes.

Only use configuration sources you trust. Public nodes are untrusted endpoints; do not send sensitive traffic through them.
