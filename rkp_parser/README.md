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

Add source URLs to `rkp_parser/sources.txt`. Add public Telegram channels as `@channelname` or `https://t.me/channelname` in `rkp_parser/tg.txt`; the parser reads public web previews without asking for a phone number or Telegram login. Subscription URLs found in those posts are fetched in a second bounded pass.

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
- `--install-cores` downloads matching Termux Android or Linux ARM64/x86_64 Xray and Mihomo builds into `rkp_parser/cores`

Results are written to `rkp_parser/output/`: `all.txt`, `xray.txt`, `mihomo.txt`, `report.json`, `failed.txt`, and `unsupported.txt`.

## Design

- HTTP source downloads are concurrent and bounded.
- Supports VLESS, VMess, Trojan and Hysteria2 URI records; Base64 subscriptions; JSON/Xray exports; Clash YAML proxies.
- Shadowsocks is deliberately discarded.
- Deduplication ignores display names and normalizes URI query ordering.
- TCP prefilter is only a cheap reachability filter, not a proof that a tunnel works.
- GeoIP prefers the Bunker engine's local MaxMind Country database (downloaded automatically on first use), then falls back to a public lookup with a local cache.
- Core checks are isolated: one Xray process or one Mihomo process per candidate, with cleanup in `finally`. `both` runs the engines sequentially as separate passes. Hysteria2 is kept through the TCP prefilter (UDP protocol) and is tested by Mihomo; in Xray-only mode it is reported as unsupported, not failed.

Only use configuration sources you trust. Public nodes are untrusted endpoints; do not send sensitive traffic through them.
