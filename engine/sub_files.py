"""Allowlist for generated subscription artifacts that may be published.

Only files explicitly produced as client-facing feeds may be listed, previewed,
downloaded or exported.  Internal diagnostics and arbitrary files that happen
to be placed in ``sub/`` are never exposed.
"""
from __future__ import annotations

PUBLIC_SUB_FILES = frozenset({
    "gold.txt",
    "gold_b64.txt",
    "gold.json",
    "mix.txt",
    "mix_b64.txt",
    "verified_keys.txt",
    "verified_keys_b64.txt",
    "all_keys.txt",
    "all_keys_b64.txt",
    "bs.txt",
    "bs_b64.txt",
    "factory.txt",
    "factory_b64.txt",
    "fast.txt",
    "fast_b64.txt",
    "tg.txt",
    "tg_b64.txt",
    "discord.txt",
    "discord_b64.txt",
    "game.txt",
    "game_b64.txt",
    "youtube.txt",
    "youtube_b64.txt",
    "yt.txt",
    "yt_b64.txt",
    "mtproto.txt",
    "amnezia_warp.conf",
    "amnezia_warp880.conf",
    "keenetic_warp880.conf",
    "warp.txt",
    "warp_b64.txt",
    "warp_masque.txt",
    "warp_masque_b64.txt",
    "warp_masque_hiddify.txt",
    "warp_masque_hiddify_b64.txt",
    "warp_masque.json",
    "warp_masque.yaml",
    "warp_masque_xray.json",
    "warp_masque_pro.yaml",
    "warp_singbox.json",
    "warp_pool.json",
})

PUBLIC_PROTOCOL_FILES = frozenset(
    f"protocols/{proto}{suffix}.txt"
    for proto in ("vless", "vmess", "trojan", "hy2")
    for suffix in ("", "_b64")
)

PUBLIC_SUB_PATHS = PUBLIC_SUB_FILES | PUBLIC_PROTOCOL_FILES


def is_public_sub_path(relative_path: str) -> bool:
    """Return True when *relative_path* is an allowlisted generated feed."""
    if not isinstance(relative_path, str) or not relative_path or "\x00" in relative_path:
        return False
    normalized = relative_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if normalized.startswith("/") or ".." in normalized.split("/"):
        return False
    return normalized in PUBLIC_SUB_PATHS
