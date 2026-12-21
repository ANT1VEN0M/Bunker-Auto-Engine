"""Copy generated subscription feeds to Android/Termux Download.

On Android the repository lives inside Termux/proot, so files in ``sub/`` are
hard to reach from a browser or VPN client.  After a successful pipeline run
the feeds are mirrored to the shared Download folder.  On regular Linux/CI the
export is skipped unless ``BUNKER_DOWNLOAD_DIR`` is set explicitly.
"""
from __future__ import annotations

import logging
import os
import shutil
import sys
from pathlib import Path

from .sub_files import is_public_sub_path


def _is_android_like(env: dict | None = None) -> bool:
    values = os.environ if env is None else env
    if values.get("PROOT_TMP_DIR") or values.get("PROOT_NO_SECCOMP"):
        return True
    if values.get("TERMUX_VERSION") or "com.termux" in str(values.get("PREFIX", "")):
        return True
    if sys.platform.startswith("android") or values.get("ANDROID_ROOT") or values.get("ANDROID_DATA"):
        return True
    return Path("/data/data/com.termux").is_dir() or Path("/system/build.prop").is_file()


def detect_download_dir(env: dict | None = None) -> Path | None:
    """Return the shared Download folder on Android/Termux, or None."""
    values = os.environ if env is None else env
    override = str(values.get("BUNKER_DOWNLOAD_DIR", "")).strip()
    if override:
        path = Path(override).expanduser()
        try:
            path.mkdir(parents=True, exist_ok=True)
        except OSError:
            return None
        return path.resolve() if path.is_dir() else None

    if not _is_android_like(values):
        return None

    home = Path.home()
    candidates = (
        home / "storage" / "downloads",  # Termux: ~/storage/downloads
        Path("/storage/emulated/0/Download"),
        Path("/sdcard/Download"),
        Path("/data/data/com.termux/files/home/storage/downloads"),
        Path("/mnt/sdcard/Download"),
    )
    for candidate in candidates:
        try:
            if candidate.is_dir() and os.access(candidate, os.W_OK):
                return candidate.resolve()
        except OSError:
            continue

    for candidate in (Path("/storage/emulated/0/Download"), Path("/sdcard/Download")):
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            if os.access(candidate, os.W_OK):
                return candidate.resolve()
        except OSError:
            continue

    for candidate in (home / "Downloads", home / "Download"):
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            if os.access(candidate, os.W_OK):
                return candidate.resolve()
        except OSError:
            continue
    return None


def export_subscriptions(sub_dir: str | os.PathLike, dest: str | os.PathLike | None = None) -> Path | None:
    """Copy all feed files from ``sub/`` into the Download folder.

    Files are copied directly into Download (protocol feeds into
    ``Download/protocols/``) so they can be imported from the phone UI.
    Returns the destination path, or None when export is not applicable.
    """
    source = Path(sub_dir)
    if not source.is_dir():
        return None
    target = Path(dest).expanduser() if dest is not None else detect_download_dir()
    if target is None:
        return None
    try:
        target.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        logging.warning("Could not create Download folder %s: %s", target, exc)
        return None

    copied = 0
    for item in source.iterdir():
        if item.is_symlink():
            continue
        if item.is_file():
            if not is_public_sub_path(item.name):
                continue
            try:
                shutil.copy2(item, target / item.name)
                copied += 1
            except OSError as exc:
                logging.warning("Could not copy %s to %s: %s", item.name, target, exc)
        elif item.is_dir() and item.name == "protocols":
            proto_target = target / "protocols"
            try:
                proto_target.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                logging.warning("Could not create %s: %s", proto_target, exc)
                continue
            for proto_item in item.iterdir():
                if proto_item.is_symlink() or not proto_item.is_file():
                    continue
                if not is_public_sub_path(f"protocols/{proto_item.name}"):
                    continue
                try:
                    shutil.copy2(proto_item, proto_target / proto_item.name)
                    copied += 1
                except OSError as exc:
                    logging.warning(
                        "Could not copy protocols/%s to %s: %s",
                        proto_item.name,
                        proto_target,
                        exc,
                    )
    if copied:
        logging.info("Subscription feeds exported to Download: %s (%d files)", target, copied)
    return target
