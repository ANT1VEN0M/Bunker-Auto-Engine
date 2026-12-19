"""Download and prepare Xray-core / sing-box binaries for local deep checks.

The downloader is stdlib-only and selects the correct release asset for the
current CPU architecture (x86_64, arm64, armv7, ...).  This makes the engine
usable both on regular Linux servers and inside Termux/proot Ubuntu on Android.
"""
from __future__ import annotations

import argparse
import logging
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.request
import zipfile
from pathlib import Path

XRAY_VERSION = "v24.11.5"
SINGBOX_VERSION = "1.11.4"

XRAY_ASSETS = {
    "x86_64": "Xray-linux-64.zip",
    "amd64": "Xray-linux-64.zip",
    "aarch64": "Xray-linux-arm64-v8a.zip",
    "arm64": "Xray-linux-arm64-v8a.zip",
    "armv7l": "Xray-linux-arm32-v7a.zip",
    "armv7": "Xray-linux-arm32-v7a.zip",
    "armv6l": "Xray-linux-arm32-v6.zip",
    "i386": "Xray-linux-32.zip",
    "i686": "Xray-linux-32.zip",
    "riscv64": "Xray-linux-riscv64.zip",
    "ppc64le": "Xray-linux-ppc64le.zip",
    "s390x": "Xray-linux-s390x.zip",
}

SINGBOX_ASSETS = {
    "x86_64": "sing-box-{version}-linux-amd64.tar.gz",
    "amd64": "sing-box-{version}-linux-amd64.tar.gz",
    "aarch64": "sing-box-{version}-linux-arm64.tar.gz",
    "arm64": "sing-box-{version}-linux-arm64.tar.gz",
    "armv7l": "sing-box-{version}-linux-armv7.tar.gz",
    "armv7": "sing-box-{version}-linux-armv7.tar.gz",
    "armv8l": "sing-box-{version}-linux-armv7.tar.gz",
    "armv6l": "sing-box-{version}-linux-armv6.tar.gz",
    "i386": "sing-box-{version}-linux-386.tar.gz",
    "i686": "sing-box-{version}-linux-386.tar.gz",
    "riscv64": "sing-box-{version}-linux-riscv64.tar.gz",
    "s390x": "sing-box-{version}-linux-s390x.tar.gz",
}

# Termux/Android needs Bionic-linked builds, not glibc Linux binaries.
SINGBOX_ANDROID_ASSETS = {
    "x86_64": "sing-box-{version}-android-amd64.tar.gz",
    "amd64": "sing-box-{version}-android-amd64.tar.gz",
    "aarch64": "sing-box-{version}-android-arm64.tar.gz",
    "arm64": "sing-box-{version}-android-arm64.tar.gz",
    "armv7l": "sing-box-{version}-android-armv7.tar.gz",
    "armv7": "sing-box-{version}-android-armv7.tar.gz",
    "armv8l": "sing-box-{version}-android-armv7.tar.gz",
    "i386": "sing-box-{version}-android-386.tar.gz",
    "i686": "sing-box-{version}-android-386.tar.gz",
}

def _default_core_dir() -> str:
    """Pick a writable directory for downloaded cores (Termux uses $TMPDIR)."""
    override = os.environ.get("BUNKER_CORE_DIR", "").strip()
    if override:
        return override
    return tempfile.gettempdir()


_CORE_DIR = _default_core_dir()
XRAY_BIN = os.environ.get("BUNKER_XRAY_BIN", os.path.join(_CORE_DIR, "xray"))
SINGBOX_BIN = os.environ.get("BUNKER_SINGBOX_BIN", os.path.join(_CORE_DIR, "sing-box"))


def _machine(machine: str | None = None) -> str:
    return (machine or platform.machine() or "").strip().lower()


def _is_termux(env: dict | None = None) -> bool:
    """Detect Termux/Android, where glibc Linux binaries cannot run.

    proot-distro Ubuntu may inherit TERMUX_VERSION/PREFIX from the parent
    Termux shell even though it uses glibc.  Treat an Ubuntu/Debian userland
    as non-Termux; runtime binary validation in ensure_singbox() remains the
    final fallback if detection is still wrong.
    """
    values = os.environ if env is None else env
    if _is_proot_userland(values):
        return False
    if values.get("TERMUX_VERSION"):
        return True
    return "com.termux" in str(values.get("PREFIX", ""))


def _is_proot_userland(env: dict | None = None) -> bool:
    values = os.environ if env is None else env
    return bool(values.get("PROOT_TMP_DIR") or values.get("PROOT_NO_SECCOMP"))


_BINARY_CHECK_CACHE: dict[str, tuple[int, int, bool, str]] = {}
_BINARY_CHECK_LOCK = threading.Lock()


def binary_works(path: str, timeout: float = 5.0) -> tuple[bool, str]:
    """Run ``<core> version`` to verify that a binary can actually execute.

    Android/Bionic binaries fail instantly under proot glibc (and Linux glibc
    binaries fail under native Termux).  Catching that here avoids spawning
    thousands of doomed sing-box/Xray batches later.
    """
    if not is_ready(path):
        return False, "missing or not executable"
    try:
        stat = os.stat(path)
        signature = (stat.st_mtime_ns, stat.st_size)
    except OSError as exc:
        return False, str(exc)
    with _BINARY_CHECK_LOCK:
        cached = _BINARY_CHECK_CACHE.get(path)
        if cached and cached[:2] == signature:
            return cached[2], cached[3]
    try:
        result = subprocess.run(
            [path, "version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        ok, reason = False, str(exc)
    else:
        if result.returncode == 0:
            ok, reason = True, ""
        else:
            detail = (result.stderr or result.stdout or "").strip()
            detail = " ".join(detail.split())[-300:]
            ok = False
            reason = f"exit code {result.returncode}" + (f": {detail}" if detail else "")
    with _BINARY_CHECK_LOCK:
        _BINARY_CHECK_CACHE[path] = (*signature, ok, reason)
    return ok, reason


def _find_existing(name: str) -> str | None:
    """Return an already installed executable (PATH, Termux prefix, ~/bin)."""
    candidates = [shutil.which(name)]
    prefix = os.environ.get("PREFIX", "").strip()
    if prefix:
        candidates.append(os.path.join(prefix, "bin", name))
    candidates.append(os.path.expanduser(os.path.join("~", "bin", name)))
    for candidate in candidates:
        if candidate and is_ready(candidate):
            ok, reason = binary_works(candidate)
            if ok:
                return candidate
            logging.warning("Ignoring unusable %s at %s: %s", name, candidate, reason)
    return None


def xray_asset(machine: str | None = None) -> str:
    key = _machine(machine)
    asset = XRAY_ASSETS.get(key)
    if not asset:
        raise ValueError(f"Unsupported CPU architecture for Xray-core: {key or 'unknown'}")
    return asset


def singbox_asset(machine: str | None = None, termux: bool | None = None) -> str:
    key = _machine(machine)
    if termux is None:
        termux = _is_termux()
    assets = SINGBOX_ANDROID_ASSETS if termux else SINGBOX_ASSETS
    template = assets.get(key)
    if not template and termux:
        # No Android build for this arch (e.g. riscv64): try the Linux build.
        template = SINGBOX_ASSETS.get(key)
    if not template:
        raise ValueError(f"Unsupported CPU architecture for sing-box: {key or 'unknown'}")
    return template.format(version=SINGBOX_VERSION)


def xray_url(machine: str | None = None) -> str:
    override = os.environ.get("BUNKER_XRAY_URL", "").strip()
    if override:
        return override
    asset = xray_asset(machine)
    return f"https://github.com/XTLS/Xray-core/releases/download/{XRAY_VERSION}/{asset}"


def singbox_url(machine: str | None = None, termux: bool | None = None) -> str:
    override = os.environ.get("BUNKER_SINGBOX_URL", "").strip()
    if override:
        return override
    asset = singbox_asset(machine, termux=termux)
    return (
        f"https://github.com/SagerNet/sing-box/releases/download/"
        f"v{SINGBOX_VERSION}/{asset}"
    )


def _singbox_candidate_urls() -> list[str]:
    override = os.environ.get("BUNKER_SINGBOX_URL", "").strip()
    if override:
        return [override]
    preferred = bool(_is_termux())
    urls = []
    for termux in (preferred, not preferred):
        try:
            url = singbox_url(termux=termux)
        except ValueError:
            continue
        if url not in urls:
            urls.append(url)
    return urls


def is_ready(path: str) -> bool:
    return os.path.isfile(path) and os.access(path, os.X_OK)


def _download(url: str, dest: str) -> None:
    logging.info("Downloading %s", url)
    request = urllib.request.Request(
        url, headers={"User-Agent": "Bunker-Auto-Engine/cores"}
    )
    with urllib.request.urlopen(request, timeout=120) as response, open(dest, "wb") as handle:
        shutil.copyfileobj(response, handle)


def _install_binary(source: str, destination: str) -> None:
    destination = os.path.abspath(destination)
    parent = os.path.dirname(destination) or "."
    os.makedirs(parent, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".bunker-core-", dir=parent)
    try:
        with os.fdopen(fd, "wb") as target, open(source, "rb") as origin:
            shutil.copyfileobj(origin, target)
        os.chmod(temporary, 0o755)
        os.replace(temporary, destination)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def ensure_xray() -> bool:
    if is_ready(XRAY_BIN):
        ok, reason = binary_works(XRAY_BIN)
        if ok:
            return True
        logging.warning("Existing Xray binary at %s is not runnable: %s", XRAY_BIN, reason)
    existing = _find_existing("xray")
    if existing and os.path.abspath(existing) != os.path.abspath(XRAY_BIN):
        try:
            logging.info("Using existing Xray-core: %s", existing)
            _install_binary(existing, XRAY_BIN)
            return True
        except OSError as exc:
            logging.warning("Could not reuse existing Xray-core: %s", exc)
    logging.info("Downloading official Xray-core for %s deep testing...", _machine() or "current")
    try:
        with tempfile.TemporaryDirectory(prefix="bunker-xray-") as tmp_dir:
            archive_path = os.path.join(tmp_dir, "xray.zip")
            extracted_path = os.path.join(tmp_dir, "xray")
            _download(xray_url(), archive_path)
            with zipfile.ZipFile(archive_path) as archive:
                member = next(
                    (
                        info
                        for info in archive.infolist()
                        if not info.is_dir() and os.path.basename(info.filename) == "xray"
                    ),
                    None,
                )
                if member is None:
                    raise RuntimeError("xray binary was not found inside the archive")
                with archive.open(member) as source, open(extracted_path, "wb") as target:
                    shutil.copyfileobj(source, target)
            os.chmod(extracted_path, 0o755)
            ok, reason = binary_works(extracted_path)
            if not ok:
                raise RuntimeError(f"downloaded xray cannot run: {reason}")
            _install_binary(extracted_path, XRAY_BIN)
        logging.info("Xray-core ready: %s", XRAY_BIN)
        return True
    except Exception as exc:
        logging.error("Failed to prepare Xray binary: %s", exc)
        return False


def ensure_singbox() -> bool:
    if is_ready(SINGBOX_BIN):
        ok, reason = binary_works(SINGBOX_BIN)
        if ok:
            return True
        logging.warning(
            "Existing sing-box binary at %s is not runnable: %s; preparing a compatible build.",
            SINGBOX_BIN,
            reason,
        )
    existing = _find_existing("sing-box")
    if existing and os.path.abspath(existing) != os.path.abspath(SINGBOX_BIN):
        try:
            logging.info("Using existing sing-box: %s", existing)
            _install_binary(existing, SINGBOX_BIN)
            return True
        except OSError as exc:
            logging.warning("Could not reuse existing sing-box: %s", exc)

    urls = _singbox_candidate_urls()
    if not urls:
        logging.error("No sing-box build is available for this architecture.")
        return False
    errors = []
    for url in urls:
        logging.info(
            "Downloading official sing-box for %s Hy2 deep testing: %s",
            _machine() or "current",
            os.path.basename(url),
        )
        try:
            with tempfile.TemporaryDirectory(prefix="bunker-singbox-") as tmp_dir:
                archive_path = os.path.join(tmp_dir, "sing-box.tar.gz")
                extracted_path = os.path.join(tmp_dir, "sing-box")
                _download(url, archive_path)
                with tarfile.open(archive_path, "r:gz") as archive:
                    member = next(
                        (
                            info
                            for info in archive.getmembers()
                            if info.isfile() and os.path.basename(info.name) == "sing-box"
                        ),
                        None,
                    )
                    if member is None:
                        raise RuntimeError("sing-box binary was not found inside the archive")
                    source = archive.extractfile(member)
                    if source is None:
                        raise RuntimeError("sing-box binary could not be extracted")
                    with source, open(extracted_path, "wb") as target:
                        shutil.copyfileobj(source, target)
                os.chmod(extracted_path, 0o755)
                ok, reason = binary_works(extracted_path)
                if not ok:
                    raise RuntimeError(f"downloaded sing-box cannot run: {reason}")
                _install_binary(extracted_path, SINGBOX_BIN)
            logging.info("sing-box ready: %s", SINGBOX_BIN)
            return True
        except Exception as exc:
            errors.append(f"{os.path.basename(url)}: {exc}")
            logging.warning("sing-box build failed: %s: %s", os.path.basename(url), exc)
    logging.error("Failed to prepare sing-box binary: %s", "; ".join(errors))
    return False


def core_status() -> dict:
    return {
        "xray": {
            "path": XRAY_BIN,
            "ready": is_ready(XRAY_BIN),
            "url": xray_url() if _machine() in XRAY_ASSETS else None,
        },
        "singbox": {
            "path": SINGBOX_BIN,
            "ready": is_ready(SINGBOX_BIN),
            "url": singbox_url() if _machine() in SINGBOX_ASSETS else None,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Prepare Xray-core and sing-box binaries for Bunker Auto-Engine."
    )
    parser.add_argument(
        "--core",
        choices=("all", "xray", "singbox"),
        default="all",
        help="which core to prepare (default: all)",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        stream=sys.stdout,
    )
    ok = True
    if args.core in ("all", "xray"):
        ok = ensure_xray() and ok
    if args.core in ("all", "singbox"):
        ok = ensure_singbox() and ok
    print("Core preparation completed." if ok else "Core preparation finished with errors.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
