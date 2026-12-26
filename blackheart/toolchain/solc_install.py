"""Fetch a pinned solc release from the official compiler registry.

A verified deployment can only be *bound* to its source when the source is
recompiled with the compiler it was built with. The previous behaviour stopped at
``NO_COMPILER`` with a ``solc-select install`` remedy, which made a deployment
look ``STALE_SOURCE`` on a host that simply lacked the version -- a human in the
loop for every historical contract.

This module closes that gap the same way the rest of the toolchain is closed:
the release is fetched from ``binaries.soliditylang.org`` (the official Solidity
release registry, the same one ``solc-select``/``svm`` use), its **SHA-256 is
verified against the registry's own manifest** before the binary is made
executable, and the result is installed under a versioned name so the compiler
resolver finds it in later processes. An unreachable registry, an unknown
version or a hash mismatch is an honest failure, never a silent skip.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import stat
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Callable, Optional

REGISTRY = "https://binaries.soliditylang.org"

#: Where an installed compiler is written. Versioned names, so the resolver's
#: name-based version detection works without running the binary.
HOME_ENV = "BLACKHEART_SOLC_HOME"
DEFAULT_HOME = "~/.blackheart/bin"

#: ``BLACKHEART_SOLC_INSTALL=off`` is the kill switch (used by the test suite so
#: no test ever reaches the network by accident).
POLICY_ENV = "BLACKHEART_SOLC_INSTALL"


class SolcInstallError(RuntimeError):
    """A compiler could not be fetched or failed its own integrity check."""


def platform_key() -> str:
    """The registry's platform name for this host, e.g. ``linux-amd64``."""
    machine = platform.machine().lower()
    arch = "arm64" if machine in ("arm64", "aarch64") else "amd64"
    if sys.platform.startswith("linux"):
        return f"linux-{arch}"
    if sys.platform == "darwin":
        return f"macosx-{arch}"
    if sys.platform.startswith("win"):
        return "windows-amd64"
    raise SolcInstallError(f"no solc release for this platform: {sys.platform}")


def install_policy() -> bool:
    """Whether a missing compiler may be fetched automatically.

    Default **on**: driving a target to a bound deployment must not need a human.
    Set ``BLACKHEART_SOLC_INSTALL=off`` to make a missing compiler a hard
    ``NO_COMPILER`` again (the test suite does this so it stays hermetic).
    """
    raw = os.environ.get(POLICY_ENV, "").strip().lower()
    if not raw:
        return True
    return raw not in ("0", "off", "no", "false")


def install_dir() -> Path:
    raw = os.environ.get(HOME_ENV) or DEFAULT_HOME
    return Path(os.path.expanduser(raw))


def _get(url: str, timeout: int) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "blackheart-solc"})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - https only
        return response.read()


def fetch_manifest(platform_name: str = "", *, timeout: int = 30,
                   downloader: Optional[Callable[[str, int], bytes]] = None,
                   use_cache: bool = True) -> dict:
    """The registry's release manifest for this platform (cached on disk)."""
    plat = platform_name or platform_key()
    cache = install_dir().parent / "solc" / f"list-{plat}.json"
    if use_cache and cache.is_file():
        try:
            payload = json.loads(cache.read_text(encoding="utf-8"))
            if isinstance(payload, dict) and payload.get("builds"):
                return payload
        except (OSError, ValueError):
            pass
    url = f"{REGISTRY}/{plat}/list.json"
    fetch = downloader or _get
    try:
        raw = fetch(url, timeout)
    except Exception as exc:  # noqa: BLE001 -- an unreachable registry is a result
        raise SolcInstallError(f"could not read {url}: {exc}") from exc
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise SolcInstallError(f"{url} returned an unreadable manifest: {exc}") from exc
    if not isinstance(payload, dict) or not payload.get("builds"):
        raise SolcInstallError(f"{url} returned no builds")
    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(payload), encoding="utf-8")
    except OSError:
        pass
    return payload


def resolve_release(version: str, manifest: dict) -> dict:
    """The manifest entry for ``version`` (``0.4.19`` or ``0.4.19+commit.x``)."""
    wanted = version.strip().lstrip("v")
    base = wanted.split("+")[0]
    builds = manifest.get("builds") or []
    for build in builds:
        if not isinstance(build, dict):
            continue
        if str(build.get("version", "")) == base:
            if "+" not in wanted or wanted == str(build.get("version", "")) \
                    or wanted in str(build.get("path", "")):
                return build
    raise SolcInstallError(
        f"solc {base} is not in the registry manifest for "
        f"{manifest.get('platform', platform_key())}")


def svm_root() -> Path:
    """Where Foundry's solc manager keeps its releases (``$SVM_HOME`` or ~/.svm)."""
    raw = os.environ.get("SVM_HOME")
    return Path(raw).expanduser() if raw else Path.home() / ".svm"


def link_into_svm(binary: Path, version: str, *,
                  root: Optional[Path] = None) -> Optional[Path]:
    """Expose a verified compiler at ``<svm>/<version>/solc-<version>``.

    ``forge`` resolves a pinned compiler through ``svm``, never through ``PATH``,
    so a project whose ``foundry.toml`` pins ``0.8.26`` failed with *"can't
    install missing solc 0.8.26 in offline mode"* on a host where that compiler
    was installed and SHA-256 verified. A symlink (a copy when symlinks are not
    permitted) makes the pinned compiler visible to every Foundry run. Returns
    the materialised path, or ``None`` when it could not be written -- a caller
    reports that and never claims the compiler is available to forge.
    """
    target_dir = Path(root) if root is not None else svm_root() / str(version)
    if root is not None:
        target_dir = Path(root) / str(version)
    final = target_dir / f"solc-{version}"
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        if final.is_symlink() or final.exists():
            final.unlink()
        try:
            final.symlink_to(binary)
        except OSError:
            import shutil as _shutil

            _shutil.copy2(binary, final)
    except OSError:
        return None
    return final


def install_solc(version: str, *, dest_dir: Optional[Path] = None,
                 timeout: int = 120,
                 downloader: Optional[Callable[[str, int], bytes]] = None,
                 manifest: Optional[dict] = None,
                 verify_binary: bool = True,
                 link_svm: bool = True) -> Path:
    """Fetch, verify and install one solc release; return the binary path."""
    plat = platform_key()
    data = manifest if manifest is not None else fetch_manifest(plat, timeout=timeout,
                                                               downloader=downloader)
    build = resolve_release(version, data)
    path = str(build.get("path") or "")
    expected = str(build.get("sha256") or "").lower()
    if expected.startswith("0x"):
        expected = expected[2:]
    if not path or not expected:
        raise SolcInstallError(f"registry entry for solc {version} has no path/sha256")
    url = f"{REGISTRY}/{plat}/{path}"
    fetch = downloader or _get
    try:
        payload = fetch(url, timeout)
    except Exception as exc:  # noqa: BLE001
        raise SolcInstallError(f"could not download {url}: {exc}") from exc
    digest = hashlib.sha256(payload).hexdigest()
    if digest != expected:
        raise SolcInstallError(
            f"sha256 mismatch for {url}: expected {expected}, got {digest}; "
            "the binary was not installed")
    target_dir = Path(dest_dir) if dest_dir else install_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    name = f"solc-{str(build.get('version') or version)}"
    final = target_dir / name
    handle, temp_name = tempfile.mkstemp(prefix=name + ".", dir=target_dir)
    try:
        with os.fdopen(handle, "wb") as fh:
            fh.write(payload)
        os.chmod(temp_name, os.stat(temp_name).st_mode | stat.S_IXUSR
                 | stat.S_IXGRP | stat.S_IXOTH)
        os.replace(temp_name, final)
    except OSError as exc:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise SolcInstallError(f"could not install {final}: {exc}") from exc
    if verify_binary:
        try:
            result = subprocess.run([str(final), "--version"], capture_output=True,
                                    text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            raise SolcInstallError(f"{final} did not run: {exc}") from exc
        reported = (result.stdout or "") + (result.stderr or "")
        if str(build.get("version") or "") not in reported:
            raise SolcInstallError(
                f"{final} reports {reported.strip()[:120]!r}, not "
                f"{build.get('version')}")
    if link_svm:
        link_into_svm(final, str(build.get("version") or version))
    return final


def ensure_solc(version: str, *, timeout: int = 120,
                downloader: Optional[Callable[[str, int], bytes]] = None
                ) -> tuple[str, str]:
    """Install ``version`` if needed, returning ``(path, "")`` or ``("", reason)``.

    Never raises: a missing compiler is reported to the caller, which records it
    as ``NO_COMPILER`` with the download's own reason.
    """
    try:
        path = install_solc(version, timeout=timeout, downloader=downloader)
    except SolcInstallError as exc:
        return "", str(exc)
    except Exception as exc:  # noqa: BLE001 -- the caller records, not crashes
        return "", f"{type(exc).__name__}: {exc}"
    return str(path), ""
