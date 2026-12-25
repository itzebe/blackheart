"""Install a language toolchain from its official, pinned GitHub release.

The remote-only toolchains (scarb, starknet-foundry, aptos, sui) were installed
by a ``curl | bash`` installer, which the safety floor refuses to run without
``BLACKHEART_ALLOW_REMOTE_INSTALLER`` -- so on a Cairo / Starknet / Aptos / Sui
tree the run reported ``NOT_INSTALLED`` until a human ran the script. They also
ship as official GitHub release archives, so the same trust decision
``engines bootstrap`` and :mod:`blackheart.toolchain.solc_install` already make
can provision them with **no shell pipe and no consent gate**: download the
pinned archive over HTTPS, verify its SHA-256 against the release's own digest,
extract it, link the binary into ``~/.blackheart/bin``, and re-resolve.

A host with no release for its platform, an unreachable release, a hash mismatch
or an archive without the expected binary is an honest failure, never a silent
"installed".
"""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

#: Where a linked binary is written so ``resolve_tool`` finds it later.
BIN_ROOT = Path.home() / ".blackheart" / "bin"


def platform_key() -> str:
    """The release-platform name for this host, e.g. ``linux-x86_64``."""
    machine = platform.machine().lower()
    arch = "aarch64" if machine in ("aarch64", "arm64") else "x86_64"
    if sys.platform.startswith("linux"):
        system = "linux"
    elif sys.platform == "darwin":
        system = "darwin"
    elif sys.platform.startswith("win"):
        system = "windows"
    else:
        system = sys.platform
    return f"{system}-{arch}"


@dataclass(frozen=True)
class ReleaseSpec:
    """A pinned toolchain release: the archive per platform and its SHA-256."""

    name: str
    repo: str
    tag: str
    binary: str
    archive: str  # "tar" or "zip"
    assets: dict  # platform_key -> (filename, sha256hex)

    def url(self, platform_name: str) -> str:
        filename, _sha = self.assets[platform_name]
        return (f"https://github.com/{self.repo}/releases/download/"
                f"{self.tag}/{filename}")


#: Pinned, SHA-256-verified official releases. The digest is GitHub's own
#: per-asset ``digest`` (sha256:<hex>) for that exact file.
RELEASE_DOWNLOADS: dict[str, ReleaseSpec] = {
    "scarb": ReleaseSpec(
        "scarb", "software-mansion/scarb", "v2.22.0", "scarb", "tar",
        {
            "linux-x86_64": (
                "scarb-v2.22.0-x86_64-unknown-linux-gnu.tar.gz",
                "f843978ef990c7a5cdee52a7914846d002c303fc910a0deaf6f99fba07cdc9c9"),
        }),
    "snforge": ReleaseSpec(
        "snforge", "foundry-rs/starknet-foundry", "v0.65.0", "snforge", "tar",
        {
            "linux-x86_64": (
                "starknet-foundry-v0.65.0-x86_64-unknown-linux-gnu.tar.gz",
                "fcc34cdaa18d3c8898d6413463bac9b8df012200052eea1ec62600dcf930d994"),
        }),
    "aptos": ReleaseSpec(
        "aptos", "aptos-labs/aptos-core", "aptos-cli-v9.7.0", "aptos", "zip",
        {
            "linux-x86_64": (
                "aptos-cli-9.7.0-Linux-x86_64.zip",
                "dc75cbd6f60c98201e1f17d1ea0e431c8fb9d89e43b1b595debe0f20f6a5a787"),
        }),
    "sui": ReleaseSpec(
        "sui", "MystenLabs/sui", "mainnet-v1.86.1", "sui", "tar",
        {
            "linux-x86_64": (
                "sui-mainnet-v1.86.1-ubuntu-x86_64.tgz",
                "9a632333709e0b61703e0cf63def76082ebec2b14dbc33aedf734107d41139f0"),
        }),
}

#: The provisioning registry names "starknet foundry" for the same tool whose
#: executable is ``snforge``; both must resolve to one spec.
RELEASE_ALIASES: dict[str, str] = {
    "starknet foundry": "snforge",
}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download(url: str, dest: Path, timeout: int) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "blackheart"})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - https
        with dest.open("wb") as out:
            shutil.copyfileobj(response, out, length=1 << 20)


def _safe_members(names: list[str]) -> None:
    for name in names:
        target = os.path.normpath(name)
        if target.startswith("..") or os.path.isabs(target):
            raise ValueError(f"unsafe path in release archive: {name}")


def _extract(archive: Path, kind: str, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    if kind == "zip":
        with zipfile.ZipFile(archive) as zf:
            names = zf.namelist()
            _safe_members(names)
            zf.extractall(dest)
        return
    with tarfile.open(archive, "r:*") as tf:
        names = tf.getnames()
        _safe_members(names)
        # ``filter="data"`` refuses absolute/.. members and device files.
        tf.extractall(dest, filter="data")


def _find_binary(root: Path, name: str) -> Optional[Path]:
    """The extracted file named ``name`` that looks executable (no suffix)."""
    candidates = [p for p in root.rglob(name) if p.is_file()]
    for path in candidates:
        if path.name == name:
            return path
    return None


def _link(binary: Path, name: str, bin_root: Path) -> Path:
    bin_root.mkdir(parents=True, exist_ok=True)
    target = bin_root / name
    try:
        if target.exists() or target.is_symlink():
            target.unlink()
        target.symlink_to(binary)
    except OSError:
        shutil.copy2(binary, target)
        target.chmod(0o755)
    return target


def install_release(name: str, *, downloader: Optional[Callable[[str, Path, int], None]] = None,
                    resolver: Optional[Callable[[str], Optional[str]]] = None,
                    bin_root: Optional[Path] = None, timeout: int = 900) -> dict:
    """Fetch, verify, extract and link the pinned release for ``name``.

    ``downloader``/``resolver`` are injectable so the mechanism is testable
    without a network. ``installed`` is only true when the binary re-resolves.
    """
    attempts: list[dict] = []
    key = RELEASE_ALIASES.get(name.casefold(), name.casefold())
    spec = RELEASE_DOWNLOADS.get(key)
    if spec is None:
        return {"installed": False, "command": "", "binary": "", "attempts": attempts,
                "reason": f"no release recipe registered for {name}"}
    platform_name = platform_key()
    if platform_name not in spec.assets:
        return {"installed": False, "command": "", "binary": "", "attempts": attempts,
                "reason": (f"{name} publishes no release for this platform "
                           f"({platform_name}); available: {sorted(spec.assets)}")}

    filename, sha = spec.assets[platform_name]
    url = spec.url(platform_name)
    description = f"verified release {filename} (sha256 {sha[:12]}...)"
    root = bin_root or BIN_ROOT
    with tempfile.TemporaryDirectory(prefix="bh-release-") as tmp:
        tmpdir = Path(tmp)
        archive = tmpdir / filename
        try:
            (downloader or _download)(url, archive, timeout)
        except Exception as exc:  # noqa: BLE001 - a download failure is reported, not raised
            return {"installed": False, "command": description, "binary": "",
                    "attempts": attempts,
                    "reason": f"could not download {url}: {exc}"}
        attempts.append({"command": f"download {url}", "exit": 0, "detail": filename})
        if sha:
            actual = _sha256(archive)
            if actual != sha:
                return {"installed": False, "command": description, "binary": "",
                        "attempts": attempts,
                        "reason": f"SHA-256 mismatch for {filename}: {actual}"}
            attempts.append({"command": f"sha256 {filename}", "exit": 0, "detail": actual})
        # Extract into a PERSISTENT store, not the temp dir: the binary is
        # symlinked from the install root, so its target must outlive this block.
        extracted = root.parent / "releases" / spec.name / spec.tag
        if extracted.exists():
            shutil.rmtree(extracted, ignore_errors=True)
        try:
            _extract(archive, spec.archive, extracted)
        except Exception as exc:  # noqa: BLE001
            return {"installed": False, "command": description, "binary": "",
                    "attempts": attempts, "reason": f"could not extract {filename}: {exc}"}
        found = _find_binary(extracted, spec.binary)
        if found is None:
            return {"installed": False, "command": description, "binary": "",
                    "attempts": attempts,
                    "reason": f"{filename} does not contain a '{spec.binary}' binary"}
        # zip extraction does not carry the unix execute bit; set it explicitly.
        try:
            found.chmod(0o755)
        except OSError:
            pass
        target = _link(found, spec.binary, root)
        attempts.append({"command": f"link {target}", "exit": 0, "detail": spec.binary})

    resolve = resolver or _resolve
    binary = resolve(spec.binary)
    if binary is None:
        return {"installed": False, "command": description, "binary": "",
                "attempts": attempts,
                "reason": f"installed {spec.binary} but the resolver cannot find it"}
    return {"installed": True, "command": description, "binary": binary,
            "reason": "", "attempts": attempts}


def _resolve(tool: str) -> Optional[str]:
    from ..engines.solidity.base import resolve_tool

    paths = resolve_tool(tool)
    return paths.binary if paths is not None else None


__all__ = [
    "BIN_ROOT", "RELEASE_ALIASES", "RELEASE_DOWNLOADS", "ReleaseSpec",
    "install_release", "platform_key",
]
