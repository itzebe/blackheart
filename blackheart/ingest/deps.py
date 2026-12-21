"""Vendor a Solidity project's declared npm dependencies for its declarations.

A program's repository rarely carries the libraries its contracts import:
``@openzeppelin/contracts``, ``@solarity/solidity-lib``, ``@uniswap/v3-core``
are declared in ``package.json`` and installed at build time. The model reads
the tree as it stands, so every base class, constant and interface behind those
imports was an unresolved identifier -- which is why a real protocol's contracts
synthesised to a third of their operations and a mission could never certify
them.

This module fetches exactly what the project declares, from the public npm
registry, and keeps **only the Solidity sources** under ``vendor/npm/``. It is a
declaration source, not a target: the pipeline screens the program's own
contracts and reads the vendored ones only to resolve a base class.

Four rules are load-bearing:

* **The declared version is honoured.** A range is resolved against the
  registry's published versions; an unresolvable range is a named gap, never a
  guess at ``latest``.
* **The tarball is verified.** npm publishes ``dist.integrity``; a mismatch
  refuses the package instead of extracting it.
* **Nothing is executed.** Only ``.sol`` members are written, and a member path
  that is absolute or climbs out of the package is refused.
* **A failure is a gap.** A package that cannot be fetched leaves the tree
  without it and is named in ``gaps``, so the run reports a partial model rather
  than a clean one.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import tarfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

__all__ = [
    "DEFAULT_REGISTRY",
    "DependencyVendor",
    "SOLDEER_INSTALL_DIR",
    "SOLDEER_LOCK",
    "SoldeerDependency",
    "VENDOR_PREFIX",
    "VendoredPackage",
    "declared_dependencies",
    "declared_soldeer_dependencies",
    "select_version",
    "vendor_soldeer_dependencies",
    "vendor_solidity_dependencies",
]

DEFAULT_REGISTRY = "https://registry.npmjs.org"
#: Where the vendored sources land, relative to the project root. ``load_source_tree``
#: reads it (it is not a build directory), and the pipeline never screens it.
VENDOR_PREFIX = "vendor/npm"
#: Foundry's Soldeer package manager pins its archives in ``soldeer.lock`` and
#: installs them under ``dependencies/<name>-<version>/``, which is exactly what
#: the project's own ``foundry.toml`` remappings point at.
SOLDEER_LOCK = "soldeer.lock"
SOLDEER_INSTALL_DIR = "dependencies"

_MAX_PACKAGE_BYTES = 64 * 1024 * 1024
_MAX_METADATA_BYTES = 32 * 1024 * 1024

_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")
_COMPARATOR_RE = re.compile(r"^(>=|<=|>|<|=|\^|~)?\s*v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?$")


@dataclass(frozen=True)
class VendoredPackage:
    name: str
    requested: str
    version: str = ""
    tarball: str = ""
    integrity: str = ""
    sha256: str = ""
    files: int = 0
    bytes: int = 0
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error and self.files > 0

    def to_dict(self) -> dict:
        return {"name": self.name, "requested": self.requested,
                "version": self.version, "tarball": self.tarball,
                "integrity": self.integrity, "sha256": self.sha256,
                "files": self.files, "bytes": self.bytes, "error": self.error}


@dataclass
class DependencyVendor:
    root: str = ""
    manifest: str = ""
    dest: str = ""
    packages: list[VendoredPackage] = field(default_factory=list)
    solidity_files: int = 0
    digest: str = ""
    gaps: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return bool(self.solidity_files) and not self.gaps

    @property
    def names(self) -> list[str]:
        return [p.name for p in self.packages if p.ok]

    def to_dict(self) -> dict:
        return {"root": self.root, "manifest": self.manifest, "dest": self.dest,
                "packages": [p.to_dict() for p in self.packages],
                "solidity_files": self.solidity_files, "digest": self.digest,
                "gaps": list(self.gaps), "skipped": list(self.skipped)}


def _version_tuple(text: str) -> Optional[tuple[int, int, int, str]]:
    match = _VERSION_RE.match(text.strip())
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)),
            match.group(4) or "")


def _cmp(left: tuple, right: tuple) -> int:
    return (left[:3] > right[:3]) - (left[:3] < right[:3])


def _bounds(spec: str) -> Optional[tuple[Optional[tuple], Optional[tuple]]]:
    """``(low, high)`` from one comparator, ``high`` exclusive."""
    match = _COMPARATOR_RE.match(spec.strip())
    if match is None:
        return None
    operator = match.group(1) or "="
    major = int(match.group(2))
    minor_text = match.group(3)
    patch_text = match.group(4)
    minor = 0 if minor_text in (None, "x", "*") else int(minor_text)
    patch = 0 if patch_text in (None, "x", "*") else int(patch_text)
    base = (major, minor, patch, "")
    if operator in ("^", "~"):
        if operator == "^":
            if major > 0:
                upper = (major + 1, 0, 0, "")
            elif minor > 0:
                upper = (0, minor + 1, 0, "")
            else:
                upper = (0, 0, patch + 1, "")
        else:
            upper = (major, minor + 1, 0, "")
        return base, upper
    if operator == "=":
        if minor_text in (None, "x", "*") or patch_text in (None, "x", "*"):
            upper = (major + 1, 0, 0, "") if minor_text in (None, "x", "*") \
                else (major, minor + 1, 0, "")
            return base, upper
        return base, (major, minor, patch + 1, "")
    if operator == ">=":
        return base, None
    if operator == ">":
        return (major, minor, patch + 1, ""), None
    if operator == "<":
        return None, base
    if operator == "<=":
        return None, (major, minor, patch + 1, "")
    return None


def select_version(spec: str, versions: list[str]) -> Optional[str]:
    """The highest published version satisfying ``spec``, or ``None``.

    Supports an exact version, ``^``, ``~``, ``>=``/``>``/``<=``/``<``, ``x``
    wildcards, a space-separated conjunction and ``||`` alternatives. A spec
    outside that grammar is unresolved -- never read as "latest".
    """
    wanted = (spec or "").strip()
    candidates = [(v, t) for v in versions
                  if (t := _version_tuple(v)) is not None and not t[3]]
    if not candidates:
        return None
    if wanted in ("", "*", "latest", "x"):
        return max(candidates, key=lambda pair: pair[1])[0]
    best: Optional[tuple] = None
    best_name: Optional[str] = None
    for alternative in wanted.split("||"):
        bounds: list[tuple[Optional[tuple], Optional[tuple]]] = []
        for part in alternative.split():
            parsed = _bounds(part)
            if parsed is None:
                bounds = []
                break
            bounds.append(parsed)
        if not bounds:
            continue
        for version, value in candidates:
            if all((low is None or _cmp(value, low) >= 0)
                   and (high is None or _cmp(value, high) < 0)
                   for low, high in bounds):
                if best is None or _cmp(value, best) > 0:
                    best, best_name = value, version
    return best_name


def declared_dependencies(root: str | Path, *, include_dev: bool = False
                          ) -> tuple[dict[str, str], str]:
    """``({name: range}, manifest_path)`` from the project's ``package.json``."""
    base = Path(root)
    for candidate in (base / "package.json",):
        if not candidate.is_file():
            continue
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}, ""
        declared: dict[str, str] = {}
        for section in ("dependencies",) + (("devDependencies",) if include_dev else ()):
            for name, spec in (data.get(section) or {}).items():
                if isinstance(name, str) and isinstance(spec, str):
                    declared.setdefault(name, spec)
        return declared, str(candidate)
    return {}, ""


def _default_fetch(url: str, *, timeout: float = 60.0) -> bytes:
    request = urllib.request.Request(
        url, headers={"Accept": "application/json", "User-Agent": "blackheart-deps"})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        return response.read()


def _verify(data: bytes, integrity: str, shasum: str) -> str:
    """Raise ``ValueError`` unless ``data`` matches npm's published digest."""
    if integrity:
        for token in integrity.split():
            algorithm, _, encoded = token.partition("-")
            if not encoded:
                continue
            digest = hashlib.new(algorithm, data).digest()
            if base64.b64encode(digest).decode("ascii") != encoded:
                raise ValueError(f"integrity mismatch ({algorithm})")
            return token
        raise ValueError("unsupported integrity format")
    if shasum:
        if hashlib.sha1(data).hexdigest() != shasum:  # noqa: S324 - npm's own field
            raise ValueError("shasum mismatch")
        return f"sha1-{shasum}"
    raise ValueError("the registry published no integrity digest")


def _safe_members(archive: tarfile.TarFile) -> list[tarfile.TarInfo]:
    members = []
    for member in archive.getmembers():
        if not member.isfile() or not member.name.endswith(".sol"):
            continue
        name = member.name
        # A member that is absolute or climbs out is refused, never rewritten:
        # ``lstrip("./")`` silently turned ``../../evil.sol`` into ``evil.sol``
        # and accepted a hostile archive instead of naming it.
        if name.startswith("/") or ".." in Path(name).parts:
            continue
        if name.startswith("./"):
            name = name[2:]
        if not name:
            continue
        members.append(member)
    return members


@dataclass(frozen=True)
class SoldeerDependency:
    """One pinned archive from ``soldeer.lock``."""

    name: str
    version: str
    url: str
    checksum: str

    def to_dict(self) -> dict:
        return {"name": self.name, "version": self.version,
                "url": self.url, "checksum": self.checksum}


def declared_soldeer_dependencies(root: str | Path
                                  ) -> tuple[list[SoldeerDependency], str]:
    """``([deps], lock_path)`` from Foundry's ``soldeer.lock``.

    The lock pins each archive by URL *and* SHA-256, which is what makes a
    dependency reproducible without running ``forge``. An entry missing a name,
    an HTTPS url or a checksum is dropped rather than guessed at.
    """
    lock = Path(root) / SOLDEER_LOCK
    if not lock.is_file():
        return [], ""
    try:
        data = tomllib.loads(lock.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return [], str(lock)
    out: list[SoldeerDependency] = []
    for entry in data.get("dependencies") or []:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        url = entry.get("url")
        checksum = entry.get("checksum")
        version = entry.get("version", "")
        if not (isinstance(name, str) and name
                and isinstance(url, str) and url
                and isinstance(checksum, str) and checksum):
            continue
        out.append(SoldeerDependency(name=name, version=str(version),
                                     url=url, checksum=checksum.lower()))
    return out, str(lock)


def _archive_members(data: bytes) -> list[tuple[str, bytes]]:
    """``(relative_path, bytes)`` for every Solidity member of a tar or zip archive."""
    out: list[tuple[str, bytes]] = []
    if data[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if info.is_dir() or not info.filename.endswith(".sol"):
                    continue
                name = info.filename
                if name.startswith("/") or ".." in Path(name).parts:
                    continue
                if name.startswith("./"):
                    name = name[2:]
                if name:
                    out.append((name, archive.read(info)))
        return out
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
        for member in _safe_members(archive):
            handle = archive.extractfile(member)
            if handle is not None:
                out.append((member.name, handle.read()))
    return out


def _package_dir_name(dep: SoldeerDependency) -> str:
    """``dependencies/@openzeppelin-contracts-5.4.0`` -- Foundry's own layout."""
    base = dep.name.replace("/", "-")
    return f"{base}-{dep.version}" if dep.version else base


def vendor_soldeer_dependencies(
    root: str | Path,
    *,
    dest: str = SOLDEER_INSTALL_DIR,
    fetch: Optional[Callable[[str], bytes]] = None,
    max_package_bytes: int = _MAX_PACKAGE_BYTES,
) -> DependencyVendor:
    """Fetch every ``soldeer.lock`` archive into ``dependencies/<name>-<version>/``.

    Four rules match the npm path: the pinned URL is honoured (HTTPS only), the
    archive is verified against the lock's SHA-256 before anything is written,
    only ``.sol`` members land on disk, and a failure is a named gap. The layout
    is Foundry's, so the project's own ``foundry.toml`` remappings resolve the
    bases the model was missing.
    """
    base = Path(root)
    record = DependencyVendor(root=str(base))
    declared, manifest = declared_soldeer_dependencies(base)
    record.manifest = manifest
    if not declared:
        return record
    target = base / dest
    record.dest = str(target)
    get = fetch or _default_fetch
    digest = hashlib.sha256()

    for dep in declared:
        package = VendoredPackage(name=dep.name, requested=dep.version)
        try:
            if not dep.url.startswith("https://"):
                raise ValueError("a Soldeer dependency must be pinned to an HTTPS archive")
            data = get(dep.url)
            if len(data) > max_package_bytes:
                raise ValueError(f"archive larger than {max_package_bytes} bytes")
            sha = hashlib.sha256(data).hexdigest()
            if sha != dep.checksum:
                raise ValueError(f"checksum mismatch (sha256 {sha[:16]}...)")
            members = _archive_members(data)
            if not members:
                raise ValueError("the archive carries no Solidity sources")
            package_dir = target / _package_dir_name(dep)
            written = 0
            for name, payload in members:
                out = package_dir / name
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(payload)
                written += 1
                digest.update(name.encode("utf-8"))
                digest.update(payload)
            package = VendoredPackage(
                name=dep.name, requested=dep.version, version=dep.version,
                tarball=dep.url, sha256=sha, files=written, bytes=len(data))
            record.solidity_files += written
        except (ValueError, OSError, urllib.error.URLError,
                tarfile.TarError, zipfile.BadZipFile) as exc:
            package = VendoredPackage(name=dep.name, requested=dep.version,
                                      error=str(exc)[:300])
            record.gaps.append(f"{dep.name}: {package.error}")
        record.packages.append(package)

    record.digest = digest.hexdigest() if record.solidity_files else ""
    return record


def vendor_solidity_dependencies(
    root: str | Path,
    *,
    include_dev: bool = False,
    dest: str = VENDOR_PREFIX,
    registry: str = DEFAULT_REGISTRY,
    fetch: Optional[Callable[[str], bytes]] = None,
    cache_dir: Optional[str | Path] = None,
    max_package_bytes: int = _MAX_PACKAGE_BYTES,
) -> DependencyVendor:
    """Fetch every declared dependency and keep its ``.sol`` sources under ``dest``."""
    base = Path(root)
    record = DependencyVendor(root=str(base))
    declared, manifest = declared_dependencies(base, include_dev=include_dev)
    record.manifest = manifest
    if not declared:
        return record
    target = base / dest
    record.dest = str(target)
    get = fetch or _default_fetch
    cache = Path(cache_dir or Path.home() / ".blackheart" / "deps")
    digest = hashlib.sha256()

    for name, spec in sorted(declared.items()):
        package = VendoredPackage(name=name, requested=spec)
        try:
            metadata_url = f"{registry}/{urllib.parse.quote(name, safe='@')}"
            metadata = json.loads(get(metadata_url).decode("utf-8"))
            versions = list((metadata.get("versions") or {}).keys())
            version = select_version(spec, versions)
            if version is None:
                raise ValueError(f"no published version satisfies {spec!r}")
            info = (metadata.get("versions") or {}).get(version) or {}
            dist = info.get("dist") or {}
            tarball_url = dist.get("tarball") or ""
            if not tarball_url.startswith("https://"):
                raise ValueError("the registry published no HTTPS tarball")
            cached = cache / name.replace("/", "__") / f"{version}.tgz"
            if cached.is_file():
                data = cached.read_bytes()
            else:
                data = get(tarball_url)
                cached.parent.mkdir(parents=True, exist_ok=True)
                cached.write_bytes(data)
            if len(data) > max_package_bytes:
                raise ValueError(f"tarball larger than {max_package_bytes} bytes")
            integrity = _verify(data, dist.get("integrity") or "",
                                dist.get("shasum") or "")
            written = 0
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                for member in _safe_members(archive):
                    relative = Path(member.name.lstrip("./")).parts
                    if relative and relative[0] == "package":
                        relative = relative[1:]
                    if not relative:
                        continue
                    out = target / name / Path(*relative)
                    payload = archive.extractfile(member)
                    if payload is None:
                        continue
                    content = payload.read()
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(content)
                    digest.update(out.relative_to(base).as_posix().encode("utf-8"))
                    digest.update(b"\0")
                    digest.update(content)
                    digest.update(b"\0")
                    written += 1
            package = VendoredPackage(
                name=name, requested=spec, version=version, tarball=tarball_url,
                integrity=integrity, sha256=hashlib.sha256(data).hexdigest(),
                files=written, bytes=len(data))
            record.solidity_files += written
            if not written:
                record.skipped.append(f"{name}@{version}: no Solidity sources")
        except (ValueError, KeyError, OSError, urllib.error.URLError,
                json.JSONDecodeError, tarfile.TarError) as exc:
            package = VendoredPackage(name=name, requested=spec, error=str(exc)[:300])
            record.gaps.append(f"{name}: {package.error}")
        record.packages.append(package)

    record.digest = digest.hexdigest() if record.solidity_files else ""
    return record


def is_vendored_path(path: str) -> bool:
    """True for a source that arrived from :func:`vendor_solidity_dependencies`.

    The marker is matched as a path component pair anywhere in the path, because
    the scanners hand over absolute paths (``/tmp/target/vendor/npm/...``) as
    well as root-relative ones, and a prefix-only test missed every absolute one.
    """
    parts = (path or "").replace("\\", "/").split("/")
    if any(parts[i] == "vendor" and parts[i + 1] in {"npm", "soldeer"}
           for i in range(len(parts) - 1)):
        return True
    # Foundry's Soldeer installs every declared package under ``dependencies/``.
    return "dependencies" in parts[:-1]
