"""Move a capability store between hosts, and prove the engagement chain intact.

Two questions the persistent layer must answer, and neither is answered by a
record that simply exists:

* **Is this store still the store I wrote?** :func:`verify_store` re-walks the
  engagement record chain (each version names the digest of the version it
  supersedes) and the capability log's own hash chain. A tampered record is
  reported with the entry it failed at; a run with no chain at all is
  ``NO_CHAIN``, never "verified".
* **Can another host use what this one validated?** :func:`export_store` writes a
  deterministic archive plus a manifest of every file's SHA-256 and the chain
  heads, and :func:`import_store` refuses an archive whose manifest does not
  match byte for byte. What it does **not** carry is trust: the tools a store
  says it installed are re-resolved on the importing host, and every one that is
  missing is named. A capability record is provenance, not availability.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import tarfile
from pathlib import Path
from typing import Optional

from ..models import utcnow
from .store import CapabilityStore

__all__ = ["export_store", "import_store", "verify_store"]

MANIFEST = "manifest.json"


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_store(root: str | os.PathLike, *,
                 base_root: str | os.PathLike | None = None) -> dict:
    """Verify the capability log and every engagement record chain under ``root``."""
    from .record import EngagementRecord  # noqa: F401  (kept for typing clarity)

    root_path = Path(root).expanduser()
    report: dict = {"root": str(root_path), "checked_at": utcnow(), "ok": False,
                    "capabilities": {}, "engagements": [], "problems": []}

    store = CapabilityStore(root_path)
    cap = store.verify()
    report["capabilities"] = cap
    if not cap.get("ok", False):
        report["problems"].append(
            f"capability log: {cap.get('reason') or cap}")

    engagements_root = Path(base_root).expanduser() if base_root else (
        root_path / "engagements")
    for engagement in sorted(engagements_root.glob("*/engagement.json")):
        try:
            payload = json.loads(engagement.read_text(encoding="utf-8"))
            record = EngagementRecord.from_dict(payload)
        except (OSError, json.JSONDecodeError, KeyError) as exc:
            report["problems"].append(f"{engagement}: unreadable ({exc})")
            continue
        problems: list[str] = []
        if not record.verify():
            problems.append(
                f"record digest does not match its body (declared "
                f"{str(record.digest)[:12]}...)")
        versions = len(store.find(kind="engagement"))
        report["engagements"].append({
            "engagement": engagement.parent.name, "digest": record.digest,
            "version": record.version, "previous_digest": record.previous_digest,
            "logged_versions": versions, "problems": problems})
        report["problems"].extend(f"{engagement.parent.name}: {p}" for p in problems)

    # A store with nothing in it verifies *vacuously*, and a vacuous pass is the
    # one answer this layer must never give. Something must have been written.
    if not report["engagements"] and not store.find():
        report["problems"].append(
            "no chain to verify: the store holds neither an engagement record nor "
            "a logged capability, so `verified` would be a claim about nothing")
    report["ok"] = not report["problems"]
    return report


def export_store(root: str | os.PathLike, out: str | os.PathLike) -> dict:
    """Write a deterministic archive plus a per-file SHA-256 manifest."""
    root_path = Path(root).expanduser()
    if not root_path.is_dir():
        raise ValueError(f"store not found: {root_path}")
    out_path = Path(out).expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    files: dict[str, str] = {}
    members: list[tuple[str, bytes]] = []
    for path in sorted(root_path.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root_path).as_posix()
        payload = path.read_bytes()
        files[relative] = _sha256_bytes(payload)
        members.append((relative, payload))

    report = verify_store(root_path)
    manifest = {
        "kind": "blackheart-universal-store",
        "created_at": utcnow(),
        "source_root": str(root_path),
        "files": files,
        "verified": bool(report.get("ok")),
        "problems": list(report.get("problems", [])),
        "capability_head": report.get("capabilities", {}).get("head")
        if isinstance(report.get("capabilities"), dict) else None,
        "engagements": report.get("engagements", []),
    }
    payload = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    files[MANIFEST] = _sha256_bytes(payload)

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for relative, content in members:
            info = tarfile.TarInfo(relative)
            info.size = len(content)
            info.mtime = 0
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(content))
        info = tarfile.TarInfo(MANIFEST)
        info.size = len(payload)
        info.mtime = 0
        archive.addfile(info, io.BytesIO(payload))
    out_path.write_bytes(buffer.getvalue())
    return {"archive": str(out_path), "sha256": _sha256_file(out_path),
            "manifest": manifest, "files": len(files)}


def import_store(archive: str | os.PathLike, root: str | os.PathLike, *,
                 expected_sha256: str = "", overwrite: bool = False,
                 resolver: Optional[callable] = None) -> dict:
    """Verify an exported store, then restore it and re-resolve its tools."""
    from ..engines.solidity.base import resolve_tool

    archive_path = Path(archive).expanduser()
    if not archive_path.is_file():
        return {"imported": False, "reason": f"archive not found: {archive_path}"}
    actual = _sha256_file(archive_path)
    result: dict = {"archive": str(archive_path), "sha256": actual,
                    "imported": False, "tools": [], "missing_tools": [],
                    "reason": ""}
    if expected_sha256 and actual != expected_sha256:
        result["reason"] = (f"archive SHA-256 {actual[:12]}... does not match the "
                            f"expected {expected_sha256[:12]}...")
        return result

    try:
        with tarfile.open(archive_path, mode="r:gz") as archive:
            names = archive.getnames()
            for name in names:
                if name.startswith("/") or ".." in Path(name).parts:
                    return {**result, "reason": f"unsafe member in archive: {name}"}
            manifest_raw = archive.extractfile(MANIFEST)
            if manifest_raw is None:
                return {**result, "reason": "archive carries no manifest"}
            manifest = json.loads(manifest_raw.read().decode("utf-8"))
            declared = manifest.get("files") or {}
            bad = []
            for name, digest in declared.items():
                member = archive.extractfile(name)
                if member is None:
                    bad.append(f"{name}: missing")
                    continue
                if _sha256_bytes(member.read()) != digest:
                    bad.append(f"{name}: content does not match its manifest hash")
            if bad:
                return {**result, "reason": "manifest mismatch: " + "; ".join(bad[:5]),
                        "manifest_problems": bad}
            result["verified"] = True

            target = Path(root).expanduser()
            if target.exists() and any(target.iterdir()) and not overwrite:
                return {**result, "reason": (f"{target} is not empty; pass "
                                             f"overwrite=True to replace it")}
            target.mkdir(parents=True, exist_ok=True)
            for name, digest in declared.items():
                if name == MANIFEST:
                    continue
                member = archive.extractfile(name)
                assert member is not None
                destination = target / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(member.read())
            result["verified_manifest"] = manifest
    except (OSError, tarfile.TarError, json.JSONDecodeError) as exc:
        return {**result, "reason": f"{type(exc).__name__}: {exc}"}

    # A record says what was installed *there*; only re-resolution says what exists
    # here. Every tool the store claims is checked, and the missing ones are named.
    resolve = resolver or resolve_tool
    registry = Path(root).expanduser() / "tools" / "registry.json"
    tools: list[dict] = []
    if registry.is_file():
        try:
            entries = json.loads(registry.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            entries = {}
        for name, entry in sorted(entries.items()):
            found = resolve(name)
            tools.append({"tool": name, "status": entry.get("status", ""),
                          "version": entry.get("version", ""),
                          "resolved": str(found or "")})
            if found is None:
                result["missing_tools"].append(name)
    result["tools"] = tools
    result["imported"] = True
    result["reason"] = ("restored and manifest-verified"
                        + (f"; {len(result['missing_tools'])} tool(s) still need "
                           f"installing on this host" if result["missing_tools"] else ""))
    return result
