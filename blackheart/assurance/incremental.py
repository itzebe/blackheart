"""Content-addressed cache for bounded-exhaustive certificates.

The certifier is the expensive, deterministic stage: the same declared surface,
the same invariants and the same budgets always enumerate the same space and
reach the same certificate. This cache stores that certificate under a
fingerprint of the surface and the budgets, so a second run is served from disk
instead of re-enumerating.

It is a pure optimisation, and it is deliberately conservative:

* the key covers the target's name, class, module source digest, alphabet,
  invariant ids, engine version and every search budget;
* a miss, a corrupt entry or a schema mismatch re-runs the search exactly as
  before;
* a cached certificate keeps its original notes; a cache hit adds one note and
  is never written back, so the record cannot grow across runs.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Optional

#: Bump when the certificate shape or the key changes, so old entries are misses.
SCHEMA = 1


def _module_digest(target: Any) -> str:
    """The source digest of the target's class, so a code change invalidates it."""
    try:
        path = inspect.getsourcefile(type(target)) or ""
        if not path:
            return ""
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except (OSError, TypeError):
        return ""


def target_fingerprint(target: Any, config: Any) -> str:
    """A stable fingerprint of everything that can change a certificate."""
    from .. import __version__
    from .certify import build_alphabet

    alphabet = [e.to_dict() for e in build_alphabet(
        target, config.max_assignments,
        actor_filter=getattr(config, "actor_filter", ()))]
    invariants = sorted(i.inv_id for i in target.invariants())
    payload = {
        "schema": SCHEMA,
        "engine_version": __version__,
        "target": getattr(target, "name", "target"),
        "type": f"{type(target).__module__}.{type(target).__qualname__}",
        "module_digest": _module_digest(target),
        "alphabet": alphabet,
        "invariants": invariants,
        # cache_dir is not a search budget and is deliberately absent.
        "config": config.to_dict(),
    }
    text = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class CertificateCache:
    """A directory of one JSON certificate per fingerprint."""

    def __init__(self, root: str | os.PathLike) -> None:
        self.root = Path(root).expanduser()
        self.root.mkdir(parents=True, exist_ok=True)

    def path_for(self, key: str) -> Path:
        return self.root / f"{key}.json"

    def get(self, key: str) -> Optional[dict]:
        path = self.path_for(key)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(payload, dict):
            return None
        if payload.get("schema") != SCHEMA or payload.get("key") != key:
            return None
        certificate = payload.get("certificate")
        return certificate if isinstance(certificate, dict) else None

    def put(self, key: str, certificate: dict) -> Path:
        path = self.path_for(key)
        payload = {"schema": SCHEMA, "key": key, "certificate": certificate}
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, default=str)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        return path

    def clear(self) -> int:
        removed = 0
        for path in self.root.glob("*.json"):
            try:
                path.unlink()
                removed += 1
            except OSError:
                pass
        return removed

    def stats(self) -> dict:
        entries = list(self.root.glob("*.json"))
        return {"root": str(self.root), "entries": len(entries),
                "bytes": sum(p.stat().st_size for p in entries if p.exists())}
