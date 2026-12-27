"""The persistent capability store: remember what worked, and reuse it.

A new engagement must not reinstall a toolchain that is already installed, rebuild
an adapter that is already validated, or re-learn a limitation the last run
recorded. This module is the durable memory for exactly that, and it is built on
the repository's one tamper-evident log (:class:`blackheart.chainedlog.ChainedLog`)
so a capability record cannot be silently rewritten.

Every record is versioned and content-addressed:

* a new value for the same ``(kind, name)`` is a **new version** whose
  ``supersedes`` is the previous record's digest, so the history is a chain;
* a record carries the ``manifest`` path and the ``evidence`` that justified it
  (the tools a build installed, the checks an adapter passed), so a later run can
  decide whether the environment is still the one it validated;
* :meth:`CapabilityStore.is_stale` answers "is this still current?" from the
  record's own fingerprint, never from a timestamp alone.

Kinds are plain strings so a future capability type needs no code change here:
``toolchain``, ``adapter``, ``semantics``, ``engagement``, ``limitation``.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..chainedlog import ChainedLog
from ..models import utcnow

__all__ = ["CapabilityRecord", "CapabilityStore"]

_KINDS = ("toolchain", "adapter", "semantics", "engagement", "limitation")


def _digest(content: dict) -> str:
    return hashlib.sha256(
        json.dumps(content, sort_keys=True, default=str).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CapabilityRecord:
    kind: str
    name: str
    version: int
    ecosystem: str
    created_at: str
    digest: str
    content: dict = field(default_factory=dict)
    supersedes: str = ""
    status: str = "VALIDATED"

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "name": self.name, "version": self.version,
            "ecosystem": self.ecosystem, "created_at": self.created_at,
            "digest": self.digest, "supersedes": self.supersedes,
            "status": self.status, "content": dict(self.content),
        }


class CapabilityStore:
    """Versioned, chained capability records under one root."""

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root).expanduser()
        self.root.mkdir(parents=True, exist_ok=True)
        self._log = ChainedLog(self.root / "capabilities.jsonl")

    # ------------------------------------------------------------------ #

    @property
    def path(self) -> Path:
        return self.root / "capabilities.jsonl"

    def put(self, kind: str, name: str, *, ecosystem: str = "",
            content: Optional[dict] = None, status: str = "VALIDATED") -> CapabilityRecord:
        if kind not in _KINDS:
            raise ValueError(f"unknown capability kind '{kind}' (known: {', '.join(_KINDS)})")
        payload = dict(content or {})
        digest = _digest({"kind": kind, "name": name, "ecosystem": ecosystem,
                          "content": payload})
        previous = self.get(kind, name)
        version = (previous.version + 1) if previous else 1
        body = {
            "kind": kind, "name": name, "ecosystem": ecosystem,
            "version": version, "created_at": utcnow(), "digest": digest,
            "supersedes": previous.digest if previous else "",
            "status": status, "content": payload,
        }
        self._log.append(f"{kind}:{name}", body)
        return CapabilityRecord(kind=kind, name=name, version=version,
                                ecosystem=ecosystem,
                                created_at=str(body["created_at"]),
                                digest=digest, content=payload,
                                supersedes=str(body["supersedes"]),
                                status=status)

    # ------------------------------------------------------------------ #

    def all(self) -> list[CapabilityRecord]:
        out: list[CapabilityRecord] = []
        for _rid, body in self._log.state().items():
            out.append(CapabilityRecord(
                kind=body.get("kind", ""), name=body.get("name", ""),
                version=int(body.get("version", 0)),
                ecosystem=body.get("ecosystem", ""),
                created_at=body.get("created_at", ""),
                digest=body.get("digest", ""),
                content=dict(body.get("content", {})),
                supersedes=body.get("supersedes", ""),
                status=body.get("status", ""),
            ))
        return out

    def get(self, kind: str, name: str) -> Optional[CapabilityRecord]:
        body = self._log.state().get(f"{kind}:{name}")
        if not body:
            return None
        return CapabilityRecord(
            kind=body.get("kind", ""), name=body.get("name", ""),
            version=int(body.get("version", 0)),
            ecosystem=body.get("ecosystem", ""),
            created_at=body.get("created_at", ""),
            digest=body.get("digest", ""),
            content=dict(body.get("content", {})),
            supersedes=body.get("supersedes", ""),
            status=body.get("status", ""),
        )

    def find(self, *, kind: str = "", ecosystem: str = "") -> list[CapabilityRecord]:
        return [r for r in self.all()
                if (not kind or r.kind == kind)
                and (not ecosystem or r.ecosystem == ecosystem)]

    # ------------------------------------------------------------------ #

    def is_stale(self, record: CapabilityRecord, *, fingerprint: str) -> bool:
        """A record is current only when its own fingerprint still matches."""
        recorded = str(record.content.get("fingerprint", ""))
        return not recorded or recorded != fingerprint

    def verify(self) -> dict:
        from ..integrity import verify_chain
        report = verify_chain(self.path)
        return {"ok": bool(getattr(report, "ok", False)),
                "detail": getattr(report, "reason", "") or getattr(report, "detail", "")}

    # ------------------------------------------------------------------ #
    # Convenience recorders
    # ------------------------------------------------------------------ #

    def record_toolchain(self, build: Any, *, ecosystem: str = "") -> CapabilityRecord:
        content = build.to_dict() if hasattr(build, "to_dict") else dict(build)
        return self.put("toolchain", content.get("tree_digest", "toolchain"),
                        ecosystem=ecosystem or content.get("ecosystem", ""),
                        content=content, status=content.get("status", "VALIDATED"))

    def record_adapter(self, result: Any) -> CapabilityRecord:
        content = result.to_dict() if hasattr(result, "to_dict") else dict(result)
        name = content.get("descriptor", {}).get("name", "adapter")
        return self.put("adapter", name,
                        ecosystem=content.get("descriptor", {}).get("ecosystem", ""),
                        content=content, status=content.get("status", "VALIDATED"))

    def record_semantics(self, graph: Any) -> CapabilityRecord:
        content = graph.to_dict() if hasattr(graph, "to_dict") else dict(graph)
        name = f"{content.get('ecosystem', 'unknown')}:{_digest(content)[:12]}"
        return self.put("semantics", name, ecosystem=content.get("ecosystem", ""),
                        content={"summary": content.get("summary", {}),
                                 "model_kind": content.get("model_kind", ""),
                                 "fingerprint": _digest(content)})

    def record_engagement(self, record: Any) -> CapabilityRecord:
        content = record.to_dict() if hasattr(record, "to_dict") else dict(record)
        return self.put("engagement", str(content.get("engagement_id", "engagement")),
                        ecosystem=str(content.get("platform", "")),
                        content={"digest": content.get("digest", ""),
                                 "status": content.get("status", ""),
                                 "in_scope": content.get("in_scope_assets", [])})

    def record_limitation(self, name: str, detail: str, *,
                          ecosystem: str = "") -> CapabilityRecord:
        return self.put("limitation", name, ecosystem=ecosystem,
                        content={"detail": detail}, status="KNOWN")

    # ------------------------------------------------------------------ #

    def save_manifest(self, name: str, content: dict) -> str:
        d = self.root / "manifests"
        d.mkdir(parents=True, exist_ok=True)
        path = d / f"{name}.json"
        path.write_text(json.dumps(content, indent=2, sort_keys=True), encoding="utf-8")
        return str(path)

    def render(self) -> str:
        records = self.all()
        if not records:
            return "capability store: empty"
        lines = [f"capability store: {len(records)} record(s) at {self.root}"]
        for r in sorted(records, key=lambda x: (x.kind, x.name)):
            lines.append(f"  [{r.kind}] {r.name} v{r.version} ({r.status})"
                         + (f" ecosystem={r.ecosystem}" if r.ecosystem else ""))
        return "\n".join(lines)
