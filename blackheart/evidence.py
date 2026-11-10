"""Evidence store.

Preserves raw artefacts with a content hash and provenance, in a private tree that
is never committed to public version control (see ``.gitignore``:
``research/private/*``). Evidence is write-once: files are named by their hash so a
later run cannot overwrite an earlier artefact.
"""

from __future__ import annotations

import os
from typing import Any

from .models import Evidence
from .util import sha256_hex, utc_stamp, write_json

#: Evidence kinds.
KIND_AUTH_CHECK = "authorization_check"
KIND_COUNTEREXAMPLE = "invariant_counterexample"
KIND_TOOL_OUTPUT = "tool_output"
KIND_ATTACK_CHAIN = "attack_chain_run"
KIND_REPORT = "report"
KIND_REPRO = "reproduction"


class EvidenceStore:
    def __init__(self, root: str):
        self.root = root
        os.makedirs(root, exist_ok=True)

    def _dir(self, kind: str) -> str:
        d = os.path.join(self.root, kind)
        os.makedirs(d, exist_ok=True)
        return d

    def put_json(self, kind: str, name: str, obj: Any, **meta: Any) -> Evidence:
        import json

        payload = json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        return self.put_text(kind, name, payload, suffix=".json", **meta)

    def put_text(
        self, kind: str, name: str, text: str, suffix: str = ".txt", **meta: Any
    ) -> Evidence:
        digest = sha256_hex(text)
        stamp = utc_stamp()
        filename = f"{stamp}-{name}-{digest[:12]}{suffix}"
        path = os.path.join(self._dir(kind), filename)
        # Write-once: never overwrite an existing artefact.
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
        evidence = Evidence.new(
            kind=kind,
            path=os.path.relpath(path, self.root),
            sha256=digest,
            description=meta.pop("description", ""),
            finding_id=meta.pop("finding_id", ""),
            program_id=meta.pop("program_id", ""),
            metadata=dict(meta),
        )
        return evidence

    def index_path(self) -> str:
        return os.path.join(self.root, "INDEX.json")

    def write_index(self, rows: list[dict[str, Any]]) -> None:
        write_json(self.index_path(), rows)

    def verify_artifact(self, evidence: Evidence) -> bool:
        """Re-hash the artefact on disk and confirm it matches the recorded hash."""
        full = os.path.join(self.root, evidence.path)
        if not os.path.exists(full):
            return False
        with open(full, "r", encoding="utf-8") as fh:
            return sha256_hex(fh.read()) == evidence.sha256
