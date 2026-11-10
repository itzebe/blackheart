"""Engagement ledger, hypothesis database, and evidence index.

Everything an engagement does is recorded as structured, append-only JSONL so that
research survives across sessions and sandboxes, and so that evidence is never
overwritten. Nothing here is committed when it concerns private targets
(``engagements/**`` is git-ignored).
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import shutil
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional

from . import paths


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def _append_jsonl(path: Path, record: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as fh:
        fh.write(json.dumps(record) + "\n")


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


# --- engagement -------------------------------------------------------------

def init_engagement(name: str, meta: Optional[dict] = None) -> Path:
    d = paths.engagement_dir(name)
    (d / "evidence").mkdir(exist_ok=True)
    (d / "poc").mkdir(exist_ok=True)
    (d / "tests").mkdir(exist_ok=True)
    ledger = d / "ledger.jsonl"
    if not ledger.exists():
        ledger.write_text("")
        log(name, "engagement_created", {"meta": meta or {}})
    (d / "README.md").write_text(
        f"# Engagement: {name}\n\n"
        "Private research artifacts. Do not commit (git-ignored).\n\n"
        "- `ledger.jsonl`   — append-only event log\n"
        "- `hypotheses.jsonl` — hypothesis database\n"
        "- `evidence/`      — raw evidence (hashes, outputs)\n"
        "- `poc/`           — minimal proofs of concept\n"
        "- `tests/`         — regression tests for confirmed findings\n"
        "- `report.md`      — submission-ready report (generated)\n"
    )
    return d


def log(engagement: str, event: str, data: Optional[dict] = None) -> dict:
    d = paths.engagement_dir(engagement)
    record = {"ts": _now(), "event": event, "data": data or {}}
    _append_jsonl(d / "ledger.jsonl", record)
    return record


def read_ledger(engagement: str) -> list[dict]:
    return _read_jsonl(paths.engagement_dir(engagement) / "ledger.jsonl")


# --- hypotheses -------------------------------------------------------------

@dataclass
class Hypothesis:
    id: str
    statement: str
    objective_id: str = ""
    chain_id: str = ""
    status: str = "open"       # open | testing | disproven | candidate | confirmed
    result: str = ""
    created: str = ""
    updated: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def record_hypothesis(engagement: str, h: Hypothesis) -> None:
    if not h.created:
        h.created = _now()
    h.updated = _now()
    _append_jsonl(paths.engagement_dir(engagement) / "hypotheses.jsonl", h.to_dict())


def read_hypotheses(engagement: str) -> list[dict]:
    return _read_jsonl(paths.engagement_dir(engagement) / "hypotheses.jsonl")


# --- evidence ---------------------------------------------------------------

def add_evidence(engagement: str, source: Path | str, note: str = "",
                 kind: str = "output") -> dict:
    """Copy an artifact into the engagement's evidence store and index it.

    The original is preserved; a SHA-256 is recorded so evidence cannot be
    silently altered.
    """
    source = Path(source)
    d = paths.engagement_dir(engagement) / "evidence"
    d.mkdir(parents=True, exist_ok=True)
    dest = d / source.name
    if dest.exists() and dest.read_bytes() != source.read_bytes():
        stem, suffix = dest.stem, dest.suffix
        i = 1
        while (d / f"{stem}-{i}{suffix}").exists():
            i += 1
        dest = d / f"{stem}-{i}{suffix}"
    if source.resolve() != dest.resolve():
        shutil.copy2(source, dest)
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    record = {
        "ts": _now(), "kind": kind, "file": dest.name, "note": note,
        "sha256": digest, "bytes": dest.stat().st_size,
    }
    _append_jsonl(paths.engagement_dir(engagement) / "evidence" / "index.jsonl", record)
    log(engagement, "evidence_added", record)
    return record


def evidence_index(engagement: str) -> list[dict]:
    return _read_jsonl(paths.engagement_dir(engagement) / "evidence" / "index.jsonl")


def verify_evidence(engagement: str) -> list[dict]:
    """Re-hash every indexed artifact and report any that changed or vanished."""
    d = paths.engagement_dir(engagement) / "evidence"
    results = []
    for rec in evidence_index(engagement):
        p = d / rec["file"]
        if not p.exists():
            results.append({**rec, "status": "MISSING"})
            continue
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        results.append({**rec, "status": "OK" if digest == rec["sha256"] else "MODIFIED"})
    return results
