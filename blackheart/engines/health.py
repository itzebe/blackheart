"""Engine health as a recorded series, not a moment.

A health probe answers "does this engine work *now*". That is not enough to run
a fleet: an engine that installed yesterday and reports ``MISSING`` today is a
regression, and one that failed mid-run and recovered is a fact worth keeping.
This module stores each probe as one JSON line and compares consecutive samples,
so degradation is a recorded transition with a timestamp rather than something an
operator has to remember.

The rules are the honest ones:

* a probe that raises is recorded as ``FAILED`` with the exception, never dropped;
* a state move *into* an unusable state is ``REGRESSED`` and one out of it is
  ``RECOVERED``; anything else that changed is ``CHANGED``;
* an engine that appears or disappears between samples is ``NEW`` or
  ``VANISHED`` -- a registry change, not a health claim.
"""

from __future__ import annotations

import json
import os
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from ..models import utcnow

#: States that mean "this engine cannot contribute a finding right now".
UNUSABLE = frozenset({"MISSING", "UNSUPPORTED", "CONFIGURATION_ERROR", "FAILED"})

DEFAULT_PATH = Path.home() / ".blackheart" / "engine-health.jsonl"


def store_path(path: Optional[str | Path] = None) -> Path:
    """Where samples live: the argument, then ``$BLACKHEART_ENGINE_HEALTH``."""
    if path:
        return Path(path)
    env = os.environ.get("BLACKHEART_ENGINE_HEALTH", "").strip()
    return Path(env) if env else DEFAULT_PATH


@dataclass
class HealthSample:
    at: str
    engines: dict[str, dict] = field(default_factory=dict)
    host: str = ""

    def to_dict(self) -> dict:
        return {"at": self.at, "host": self.host, "engines": dict(self.engines)}

    @classmethod
    def from_dict(cls, data: dict) -> "HealthSample":
        return cls(at=data.get("at", ""), engines=dict(data.get("engines") or {}),
                   host=data.get("host", ""))


def sample_from_rows(rows: Iterable[dict], *, host: str = "") -> HealthSample:
    """Build a sample from ``EngineOrchestrator.health_report`` rows."""
    engines = {
        row["engine"]: {"state": row.get("state", ""),
                        "version": row.get("version", ""),
                        "detail": row.get("detail", "")}
        for row in rows if row.get("engine")
    }
    return HealthSample(at=utcnow(), engines=engines,
                        host=host or socket.gethostname())


def record(sample: HealthSample, *, path: Optional[str | Path] = None) -> Path:
    """Append one sample. Never rewrites history."""
    target = store_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(sample.to_dict(), default=str) + "\n")
    return target


def history(*, path: Optional[str | Path] = None, limit: int = 0) -> list[HealthSample]:
    """Stored samples, oldest first; ``limit`` keeps the newest N."""
    target = store_path(path)
    if not target.exists():
        return []
    samples: list[HealthSample] = []
    for line in target.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            samples.append(HealthSample.from_dict(json.loads(line)))
        except ValueError:
            continue                      # a torn line is skipped, never guessed at
    return samples[-limit:] if limit else samples


def transitions(previous: HealthSample, current: HealthSample) -> list[dict]:
    """Engine-by-engine moves between two samples, with the reason they matter."""
    out: list[dict] = []
    for engine in sorted(set(previous.engines) | set(current.engines)):
        before = previous.engines.get(engine)
        after = current.engines.get(engine)
        if before is None:
            out.append({"engine": engine, "kind": "NEW",
                        "from": "", "to": (after or {}).get("state", "")})
            continue
        if after is None:
            out.append({"engine": engine, "kind": "VANISHED",
                        "from": before.get("state", ""), "to": ""})
            continue
        old = (before.get("state") or "").upper()
        new = (after.get("state") or "").upper()
        if old == new:
            continue
        if new in UNUSABLE and old not in UNUSABLE:
            kind = "REGRESSED"
        elif old in UNUSABLE and new not in UNUSABLE:
            kind = "RECOVERED"
        else:
            kind = "CHANGED"
        out.append({"engine": engine, "kind": kind, "from": old, "to": new,
                    "detail": after.get("detail", ""),
                    "version": after.get("version", "")})
    return out


def regressions(samples: list[HealthSample]) -> list[dict]:
    """Every ``REGRESSED`` transition across the stored series."""
    out: list[dict] = []
    for before, after in zip(samples, samples[1:]):
        for move in transitions(before, after):
            if move["kind"] == "REGRESSED":
                out.append({**move, "at": after.at})
    return out


def probe(adapters: Iterable, *, host: str = "") -> HealthSample:
    """Probe the adapters through the orchestrator's own health report."""
    from .orchestrator import EngineOrchestrator

    return sample_from_rows(EngineOrchestrator.health_report(list(adapters)), host=host)


__all__ = ["HealthSample", "UNUSABLE", "store_path", "sample_from_rows", "record",
           "history", "transitions", "regressions", "probe"]
