"""What each engine has actually been worth, on shapes like this one.

The brain's whole claim to judgement is that a decision is *learned*, not
declared. This ledger is where learning lives: one row per engine call, keyed by
the target's structural signature and the option's key, hash-chained so a
decision can be audited back to the runs that produced it.

Two honesty rules are load-bearing:

* **A posterior is a Beta mean shrunk toward the option's declared prior until
  three observations exist.** A single lucky run must not reorder the plan, and a
  single miss must not bury an engine.
* **The sample size travels with every decision.** A probability printed without
  its ``n`` is a guess wearing a number.
"""

from __future__ import annotations

import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ..chainedlog import ChainedLog

ENV_LEDGER = "BLACKHEART_BRAIN_LEDGER"


def default_ledger_path() -> Path:
    override = os.environ.get(ENV_LEDGER, "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".blackheart" / "brain" / "outcomes.jsonl"


@dataclass(frozen=True)
class Outcome:
    shape: str
    option: str
    found: bool
    verdict: str
    seconds: float = 0.0
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "shape": self.shape, "option": self.option, "found": self.found,
            "verdict": self.verdict, "seconds": round(self.seconds, 3),
            "detail": self.detail[:400],
        }


class OutcomeLedger:
    """An append-only, hash-chained record of engine outcomes."""

    def __init__(self, path: Optional[str | Path] = None) -> None:
        self.path = Path(path) if path is not None else default_ledger_path()
        self.log = ChainedLog(self.path)

    # -- write ---------------------------------------------------------- #
    def record(self, outcome: Outcome, *, run: str = "") -> None:
        record_id = f"{time.time_ns()}-{uuid.uuid4().hex[:8]}"
        payload = outcome.to_dict()
        if run:
            payload["run"] = run
        self.log.append(record_id, payload)

    # -- read ----------------------------------------------------------- #
    def entries(self) -> list[dict]:
        return [ev.get("content", {}) for ev in self.log.events()
                if ev.get("type") == "state"]

    def posterior(self, shape: str, option: str, prior: float, *,
                  min_n: int = 3) -> tuple[float, int]:
        """The success probability to plan with, and how much evidence it has.

        Shrunk toward ``prior`` until ``min_n`` observations of *this shape* with
        *this option* exist; beyond that the data speaks for itself.
        """
        rows = [e for e in self.entries()
                if e.get("shape") == shape and e.get("option") == option]
        n = len(rows)
        hits = sum(1 for r in rows if r.get("found"))
        mean = (1 + hits) / (2 + n)
        if n >= min_n:
            return mean, n
        weight = n / float(min_n)
        return weight * mean + (1.0 - weight) * prior, n

    def summary(self) -> dict:
        rows = self.entries()
        by_option: dict[str, dict] = {}
        for row in rows:
            option = str(row.get("option", ""))
            bucket = by_option.setdefault(option, {"runs": 0, "found": 0})
            bucket["runs"] += 1
            bucket["found"] += int(bool(row.get("found")))
        return {"runs": len(rows), "options": by_option,
                "path": str(self.path)}

    def verify(self) -> dict:
        return self.log.verify_integrity()


__all__ = ["Outcome", "OutcomeLedger", "default_ledger_path", "ENV_LEDGER"]
