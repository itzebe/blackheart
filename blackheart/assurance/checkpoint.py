"""Checkpoint/resume for the bounded-exhaustive certifier.

A long enumeration can be interrupted (a crash, a wall-clock cap, an operator
stopping it). A checkpoint records the certificate's progress *and* the exact
position in the deterministic enumeration, so a resumed run continues from that
position: it re-tests no sequence (which could double-count a witness) and skips
none (which could lose one). The checkpoint is written atomically after every
sequence, so a crash between sequences leaves the last completed position.

This is only sound because the sequence enumeration is deterministic
(``itertools.product`` over a fixed alphabet). The state-dedup path explores an
arbitrary target frontier and is not checkpointed; a resumed run of it restarts.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


@dataclass
class CertifyCheckpoint:
    """The certifier's progress, plus its exact position in the enumeration."""

    depth: int = 1
    index_in_depth: int = 0
    sequences_tested: int = 0
    complete_to_depth: int = 0
    violations: list[dict] = field(default_factory=list)
    unevaluable: list[str] = field(default_factory=list)
    per_invariant: dict[str, int] = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | os.PathLike) -> Optional["CertifyCheckpoint"]:
        p = Path(path)
        if not p.is_file():
            return None
        try:
            payload = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        names = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in payload.items() if k in names})

    def save(self, path: str | os.PathLike) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.__dict__), encoding="utf-8")
        os.replace(tmp, p)  # atomic: a crash never leaves a half-written checkpoint

    def apply_to(self, cert: Any) -> None:
        cert.sequences_tested = self.sequences_tested
        cert.complete_to_depth = self.complete_to_depth
        cert.violations = list(self.violations)
        cert.unevaluable = list(self.unevaluable)
        cert.per_invariant = dict(self.per_invariant)

    def capture(self, cert: Any, depth: int, index_in_depth: int) -> None:
        self.depth = depth
        self.index_in_depth = index_in_depth
        self.sequences_tested = cert.sequences_tested
        self.complete_to_depth = cert.complete_to_depth
        self.violations = list(cert.violations)
        self.unevaluable = list(cert.unevaluable)
        self.per_invariant = dict(cert.per_invariant)
