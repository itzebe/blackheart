"""What survived a real attempt to break it, and what did not.

A claim is *believed* only when an attempt to falsify it failed. A claim that was
never actually tested is not believed; a claim that was broken is refuted. The
ledger binds to the source digest, so a stale ledger cannot authorise new work.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from ..source_tree import relative_skipped

TESTED = "TESTED"
UNTESTED = "UNTESTED"
MAX_FILES = 20_000
MAX_FILE_BYTES = 1_000_000

SKIP_PARTS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "target", "dist", "build",
    "__pycache__", ".venv", "venv",
})


@dataclass(frozen=True)
class BelievedClaim:
    statement: str
    subject: str
    location: str
    method: str
    blind_spot: str

    def to_dict(self) -> dict:
        return {
            "statement": self.statement, "subject": self.subject,
            "location": self.location, "method": self.method,
            "blind_spot": self.blind_spot,
        }


@dataclass(frozen=True)
class RefutedClaim:
    statement: str
    subject: str
    location: str
    method: str
    evidence: str
    counterexample: str

    def to_dict(self) -> dict:
        return {
            "statement": self.statement, "subject": self.subject,
            "location": self.location, "method": self.method,
            "evidence": self.evidence, "counterexample": self.counterexample,
        }


@dataclass(frozen=True)
class UntestableClaim:
    statement: str
    subject: str
    location: str
    method: str
    blind_spot: str

    def to_dict(self) -> dict:
        return {
            "statement": self.statement, "subject": self.subject,
            "location": self.location, "method": self.method,
            "blind_spot": self.blind_spot,
        }


def tree_digest(path: str | Path) -> str:
    """Bind a ledger to the exact bytes it was produced from."""
    target = Path(path).expanduser()
    digest = sha256()
    if target.is_file():
        digest.update(target.read_bytes()[:MAX_FILE_BYTES])
        return digest.hexdigest()
    # Judged relative to the tree the caller named: a target that happens to live
    # under a `build/` or `target/` directory is still the target, and comparing
    # absolute parts digested it as the empty string -- which binds nothing, so a
    # ledger for another tree could match it.
    files = [f for f in sorted(target.rglob("*"))
             if f.is_file() and not relative_skipped(target, f, SKIP_PARTS)]
    if not files:
        raise ValueError(f"no readable file under {target}: a digest of nothing "
                         "binds nothing")
    if len(files) > MAX_FILES:
        raise ValueError(f"{len(files)} files exceed the {MAX_FILES}-file binding cap")
    for file in files:
        digest.update(str(file.relative_to(target)).encode())
        digest.update(b"\0")
        digest.update(file.read_bytes()[:MAX_FILE_BYTES])
        digest.update(b"\0")
    return digest.hexdigest()


@dataclass(frozen=True)
class BeliefLedger:
    root: str
    language: str
    status: str
    digest: str
    believed: tuple[BelievedClaim, ...] = ()
    refuted: tuple[RefutedClaim, ...] = ()
    untestable: tuple[UntestableClaim, ...] = ()
    errors: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()

    @property
    def tested(self) -> bool:
        return self.status == TESTED

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "language": self.language,
            "status": self.status,
            "tested": self.tested,
            "digest": self.digest,
            "believed": [c.to_dict() for c in self.believed],
            "refuted": [c.to_dict() for c in self.refuted],
            "untestable": [c.to_dict() for c in self.untestable],
            "errors": list(self.errors),
            "reasons": list(self.reasons),
        }

    @classmethod
    def from_dict(cls, payload: dict) -> "BeliefLedger":
        return cls(
            root=payload["root"],
            language=payload.get("language", ""),
            status=payload["status"],
            digest=payload.get("digest", ""),
            believed=tuple(BelievedClaim(**c) for c in payload.get("believed", [])),
            refuted=tuple(RefutedClaim(**c) for c in payload.get("refuted", [])),
            untestable=tuple(UntestableClaim(**c) for c in payload.get("untestable", [])),
            errors=tuple(payload.get("errors", [])),
            reasons=tuple(payload.get("reasons", [])),
        )
