"""The durable job store: an append-only, hash-chained, replay-rebuilt log.

This mirrors :class:`blackheart.investigation.InvestigationStore` deliberately --
the project already has one tamper-evident append-only log, and a second one with
the same properties keeps the mental model and the tooling
(``blackheart integrity``) identical. Each job state snapshot is hash-chained to
the previous one (and HMAC-signed when a key is configured), so deletion,
reordering, insertion, or truncation of the log is detectable.

The store holds *state*; the scheduler holds *policy* (claiming, leases,
backoff). Keeping them separate means the durability guarantees are testable on
their own.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

try:  # POSIX advisory locking; absent on Windows, where the single-worker case holds
    import fcntl
except ImportError:  # pragma: no cover - platform-specific
    fcntl = None  # type: ignore[assignment]

from ..integrity import (
    GENESIS,
    IntegrityKey,
    chain_hash,
    content_hash,
    record_mac,
    verify_chain,
)
from ..models import utcnow
from .jobs import Job


class _FileLock:
    """A minimal exclusive ``fcntl.flock`` context manager, created on demand."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._fh = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("a")
        fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc) -> None:
        if self._fh is not None:
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
            self._fh.close()
            self._fh = None


class JobStore:
    def __init__(
        self, root: str | os.PathLike, name: str = "jobs",
        *, key: Optional[IntegrityKey] = None,
    ) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / f"{name}.jsonl"
        self.key = key

    # -- low level ------------------------------------------------------ #
    def _append(self, event: dict) -> None:
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"at": utcnow(), **event}, default=str) + "\n")

    def _locked(self):
        """Hold an exclusive advisory lock on a sibling lock file.

        ``save`` reads the chain head and then appends; without a lock two
        workers on one store interleave those steps and both chain onto the same
        head, corrupting the log. The lease/fencing design exists precisely so
        several workers *may* share a store, so the append must be serialised.
        """
        if fcntl is None:
            from contextlib import nullcontext
            return nullcontext()
        return _FileLock(self.path.with_suffix(self.path.suffix + ".lock"))

    def _events(self) -> list[dict]:
        events: list[dict] = []
        skipped = 0
        if not self.path.exists():
            self._last_skipped = 0
            return events
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                # A process killed mid-write leaves a truncated final line. Skip
                # it, but count it so ``corruption_report`` surfaces the loss.
                skipped += 1
        self._last_skipped = skipped
        return events

    def corruption_report(self) -> dict:
        self._events()
        n = getattr(self, "_last_skipped", 0)
        return {"skipped_lines": n, "ok": n == 0}

    # -- integrity ------------------------------------------------------ #
    def verify_integrity(
        self, *, key: Optional[IntegrityKey] = None,
        require_signatures: bool = False, checkpoint=None,
    ) -> dict:
        result = verify_chain(
            self.path, key=key or self.key,
            require_signatures=require_signatures, checkpoint=checkpoint,
        )
        return result.to_dict()

    def head(self) -> tuple[int, str]:
        seq, prev = self._head()
        return seq - 1, prev

    def _head(self) -> tuple[int, str]:
        seq = 0
        prev = GENESIS
        for ev in self._events():
            if ev.get("type") == "state" and ev.get("content"):
                prev = ev.get("chain_sha256") or chain_hash(
                    ev.get("seq", seq), prev, content_hash(ev["content"])
                )
                seq = ev.get("seq", seq) + 1
        return seq, prev

    # -- state persistence --------------------------------------------- #
    def save(self, job: Job) -> None:
        """Append a hash-chained snapshot of *job*'s current state."""
        payload = job.to_dict()
        with self._locked():
            seq, prev = self._head()
            ch = content_hash(payload)
            chain = chain_hash(seq, prev, ch)
            event = {
                "type": "state", "id": job.job_id, "content": payload,
                "seq": seq, "prev": prev, "content_sha256": ch, "chain_sha256": chain,
            }
            if self.key is not None:
                event["hmac"] = record_mac(self.key, seq, prev, ch)
                event["key_id"] = self.key.key_id
            self._append(event)

    def append_note(self, job_id: str, line: str) -> None:
        self._append({"type": "note", "id": job_id, "line": line})

    # -- replay --------------------------------------------------------- #
    def all(self) -> list[Job]:
        """Replay the log into the current state of every job."""
        state: dict[str, Job] = {}
        for ev in self._events():
            if ev.get("type") == "state" and ev.get("content"):
                job = Job.from_dict(ev["content"])
                state[job.job_id] = job
            elif ev.get("type") == "note" and ev.get("id") in state:
                state[ev["id"]].history.append(ev["line"])
        return list(state.values())

    def get(self, job_id: str) -> Optional[Job]:
        return next((j for j in self.all() if j.job_id == job_id), None)

    def by_dedupe_key(self, key: str) -> Optional[Job]:
        if not key:
            return None
        return next((j for j in self.all() if j.dedupe_key() == key), None)


__all__ = ["JobStore"]
