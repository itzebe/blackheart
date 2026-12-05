"""Bounded parallel execution for independent research tasks.

Every task is isolated and its exception is captured as a result, not allowed to
cancel its siblings. Results stay in input order so a parallel run is
reproducible and a caller can correlate task N with result N. The worker count
is clamped: more threads than independent jobs is not speed.
"""

from __future__ import annotations

import contextvars
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Sequence

MAX_WORKERS = 32


@dataclass
class TaskOutcome:
    index: int
    value: Any = None
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error

    def to_dict(self) -> dict:
        return {"index": self.index, "ok": self.ok, "value": self.value,
                "error": self.error}


def map_parallel(tasks: Sequence[Any], worker: Callable[[Any], Any], *,
                 workers: int = 4) -> list[TaskOutcome]:
    """Run ``worker`` over ``tasks`` with at most ``workers`` threads.

    Each task runs in a *copy* of the caller's context. Threads do not inherit
    context automatically, and the compatibility authority is a ``ContextVar``:
    without this copy a gated engine would read as BLOCKED inside the pool even
    though the caller was authorised.
    """
    if not tasks:
        return []
    count = max(1, min(int(workers), MAX_WORKERS, len(tasks)))
    outcomes: dict[int, TaskOutcome] = {}

    def _in_context(ctx: contextvars.Context, task: Any) -> Any:
        return ctx.run(worker, task)

    with ThreadPoolExecutor(max_workers=count) as pool:
        futures = {}
        for i, task in enumerate(tasks):
            futures[pool.submit(_in_context, contextvars.copy_context(), task)] = i
        for future in as_completed(futures):
            index = futures[future]
            try:
                outcomes[index] = TaskOutcome(index, future.result())
            except Exception as exc:  # noqa: BLE001 -- one task must not kill the batch
                outcomes[index] = TaskOutcome(index, error=str(exc))
    return [outcomes[i] for i in range(len(tasks))]


def successful(outcomes: Iterable[TaskOutcome]) -> list[Any]:
    return [o.value for o in outcomes if o.ok]
