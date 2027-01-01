"""Run the playbook: every applicable way in, its verdict, and its leads.

The report is fail-closed. A tree no technique could read is ``BLIND``; a
technique that raised makes the run ``INCOMPLETE`` even when another technique
found something; and "nothing found" is ``NO_LEAD_IN_BOUND`` -- never "clean".
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import os
import signal
import threading
import time
from pathlib import Path
from collections.abc import Callable
from typing import Iterable, Iterator, Sequence

from .model import (
    APPLIED,
    BLIND,
    DEEP,
    DELEGATED,
    DELEGATED_EXEC,
    ERROR,
    INCOMPLETE,
    LEADS,
    NO_LEAD_IN_BOUND,
    SKIPPED,
    AdapterResult,
    Report,
    Technique,
    TechniqueRun,
)
from .plan import detect, status_for
from .registry import BY_KEY, DEEP_RUNNERS, RUNNERS, TECHNIQUES

#: The delta runner's key: its result carries the changed surface the playbook
#: attributes every other technique's leads to.
DELTA = "delta"

#: The smallest leftover budget worth retrying a skipped technique with.
_RETRY_MIN_SECONDS = 2.0


class DeepBudgetExpired(BaseException):
    """The deep budget expired inside a technique.

    A ``BaseException`` on purpose: a search that catches ``Exception`` must not
    be able to swallow the wall clock and keep running.
    """


@contextlib.contextmanager
def deadline(seconds: float) -> Iterator[None]:
    """Interrupt a pure-Python search at a wall clock (main thread, POSIX).

    A technique with no clock of its own is bounded from outside, so the deep
    budget is a budget and not a hope. Where the runtime cannot deliver a signal
    (a non-main thread, no ``SIGALRM``) the search is left to its own sequence
    bound and the report says so.
    """
    usable = (
        seconds > 0
        and hasattr(signal, "SIGALRM")
        and threading.current_thread() is threading.main_thread()
    )
    if not usable:
        yield
        return

    def _expire(signum, frame):  # noqa: ARG001 -- the handler's signature
        raise DeepBudgetExpired(seconds)

    previous = signal.signal(signal.SIGALRM, _expire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _on_delta(location: str, surface: Sequence[str]) -> bool:
    """True when a lead's location names a file the delta changed.

    Locations are tree-relative (``Bank.sol:12``) and the delta is repo-relative
    (``src/Bank.sol``), so the match is a path-suffix match in either direction.
    A location that names no file (``Bank:solvency:balanceOf``) is never
    attributed to the change: the delta says where to look, not what is broken.
    """
    candidate = location.split(":", 1)[0].replace(os.sep, "/")
    if "." not in candidate:
        return False
    for changed in surface:
        changed = changed.replace(os.sep, "/")
        if candidate.endswith(changed) or changed.endswith(candidate):
            return True
    return False


def _digest(root: str, verdict: str, leads) -> str:
    payload = json.dumps(
        {"root": root, "verdict": verdict,
         "leads": sorted(lead.identity() for lead in leads)},
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def discover(
    root: str,
    *,
    only: Iterable[str] = (),
    budget_s: float = 180.0,
    deep: bool = False,
    deep_budget_s: float = 180.0,
    contract: str = "",
    since: str = "",
    depth: int = 2,
    techniques: Sequence[Technique] | None = None,
    target_code: bytes = b"",
    control_code: bytes = b"",
    control_source: str = "",
) -> Report:
    """Plan and run every applicable technique on ``root``.

    With ``deep`` the source-capable techniques run their own engine under a
    separate wall clock; one the deep budget cannot afford is ``SKIPPED`` and the
    run reports its coverage as incomplete, because the operator asked for it.
    The clock is enforced *inside* a technique as well as between them, so one
    long search cannot spend the whole budget. ``since`` is the ref the delta
    technique compares against, and its changed surface is attributed to every
    lead the run produces. ``depth`` is the sequence bound the certifier searches
    to: a break one step deeper is outside it by construction, so the note prints
    the depth and a deeper run is `--max-depth`.
    """
    from functools import partial

    from .deep import blindspot_ways

    context = detect(root)
    # ``blindspot`` needs the target's runtime and its patched twin's. The
    # operator supplies either two programs or the twin's source, which this
    # layer compiles under the same self-test authority every deep technique
    # runs behind; without either it names its command instead of running.
    deep_runners = dict(DEEP_RUNNERS)
    if (target_code and control_code) or control_source:
        deep_runners["blindspot"] = partial(
            blindspot_ways, target_code=target_code, control_code=control_code,
            control_source=control_source)
    notes: list[str] = []
    if not Path(context.root).is_dir():
        parent = Path(context.root).parent
        return Report(
            root=context.root, verdict=BLIND, complete=False,
            notes=(
                "not a directory: the playbook reads a tree, not a single file",
                f"point it at the directory that holds this file: {parent}",
            ),
            digest=_digest(context.root, BLIND, ()),
        )
    wanted = tuple(only)
    unknown = [key for key in wanted if key not in BY_KEY]
    if unknown:
        notes.append("unknown technique(s) ignored: " + ", ".join(sorted(unknown)))
    selected = [
        technique
        for technique in (techniques if techniques is not None else TECHNIQUES)
        if not wanted or technique.key in wanted
    ]

    runs: list[TechniqueRun] = []
    if not context.languages and not context.artifacts:
        runs = [
            TechniqueRun(technique.key, "NOT_APPLICABLE",
                         "no production source and no compiled artifact found "
                         "under this path")
            for technique in selected
        ]
        if context.symlinks:
            notes.append(
                f"not followed: {len(context.symlinks)} symlinked director"
                f"{'y' if len(context.symlinks) == 1 else 'ies'} ("
                + ", ".join(context.symlinks[:4])
                + ") -- a symlink is never read, so point the playbook at the "
                "real path"
            )
        return Report(
            root=context.root, runs=tuple(runs), verdict=BLIND, complete=False,
            notes=tuple(notes), digest=_digest(context.root, BLIND, ()),
        )

    started = time.monotonic()
    deep_started: float | None = None
    surface: tuple[str, ...] = ()

    def _deep_attempt(technique: Technique, seconds: float
                      ) -> tuple[TechniqueRun, tuple[str, ...]]:
        """One deep technique under its own clock; an interruption is a result."""
        runner = deep_runners[technique.key]
        clock = time.monotonic()
        try:
            with deadline(seconds):
                result = runner(context.root, contract, seconds=seconds,
                                since=since, depth=depth)
        except DeepBudgetExpired:
            return (TechniqueRun(
                technique.key, SKIPPED,
                f"the {deep_budget_s:.0f}s deep budget expired inside this technique "
                f"after {time.monotonic() - clock:.1f}s; its partial result is discarded",
                seconds=time.monotonic() - clock, incomplete=True,
            ), ())
        except Exception as exc:  # noqa: BLE001 -- an error is recorded, never a negative
            return (TechniqueRun(
                technique.key, ERROR, f"{type(exc).__name__}: {exc}",
                seconds=time.monotonic() - clock, incomplete=True,
            ), ())
        return (TechniqueRun(
            technique.key, result.status or APPLIED, result.note,
            tuple(result.leads), seconds=time.monotonic() - clock,
            incomplete=result.incomplete,
        ), tuple(result.surface or ()))

    # The deep techniques share the budget instead of queueing behind it: one
    # long search must not starve the seven after it, and one that finishes
    # early leaves its remainder to the rest.
    deep_queue = sum(1 for technique in selected
                     if technique.key in deep_runners and deep)
    for technique in selected:
        status, reason = status_for(technique, context,
                                    bytecode_supplied=bool(
                                        (target_code and control_code)
                                        or control_source))
        if status:
            runs.append(TechniqueRun(technique.key, status, reason))
            continue
        deep_here = deep and technique.key in deep_runners
        named = (technique.executor == DELEGATED_EXEC and not deep_here) or (
            technique.executor == DEEP and not deep_here
        )
        if named:
            runs.append(TechniqueRun(
                technique.key, DELEGATED,
                "run: " + technique.command.replace("PATH", context.root),
            ))
            continue
        clock = time.monotonic()
        remaining = 0.0
        if deep_here:
            if deep_started is None:
                deep_started = time.monotonic()
            remaining = deep_budget_s - (time.monotonic() - deep_started)
            if remaining <= 0:
                runs.append(TechniqueRun(
                    technique.key, SKIPPED,
                    f"the {deep_budget_s:.0f}s deep budget was spent before this "
                    "technique started",
                    incomplete=True,
                ))
                continue
            remaining = remaining / max(1, deep_queue)
            deep_queue -= 1
            runner: Callable[..., AdapterResult] = deep_runners[technique.key]
        else:
            if time.monotonic() - started > budget_s:
                runs.append(TechniqueRun(
                    technique.key, "UNAVAILABLE",
                    f"the {budget_s:.0f}s budget was spent before this technique started",
                ))
                continue
            runner = RUNNERS[technique.key]
        if deep_here:
            run, attempt_surface = _deep_attempt(technique, remaining)
            runs.append(run)
            if attempt_surface:
                surface = attempt_surface
            continue
        try:
            result = runner(context.root)
        except Exception as exc:  # noqa: BLE001 -- an error is recorded, never a negative
            runs.append(TechniqueRun(
                technique.key, ERROR, f"{type(exc).__name__}: {exc}",
                seconds=time.monotonic() - clock, incomplete=True,
            ))
            continue
        if result.surface:
            surface = tuple(result.surface)
        runs.append(TechniqueRun(
            technique.key, result.status or APPLIED, result.note, tuple(result.leads),
            seconds=time.monotonic() - clock, incomplete=result.incomplete,
        ))

    # A technique whose share expired is retried once with what the others left.
    # The operator set a ceiling, and leaving it unspent while a technique reads
    # SKIPPED is the one outcome that helps nobody.
    pending = [(index, run.technique, technique)
               for index, (run, technique) in enumerate(zip(runs, selected))
               if run.status == SKIPPED and technique.key in deep_runners]
    for position, (index, _key, technique) in enumerate(pending):
        if deep_started is None:
            break
        leftover = deep_budget_s - (time.monotonic() - deep_started)
        share = leftover / (len(pending) - position)
        if share < _RETRY_MIN_SECONDS:
            break
        run, attempt_surface = _deep_attempt(technique, share)
        if run.status == SKIPPED:
            run = dataclasses.replace(
                run, reason=run.reason + "; it was retried with the leftover "
                f"budget and still needs more than {share:.0f}s")
        else:
            run = dataclasses.replace(
                run, reason=run.reason + " (retried with the deep budget the "
                "other techniques left)")
        runs[index] = run
        if attempt_surface:
            surface = attempt_surface

    if surface:
        runs = [
            dataclasses.replace(
                run, leads=tuple(
                    dataclasses.replace(lead, delta=True)
                    if _on_delta(lead.location, surface) else lead
                    for lead in run.leads))
            for run in runs
        ]
    applied = [run for run in runs if run.ran]
    if any(run.leads for run in runs):
        verdict = LEADS
    elif any(run.status == ERROR for run in runs):
        verdict = INCOMPLETE
    elif not applied:
        verdict = BLIND
    else:
        verdict = NO_LEAD_IN_BOUND
    complete = bool(applied) and not any(
        run.status == ERROR or run.incomplete for run in runs
    )
    if not context.languages and context.artifacts:
        notes.append(
            "no production source under this path: the compiled runtime is the "
            "surface, and the bytecode reader is the way in"
        )
    delegated = sum(1 for run in runs if run.status == DELEGATED)
    if delegated:
        notes.append(
            f"{delegated} technique(s) were named, not run: they need a model, "
            "bytecode or git history"
        )
        if not applied:
            notes.append(
                "nothing ran: `--deep` is what runs the source-capable and "
                "bytecode techniques in this process"
            )
    skipped = sum(1 for run in runs if run.status == SKIPPED)
    if skipped:
        notes.append(
            f"{skipped} deep technique(s) were skipped: raise --deep-budget to "
            "run them"
        )
    if surface:
        on_delta = sum(1 for run in runs for lead in run.leads if lead.delta)
        total = sum(len(run.leads) for run in runs)
        notes.append(
            f"delta since {since}: {on_delta} of {total} lead(s) sit on the "
            "changed surface (the delta says where to look, never what is broken)"
        )
    if not complete and verdict != BLIND:
        notes.append(
            "coverage is incomplete: a technique errored, or a technique's own "
            "bound truncated it"
        )
    leads = tuple(lead for run in runs for lead in run.leads)
    return Report(
        root=context.root, languages=context.languages, tiers=context.tiers,
        runs=tuple(runs), verdict=verdict, complete=complete, notes=tuple(notes),
        digest=_digest(context.root, verdict, leads),
    )
