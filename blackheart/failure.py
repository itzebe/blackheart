"""A stage failure carries the stack that produced it.

A verdict of ``ERROR`` used to carry one line -- ``TypeError: 'NoneType' object
does not support item assignment`` -- and nothing else: no file, no line, no
frame. An **engine bug** and a **target the engine legitimately cannot read**
therefore produced the same artifact, and recovering the stack needed
``sys.settrace`` and a re-run. Measured on a contract that tripped
``ingest/synthesize.py``: with a traceback the defect took minutes, without one
the line number was absent from the artifact entirely.

The stack is recorded where the **verdict** is decided -- the stage boundary --
and not at the hundreds of catch sites that keep an optional probe from sinking a
run, where a stack is noise. ``BLACKHEART_DEBUG=1`` re-raises instead of
recording, for an operator who wants the interactive traceback.
"""

from __future__ import annotations

import os
import traceback
from typing import Mapping, Optional

DEBUG_ENV = "BLACKHEART_DEBUG"

# The tail, not the head: the frames that matter are the innermost ones. A deep
# recursion would otherwise push the raising frame out of the record entirely.
TAIL_CHARS = 3000

_OFF = ("", "0", "false", "no", "off")


def debug_enabled(env: Optional[Mapping[str, str]] = None) -> bool:
    """Whether a crash should propagate instead of being recorded."""
    value = (env if env is not None else os.environ).get(DEBUG_ENV, "")
    return value.strip().lower() not in _OFF


def describe(exc: BaseException) -> str:
    """One line -- ``Type: message`` -- which is what a reason list has always held."""
    _propagate(exc)
    return f"{type(exc).__name__}: {exc}"


def detail(exc: BaseException, *, tail: int = TAIL_CHARS) -> str:
    """``describe`` plus the traceback tail, for the stage that decided the verdict."""
    _propagate(exc)
    stack = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    if len(stack) > tail:
        stack = "..." + stack[-tail:]
    return f"{describe(exc)}\n\n{stack.rstrip()}"


def _propagate(exc: BaseException) -> None:
    """With ``BLACKHEART_DEBUG`` set the crash is the answer, not a record."""
    if debug_enabled():
        raise exc.with_traceback(exc.__traceback__)
