"""Copy a model state cheaply, and correctly.

A model state is nested ``dict``/``list`` of scalars. ``copy.deepcopy`` is
correct but spends most of its time on memo bookkeeping for objects that cannot
be shared anyway: on a composed lending market it was two thirds of the
certifier's runtime, because the executor snapshots the whole state on every
internal call so it can roll back.
"""
from __future__ import annotations

import copy
from typing import Any

_ATOMIC_TYPES = (int, float, str, bool, bytes, type(None))


def clone_state(value: Any) -> Any:
    """An independent copy of ``value``.

    Only the exact types a state is made of take the fast path. Anything else --
    a tuple holding a list, a set, an object -- is handed to ``deepcopy``, so a
    value that could be shared is still copied.
    """
    kind = type(value)
    if kind is dict:
        return {key: clone_state(item) for key, item in value.items()}
    if kind is list:
        return [clone_state(item) for item in value]
    if kind is tuple:
        return tuple(clone_state(item) for item in value)
    if kind is set:
        return {clone_state(item) for item in value}
    if kind in _ATOMIC_TYPES:
        return value
    return copy.deepcopy(value)
