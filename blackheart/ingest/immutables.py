"""An immutable is code, and its value is baked in at deployment.

A contract with an `immutable` cannot be recompiled into its deployed runtime
without running its constructor: the value lives inside the code region, so a
plain recompile produces zeroed slots and the byte comparison fails. That failure
is correct and must not be softened -- but it must be *named*, because "runtime
differs at byte 214" sends an operator hunting a compiler mismatch when the
answer is "you did not run the constructor".

:func:`runtime_after_constructor` runs the creation code on the IR interpreter
with the constructor arguments as calldata and returns what the constructor
returns: the runtime code. A constructor that makes an external call is refused
by the interpreter, and the refusal is reported, not guessed around.
"""

from __future__ import annotations

import re
from typing import Iterable

from ..ir.interp import Unsupported, run

_DECL = re.compile(
    r"\b(?:address|bool|string|bytes(?:[0-9]+)?|uint(?:[0-9]+)?|int(?:[0-9]+)?)"
    r"(?:\s*\[[^\]]*\])?\s+"
    r"(?:(?:public|private|internal|constant)\s+)*immutable\s+([A-Za-z_]\w*)"
)


def declared_immutables(files: dict[str, str] | Iterable[tuple[str, str]]) -> dict[str, list[str]]:
    """Every immutable name per file. Empty when the source has none."""
    items = files.items() if isinstance(files, dict) else files
    out: dict[str, list[str]] = {}
    for path, text in items:
        names = sorted(set(_DECL.findall(text or "")))
        if names:
            out[str(path)] = names
    return out


def runtime_after_constructor(creation: bytes, args: bytes = b"",
                              *, max_steps: int = 200_000,
                              env: dict | None = None,
                              address: int = 0xBEEF,
                              caller: int = 0xCAFE) -> tuple[bytes, str]:
    """Run the constructor and return the runtime code it deploys.

    Returns ``(runtime, reason)``; on a refusal ``runtime`` is empty and
    ``reason`` says why, so the caller can report ``IMMUTABLES_UNRECONCILED``
    rather than treat the empty result as "no difference".

    ``env`` supplies the block context the constructor reads (``chainid`` and
    the other ``BLOCK``/``CHAINID`` fields) and ``address``/``caller`` the
    execution context, because an immutable computed from ``block.chainid`` or
    ``address(this)`` reproduces only when those are the deployed values.
    """
    if not creation:
        return b"", "no creation bytecode"
    try:
        outcome = run(creation + args, calldata=args, max_steps=max_steps,
                      env=env, address=address, caller=caller)
    except Unsupported as exc:
        return b"", f"the constructor needs {exc.op}, which the IR does not model"
    except Exception as exc:  # noqa: BLE001 - a refused constructor is reported
        return b"", f"constructor run failed: {type(exc).__name__}: {exc}"
    if outcome.reverted:
        return b"", f"the constructor reverted ({outcome.error or 'revert'})"
    if not outcome.return_data:
        return b"", "the constructor returned no runtime code"
    return outcome.return_data, ""
