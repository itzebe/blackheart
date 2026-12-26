"""Run a declarative Move reproduction with ``aptos move test``.

Move is a compiled language, so a reproduction is a *package*: a ``Move.toml``,
the operator's module under ``sources/``, and a generated ``#[test]`` under
``tests/`` that builds the ``Token`` from its own ``new()``, replays the witness
and asserts conservation over ``alice``/``bob``/``total``.

The test failing is ``REPRODUCED`` (the witness broke the invariant); it passing
is ``FAIL``. The module must be a two-account ``Token`` shape that exposes
``new``, the action functions, and ``alice``/``bob``/``total`` accessors; anything
else is ``UNMODELLED`` and named.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .lang import LangReproOutcome, LanguageReproSpec

_MODULE = re.compile(r"^\s*module\s+([A-Za-z0-9_]+)::(\w+)", re.MULTILINE)

_TOML = """\
[package]
name = "blackheart_repro"
version = "0.0.1"

[addresses]
{addr} = "{value}"

[dev-addresses]
"""

_TEST = """
#[test_only]
module {addr}::blackheart_repro {{
    use {addr}::{mod};

    #[test]
    fun blackheart_repro() {{
        let token = {mod}::new();
{calls}
        assert!({mod}::alice(&token) + {mod}::bob(&token) == {mod}::total(&token), 0);
    }}
}}
"""


def _aptos() -> str | None:
    # The resolver, not PATH: ``tools install`` puts aptos in ~/.blackheart/bin,
    # which a shell that never sourced it does not see.
    from ..engines.solidity.base import resolve_tool
    from ..toolchain.ensure import ensure_tool

    found = resolve_tool("aptos")
    if found is not None:
        return str(found)
    ensure_tool("aptos")
    found = resolve_tool("aptos")
    return str(found) if found is not None else None


def render_package(spec: LanguageReproSpec, source_text: str) -> tuple[str, str]:
    """Return ``(Move.toml, tests/repro.move)`` for the reproduction."""
    match = _MODULE.search(source_text)
    if not match:
        raise ValueError("no `module <addr>::<name>` found in the source")
    addr, mod = match.group(1), match.group(2)
    value = addr if addr.startswith("0x") else "0x1"
    calls = []
    for step in spec.steps:
        args = ", ".join(str(a) for a in step.get("args", ()))
        # A model's step names the operation as ``Module::function`` (or
        # ``Module.function``); the generated test already qualifies the call with
        # the module, so only the function name belongs in it.
        action = str(step.get("action", "")).replace("::", ".").rsplit(".", 1)[-1]
        calls.append(f"        {mod}::{action}(&mut token, {args});")
    test = _TEST.format(addr=addr, mod=mod, calls="\n".join(calls))
    return _TOML.format(addr=addr, value=value), test


def run_move_repro(spec: LanguageReproSpec) -> LangReproOutcome:
    aptos = _aptos()
    if aptos is None:
        return LangReproOutcome(
            "UNAVAILABLE", "aptos not installed (aptos move test)")
    try:
        source_text = Path(spec.source).expanduser().read_text(encoding="utf-8")
    except OSError as exc:
        return LangReproOutcome("UNAVAILABLE", str(exc))
    try:
        toml, test = render_package(spec, source_text)
    except ValueError as exc:
        return LangReproOutcome("UNMODELLED", str(exc))

    match = _MODULE.search(source_text)
    if match is None:
        return LangReproOutcome("UNMODELLED", "Move module declaration not found")
    mod = match.group(2)
    with tempfile.TemporaryDirectory(prefix="blackheart-move-") as tmp:
        root = Path(tmp)
        (root / "Move.toml").write_text(toml, encoding="utf-8")
        (root / "sources").mkdir()
        (root / "sources" / f"{mod}.move").write_text(source_text, encoding="utf-8")
        (root / "tests").mkdir()
        (root / "tests" / "repro.move").write_text(test, encoding="utf-8")
        try:
            proc = subprocess.run(
                [aptos, "move", "test", "--skip-fetch-latest-git-deps"],
                cwd=tmp, capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            return LangReproOutcome("INCOMPLETE", "aptos move test timed out")
        except OSError as exc:
            return LangReproOutcome("UNAVAILABLE", f"aptos could not start: {exc}")

    out = f"{proc.stdout or ''}{proc.stderr or ''}"
    if "Test result: FAILED" in out or "test failure" in out.lower():
        return LangReproOutcome("REPRODUCED", "the witness broke conservation")
    if re.search(r"Test result: OK", out) or "passed: 1; failed: 0" in out:
        return LangReproOutcome("FAIL", "the witness did not break the invariant")
    return LangReproOutcome(
        "UNMODELLED", "aptos move test did not compile or run the generated test")
