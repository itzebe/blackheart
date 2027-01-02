"""Run a declarative Move reproduction with ``aptos move test`` or ``sui move test``.

Move is a compiled language, so a reproduction is a *package*: a ``Move.toml``,
the operator's module under ``sources/``, and a generated ``#[test]`` under
``tests/`` that builds the ``Token`` from its own ``new()``, replays the witness
and asserts conservation over ``alice``/``bob``/``total``.

The test failing is ``REPRODUCED`` (the witness broke the invariant); it passing
is ``FAIL``. The module must be a two-account ``Token`` shape that exposes
``new``, the action functions, and ``alice``/``bob``/``total`` accessors; anything
else is ``UNMODELLED`` and named.

Two dialects share this shape but not their toolchain: Aptos (``aptos move
test``) and Sui (``sui move test``). A spec may declare ``dialect``; when it does
not, a source that names ``sui::`` or ``tx_context::`` is Sui, because those
modules exist only in the Sui framework.
"""

from __future__ import annotations

import re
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

# Sui resolves its framework automatically and its 2024 edition rejects the
# legacy `[dev-addresses]` table, so the Sui package is only the name and address.
_TOML_SUI = """\
[package]
name = "blackheart_repro"
version = "0.0.1"
edition = "2024"

[addresses]
{addr} = "{value}"
"""

_TEST = """
#[test_only]
module {addr}::blackheart_repro {{
    use {addr}::{mod};

    #[test]
    fun blackheart_repro() {{
        {decl} = {mod}::new();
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


def _sui() -> str | None:
    from ..engines.solidity.base import resolve_tool
    from ..toolchain.ensure import ensure_tool

    found = resolve_tool("sui")
    if found is not None:
        return str(found)
    ensure_tool("sui")
    found = resolve_tool("sui")
    return str(found) if found is not None else None


_SUI_ONLY = ("sui::", "tx_context::", "transfer::public_transfer")


def dialect_for(spec: LanguageReproSpec, source_text: str) -> str:
    """``"sui"`` or ``"aptos"`` for this reproduction.

    An explicit ``dialect`` on the spec wins. Otherwise the source decides: the
    Sui framework's modules (``sui::``, ``tx_context::``, ``transfer::``) do not
    exist on Aptos, so a module that names one is Sui. Everything else keeps the
    Aptos default, which is what this adapter ran before Sui was supported.
    """
    declared = (getattr(spec, "dialect", "") or "").lower()
    if declared in ("sui", "aptos"):
        return declared
    if any(token in source_text for token in _SUI_ONLY):
        return "sui"
    return "aptos"


def render_package(spec: LanguageReproSpec, source_text: str,
                   dialect: str = "aptos") -> tuple[str, str]:
    """Return ``(Move.toml, tests/repro.move)`` for the reproduction."""
    match = _MODULE.search(source_text)
    if not match:
        raise ValueError("no `module <addr>::<name>` found in the source")
    addr, mod = match.group(1), match.group(2)
    # A Sui package must not claim a framework address: 0x1 and 0x2 are the
    # Move stdlib and Sui framework.
    default_addr = "0x0" if dialect == "sui" else "0x1"
    value = addr if addr.startswith("0x") else default_addr
    calls = []
    for step in spec.steps:
        args = ", ".join(str(a) for a in step.get("args", ()))
        # A model's step names the operation as ``Module::function`` (or
        # ``Module.function``); the generated test already qualifies the call with
        # the module, so only the function name belongs in it.
        action = str(step.get("action", "")).replace("::", ".").rsplit(".", 1)[-1]
        calls.append(f"        {mod}::{action}(&mut token, {args});")
    test = _TEST.format(
        addr=addr, mod=mod,
        # Sui's 2024 edition requires a `mut` binding to take `&mut` of a local;
        # the older Aptos edition rejects the annotation on a value it rebinds.
        decl="let mut token" if dialect == "sui" else "let token",
        calls="\n".join(calls))
    template = _TOML_SUI if dialect == "sui" else _TOML
    return template.format(addr=addr, value=value), test


def run_move_repro(spec: LanguageReproSpec) -> LangReproOutcome:
    try:
        source_text = Path(spec.source).expanduser().read_text(encoding="utf-8")
    except OSError as exc:
        return LangReproOutcome("UNAVAILABLE", str(exc))

    dialect = dialect_for(spec, source_text)
    tool_name = "sui" if dialect == "sui" else "aptos"
    tool = _sui() if dialect == "sui" else _aptos()
    if tool is None:
        return LangReproOutcome(
            "UNAVAILABLE", f"{tool_name} not installed ({tool_name} move test)")
    try:
        toml, test = render_package(spec, source_text, dialect)
    except ValueError as exc:
        return LangReproOutcome("UNMODELLED", str(exc))

    match = _MODULE.search(source_text)
    if match is None:
        return LangReproOutcome("UNMODELLED", "Move module declaration not found")
    mod = match.group(2)
    # ``--skip-fetch-latest-git-deps`` is an Aptos flag; Sui has no equivalent and
    # resolves its framework itself.
    command = ([tool, "move", "test"] if dialect == "sui"
               else [tool, "move", "test", "--skip-fetch-latest-git-deps"])
    with tempfile.TemporaryDirectory(prefix="blackheart-move-") as tmp:
        root = Path(tmp)
        (root / "Move.toml").write_text(toml, encoding="utf-8")
        (root / "sources").mkdir()
        (root / "sources" / f"{mod}.move").write_text(source_text, encoding="utf-8")
        (root / "tests").mkdir()
        (root / "tests" / "repro.move").write_text(test, encoding="utf-8")
        try:
            proc = subprocess.run(
                command, cwd=tmp, capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            return LangReproOutcome("INCOMPLETE", f"{tool_name} move test timed out")
        except OSError as exc:
            return LangReproOutcome(
                "UNAVAILABLE", f"{tool_name} could not start: {exc}")

    out = f"{proc.stdout or ''}{proc.stderr or ''}"
    if "Test result: FAILED" in out or "test failure" in out.lower():
        return LangReproOutcome("REPRODUCED", "the witness broke conservation")
    if re.search(r"Test result: OK", out) or "passed: 1; failed: 0" in out:
        return LangReproOutcome("FAIL", "the witness did not break the invariant")
    return LangReproOutcome(
        "UNMODELLED",
        f"{tool_name} move test did not compile or run the generated test")
