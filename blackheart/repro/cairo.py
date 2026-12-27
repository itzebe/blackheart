"""Run a declarative Cairo reproduction with ``scarb cairo-test``.

Cairo is a compiled language, so a reproduction is a *package*: a ``Scarb.toml``
plus a source file that carries the operator's token module and a generated
``#[test]`` that seeds the two accounts, replays the witness and asserts
conservation. The test failing is ``REPRODUCED`` (the witness broke the
invariant); it passing is ``FAIL`` (the witness did not transfer).

The model is the same narrow two-account shape the other adapters use: a
``Token`` struct with ``alice``/``bob``/``total`` fields. Anything else is
``UNMODELLED`` and named.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from .lang import LangReproOutcome, LanguageReproSpec

_PACKAGE = """\
[package]
name = "blackheart_repro"
version = "0.1.0"
edition = "2025_12"

[cairo]
enable-gas = false

[dev-dependencies]
cairo_test = "2.22.0"
"""

_TEST = """
#[test]
fn blackheart_repro() {{
    let mut token = {cls} {{ alice: {initial}, bob: {initial}, total: {total} }};
{calls}
    assert(token.alice + token.bob == token.total, 'conservation');
}}
"""


def render_package(spec: LanguageReproSpec, source_text: str) -> tuple[str, str]:
    """Return ``(Scarb.toml, src/lib.cairo)`` for the reproduction."""
    accounts = spec.accounts or ("alice", "bob")
    if len(accounts) != 2:
        raise ValueError("the Cairo adapter models exactly two accounts")
    initial = int(spec.initial)
    calls = []
    for step in spec.steps:
        action = step.get("action", "")
        args = ", ".join(str(a) for a in step.get("args", ()))
        calls.append(f"    {action}(ref token, {args});")
    lib = source_text.rstrip() + _TEST.format(
        cls=spec.class_name, initial=initial, total=initial * 2,
        calls="\n".join(calls))
    return _PACKAGE, lib


def run_cairo_repro(spec: LanguageReproSpec) -> LangReproOutcome:
    scarb = shutil.which("scarb")
    if scarb is None:
        from ..toolchain.ensure import ensure_tool

        ensured = ensure_tool("scarb")
        scarb = shutil.which("scarb")
        if scarb is None:
            return LangReproOutcome(
                "UNAVAILABLE",
                f"scarb is not installed and could not be installed: "
                f"{ensured['reason']} (https://docs.swmansion.com/scarb)")
    try:
        source_text = Path(spec.source).expanduser().read_text(encoding="utf-8")
    except OSError as exc:
        return LangReproOutcome("UNAVAILABLE", str(exc))

    try:
        toml, lib = render_package(spec, source_text)
    except ValueError as exc:
        return LangReproOutcome("UNMODELLED", str(exc))

    with tempfile.TemporaryDirectory(prefix="blackheart-cairo-") as tmp:
        root = Path(tmp)
        (root / "Scarb.toml").write_text(toml, encoding="utf-8")
        (root / "src").mkdir()
        (root / "src" / "lib.cairo").write_text(lib, encoding="utf-8")
        try:
            proc = subprocess.run([scarb, "cairo-test"], cwd=tmp,
                                  capture_output=True, text=True, timeout=180)
        except subprocess.TimeoutExpired:
            return LangReproOutcome("INCOMPLETE", "scarb timed out after 180s")
        except OSError as exc:
            return LangReproOutcome("UNAVAILABLE", f"scarb could not start: {exc}")

    out = f"{proc.stdout or ''}{proc.stderr or ''}"
    if "test result: FAILED" in out or " ... fail" in out:
        return LangReproOutcome("REPRODUCED", "the witness broke conservation")
    if "test result: ok" in out:
        return LangReproOutcome("FAIL", "the witness did not break the invariant")
    return LangReproOutcome(
        "UNMODELLED", "scarb did not compile or run the generated test")
