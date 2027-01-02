"""What a verifier actually *is*, not what it is called.

"Two independent engines agreed" is only meaningful when the two do not share the
same way of deciding. A fresh instance of the bounded certifier and the bounded
certifier are one engine by another name; a source-model certifier and a Foundry
test that executes the same compiled bytecode are closer than their names
suggest, but they are not the same: one reasons over a declarative model and the
other runs compiled code, so a bug in the model cannot explain an agreement.

This module names the *semantics family* of every engine BLACKHEART runs, and
:func:`distinct_semantics` answers three-valued, because an engine nobody has
classified is not evidence of anything.
"""

from __future__ import annotations

from typing import Optional

FAMILIES = (
    "declarative-model",  # the synthesised target, searched or certified
    "symbolic",           # SMT / symbolic execution
    "bytecode-interpreter",  # the local EVM
    "concrete-foundry",   # compiled Solidity on a real EVM
    "fuzz",               # a property fuzzer
    "static",             # pattern/IR scanning without execution
    "dynamic-python",     # Python/JS/Go repro harnesses, Cairo/Move test runners
    "http-client",        # a raw HTTP re-run of a web request (stdlib or curl)
    "browser-dom",        # a browser executes the page; the built DOM is observed
)

SEMANTICS: dict[str, str] = {
    # declarative model: one representation, searched exhaustively or heuristically
    "bounded-exhaustive": "declarative-model",
    "statespace": "declarative-model",
    "adaptive": "declarative-model",
    "portfolio": "declarative-model",
    "discovery": "declarative-model",
    "assurance": "declarative-model",
    "harness": "declarative-model",
    "invariants": "declarative-model",
    "pipeline": "declarative-model",
    "hunt": "declarative-model",
    "crew": "declarative-model",
    "drive": "declarative-model",
    "cosmos": "declarative-model",
    "anchor": "declarative-model",
    "pallet": "declarative-model",
    "js-ts": "declarative-model",
    "python-model": "declarative-model",
    # the brain's own choosers: each reasons over the same declarative model
    "relations": "declarative-model",
    "metamorphic": "declarative-model",
    "flash": "declarative-model",
    "formulate": "declarative-model",
    # symbolic
    "symbolic": "symbolic",
    "symbolic-evm": "symbolic",
    "source-symbolic": "symbolic",
    "halmos": "symbolic",
    "smt": "symbolic",
    # local EVM
    "evm": "bytecode-interpreter",
    "evmworld": "bytecode-interpreter",
    "evm-exec": "bytecode-interpreter",
    "evm-fuzz": "bytecode-interpreter",
    "lift": "bytecode-interpreter",
    # compiled code on a real EVM
    "foundry": "concrete-foundry",
    "forge": "concrete-foundry",
    "anvil": "concrete-foundry",
    "recon": "concrete-foundry",
    # fuzzers
    "echidna": "fuzz",
    "medusa": "fuzz",
    "fuzz": "fuzz",
    "corpus": "fuzz",
    # static analysis
    "slither": "static",
    "wake": "static",
    "mythril": "static",
    "aderyn": "static",
    "semgrep": "static",
    "codeql": "static",
    # interpreted harnesses
    "lang-repro": "dynamic-python",
    "cargo-repro": "dynamic-python",
    "scarb": "dynamic-python",
    "aptos": "dynamic-python",
    # web: a re-run and a browser are NOT one family -- the browser runs the
    # page, so a bug in an HTTP client cannot explain an agreement with it.
    "web-http": "http-client",
    "web-curl": "http-client",
    # Two accounts, one plant, one observation: the harness speaks HTTP to a live
    # product, so it is a client -- not a source model, and not a browser.
    "aihunt": "http-client",
    "web-browser": "browser-dom",
}


def normalise(engine: str) -> str:
    return (engine or "").strip().lower().replace("_", "-")


def semantics_of(engine: str) -> str:
    """The family of an engine, or ``"unknown"``. Never guessed."""
    name = normalise(engine)
    if not name:
        return "unknown"
    if name in SEMANTICS:
        return SEMANTICS[name]
    # ``hunt:exhaustive`` is the hunt engine running one strategy: a stage or
    # strategy suffix is not a different way of deciding, so the base name is
    # consulted before the substring fallback can match a strategy by accident
    # (``corpus`` is also a fuzz strategy name).
    base = name.split(":", 1)[0]
    if base in SEMANTICS:
        return SEMANTICS[base]
    for known, family in SEMANTICS.items():
        if known in name:
            return family
    return "unknown"


def distinct_semantics(producer: str, verifier: str) -> Optional[bool]:
    """``True`` different families, ``False`` same family, ``None`` unclassified.

    ``None`` is never a pass: an engine nobody has classified cannot support a
    claim of independent verification.
    """
    a = semantics_of(producer)
    b = semantics_of(verifier)
    if "unknown" in (a, b):
        return None
    return a != b


def describe(engine: str) -> dict[str, str]:
    return {"engine": normalise(engine), "semantics": semantics_of(engine)}


def render() -> str:
    lines = ["# Engine semantics", "",
             "A verifier is independent only when it does not share the way of "
             "deciding with the engine that produced the witness.", "",
             "| engine | semantics |", "|---|---|"]
    for engine, family in sorted(SEMANTICS.items()):
        lines.append(f"| {engine} | {family} |")
    lines += ["", f"Families: {', '.join(FAMILIES)}.",
              "An engine outside this table is `unknown`, and `unknown` never "
              "counts as distinct."]
    return "\n".join(lines) + "\n"
