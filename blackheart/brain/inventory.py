"""Every engine the repository declares, and what the brain does with each.

The brain's claim is that it chooses between the engines that falsify a model --
so an engine it does not know about is a hole in the choosing, and a hole nobody
sees. A hand-written option list cannot prove it is complete; this module derives
completeness from the code instead.

``semantics.SEMANTICS`` is the repository's one register of engine names (it is
what ``distinct_semantics`` reads to decide whether two verifiers are really two).
Every name in it is classified here into one of six roles, and
:func:`check` fails closed on a name nobody classified, on an option with no
engine in the register, on a runner that no longer resolves, and on a register
entry this module maps to a role the option list contradicts. So a new engine
cannot land without a decision, and an option cannot exist without an engine.

The roles, and why the brain needs six rather than two:

``OPTION``
    A falsifier the brain prices and runs itself. The detail names the option key
    whose runner reaches this engine.
``ORCHESTRATOR``
    A composition that runs options (the pipeline, the hunt, the crew). The brain
    hands a positive outcome to one of these; it does not wrap it, because the
    orchestrator already owns the composition.
``ADAPTER``
    An external tool behind the compatibility gate. Never a brain option: it
    needs a validated ``CompatibilityRecord``, a harness and a run workspace, so
    the *stage* owns it (``engines stage``), not the chooser.
``RUNTIME``
    An execution substrate another engine runs on (anvil, forge, the local EVM, a
    language toolchain). It executes someone else's decision.
``MODEL``
    A target family or the class registry: what the brain *believes about*, never
    what it chooses. A model is given; the engine is chosen.
``INSTRUMENT``
    A falsifier on a substrate the brain does not choose -- runtime bytecode, a
    live HTTP asset, a browser DOM, a capability measurement. Named, with the
    reason it is not a model option.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ..semantics import SEMANTICS
from .options import NOT_OPTIONS, OPTIONS

OPTION = "OPTION"
ORCHESTRATOR = "ORCHESTRATOR"
ADAPTER = "ADAPTER"
RUNTIME = "RUNTIME"
MODEL = "MODEL"
INSTRUMENT = "INSTRUMENT"

ROLES = (OPTION, ORCHESTRATOR, ADAPTER, RUNTIME, MODEL, INSTRUMENT)


#: ``engine name -> (role, detail)``. ``detail`` is the option key for an
#: ``OPTION`` and the reason for every other role. Every name in
#: ``semantics.SEMANTICS`` must appear here; ``check`` fails closed otherwise.
ENGINES: dict[str, tuple[str, str]] = {
    # -- what the brain runs itself --------------------------------------- #
    "assurance": (OPTION, "certify"),
    "bounded-exhaustive": (OPTION, "certify"),
    "discovery": (OPTION, "plan"),
    "relations": (OPTION, "relations"),
    "metamorphic": (OPTION, "metamorphic"),
    "flash": (OPTION, "flash"),
    "formulate": (OPTION, "formulate"),
    "smt": (OPTION, "bmc"),
    "source-symbolic": (OPTION, "bmc"),
    "symbolic": (OPTION, "bmc"),
    # -- compositions the brain hands a witness to ------------------------ #
    "adaptive": (ORCHESTRATOR, "the explorer's strategy, composed by the pipeline"),
    "crew": (ORCHESTRATOR, "a supervisor over bounded units; it runs the options"),
    "corpus": (ORCHESTRATOR, "a search strategy the portfolio composes beside the certifier"),
    "drive": (ORCHESTRATOR, "observe/certify/interrogate/plan/act over the same model"),
    "fuzz": (ORCHESTRATOR, "a search strategy the portfolio composes"),
    "harness": (ORCHESTRATOR, "generates a property harness for the engine stage"),
    "hunt": (ORCHESTRATOR, "recall -> search -> certify -> verify -> order -> remember"),
    "pipeline": (ORCHESTRATOR, "the close-the-loop composition a WITNESS is handed to"),
    "portfolio": (ORCHESTRATOR, "runs every strategy and unions the counterexamples"),
    "statespace": (ORCHESTRATOR, "the adversarial state machine the certifier searches"),
    "invariants": (MODEL, "the class registry: a differential pair is a target, not an engine"),
    # -- external tools behind the compatibility gate --------------------- #
    "anvil": (RUNTIME, "the local chain a fork engine starts"),
    "aderyn": (ADAPTER, "an external static engine; the pinned registry no longer ships it"),
    "echidna": (ADAPTER, "a property fuzzer: needs a harness and the compatibility gate"),
    "halmos": (ADAPTER, "a symbolic engine over compiled bytecode, behind the gate"),
    "medusa": (ADAPTER, "a property fuzzer, behind the gate"),
    "mythril": (ADAPTER, "a symbolic engine over bytecode, behind the gate"),
    "semgrep": (ADAPTER, "a static rule engine, behind the gate"),
    "codeql": (ADAPTER, "a static engine whose CLI licence gates the run"),
    "slither": (ADAPTER, "a static analyser, behind the gate"),
    "wake": (ADAPTER, "a static analyser, behind the gate"),
    # -- substrates ------------------------------------------------------- #
    "aptos": (RUNTIME, "the Move test runner a repro spec executes on"),
    "cargo-repro": (RUNTIME, "renders and runs a Rust palette witness"),
    "evm": (RUNTIME, "the interpreter another engine executes on"),
    "evm-exec": (RUNTIME, "one message on a real or local node"),
    "evmworld": (RUNTIME, "the multi-frame world the interpreter and fuzzers share"),
    "forge": (RUNTIME, "the Foundry binary a PoC runs on"),
    "foundry": (RUNTIME, "the concrete-EVM toolchain a PoC runs on"),
    "lang-repro": (RUNTIME, "replays a witness in an interpreted language"),
    "recon": (RUNTIME, "reads a Foundry project's own configuration for another engine"),
    "scarb": (RUNTIME, "the Cairo test runner a repro spec executes on"),
    # -- targets the brain believes about, never chooses ------------------ #
    "anchor": (MODEL, "a Solana account-authorization model family"),
    "cosmos": (MODEL, "a Cosmos accounting model family"),
    "js-ts": (MODEL, "a JavaScript/TypeScript ledger model family"),
    "pallet": (MODEL, "a Substrate pallet model family"),
    "python-model": (MODEL, "a Python ledger model family"),
    # -- falsifiers on a substrate the brain does not choose -------------- #
    "aihunt": (INSTRUMENT, "a live two-account cross-user probe: it measures a "
                           "product, not a source model"),
    "evm-fuzz": (INSTRUMENT, "falsifies two runtime bytecode programs, not a model"),
    "lift": (INSTRUMENT, "lifts bytecode to IR: the substrate for a relation's lift, not a search"),
    "symbolic-evm": (INSTRUMENT, "symbolic search over bytecode; needs the code, not a model"),
    "web-browser": (INSTRUMENT, "observes a browser DOM: a live asset, not a source model"),
    "web-curl": (INSTRUMENT, "re-runs a live HTTP request, which is not a model"),
    "web-http": (INSTRUMENT, "re-runs a live HTTP request, which is not a model"),
}


@dataclass(frozen=True)
class EngineRow:
    """One register entry and the decision the brain made about it."""

    name: str
    family: str
    role: str
    detail: str

    def to_dict(self) -> dict:
        return {"name": self.name, "family": self.family, "role": self.role,
                "detail": self.detail}


def inventory() -> tuple[list[EngineRow], list[str]]:
    """Every engine, classified, plus the names nobody classified."""
    rows: list[EngineRow] = []
    unclassified: list[str] = []
    for name in sorted(SEMANTICS):
        decision = ENGINES.get(name)
        if decision is None:
            unclassified.append(name)
            continue
        role, detail = decision
        rows.append(EngineRow(name=name, family=SEMANTICS[name], role=role,
                              detail=detail))
    order = {role: i for i, role in enumerate(ROLES)}
    rows.sort(key=lambda r: (order.get(r.role, len(ROLES)), r.name))
    return rows, unclassified


def check() -> list[str]:
    """Every way the classification and the code can disagree. Empty is clean."""
    problems: list[str] = []
    rows, unclassified = inventory()
    for name in unclassified:
        problems.append(f"unclassified: {name} is in semantics.SEMANTICS and no "
                        f"role names it -- classify it in brain/inventory.py")

    option_keys = {o.key for o in OPTIONS}
    claimed = {r.detail for r in rows if r.role == OPTION}
    for key in sorted(option_keys - claimed):
        problems.append(f"option without an engine: {key} has no row in "
                        f"semantics.SEMANTICS -- register the engine first")
    for key in sorted(claimed - option_keys):
        problems.append(f"row without an option: {key!r} is named by an OPTION "
                        f"row and is not an option key")
    for row in rows:
        if row.role not in ROLES:
            problems.append(f"unknown role: {row.name} -> {row.role}")
        if row.role != OPTION and not row.detail:
            problems.append(f"unexplained exclusion: {row.name} has no reason")

    for option in OPTIONS:
        if not callable(option.run) or not callable(option.needs):
            problems.append(f"option is not runnable: {option.key} has no "
                            f"callable runner or feasibility rule")
        if not 0.0 <= option.prior <= 1.0:
            problems.append(f"prior out of range: {option.key} -> {option.prior}")
        if option.cost <= 0:
            problems.append(f"cost is not positive: {option.key} -> {option.cost}")

    for name in ENGINES:
        if name not in SEMANTICS:
            problems.append(f"phantom engine: {name} has a role and is not in "
                            f"semantics.SEMANTICS")

    for key in NOT_OPTIONS:
        found: Optional[EngineRow] = next((r for r in rows if r.name == key), None)
        if found is not None and found.role == OPTION:
            problems.append(f"contradiction: {key} is an instrument in "
                            f"NOT_OPTIONS and an option in the inventory")
    return problems


def render() -> str:
    """The inventory as text, with the roles counted and every reason shown."""
    rows, unclassified = inventory()
    lines = [f"brain inventory: {len(rows)} engine(s) in semantics.SEMANTICS, "
             f"{len(unclassified)} unclassified"]
    counts: dict[str, int] = {}
    for row in rows:
        counts[row.role] = counts.get(row.role, 0) + 1
    lines.append("  " + ", ".join(f"{role.lower()} {counts.get(role, 0)}"
                                  for role in ROLES))
    for role in ROLES:
        group = [r for r in rows if r.role == role]
        if not group:
            continue
        lines.append(f"\n{role}")
        for row in group:
            lines.append(f"  {row.name:20s} {row.family:20s} {row.detail}")
    if unclassified:
        lines.append("\nUNCLASSIFIED (a hole in the choosing): "
                     + ", ".join(unclassified))
    return "\n".join(lines)


__all__ = ["ADAPTER", "ENGINES", "EngineRow", "INSTRUMENT", "MODEL", "OPTION",
           "ORCHESTRATOR", "ROLES", "RUNTIME", "check", "inventory", "render"]
