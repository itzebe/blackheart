"""The capability ledger: what each top tool is known for, and where we stand.

Every row maps one capability to the BLACKHEART module that covers it. A row is
``NATIVE`` when BLACKHEART implements the capability, ``EXTERNAL`` when it runs
the tool itself behind the compatibility gate, ``COMPOSED`` when it reuses a
tested module rather than the tool, and ``GAP`` when it does not cover it. A
``GAP`` must carry the limitation; it is never rounded up to parity.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import importlib.util

NATIVE = "NATIVE"
EXTERNAL = "EXTERNAL"
COMPOSED = "COMPOSED"
GAP = "GAP"
STATUSES = frozenset({NATIVE, EXTERNAL, COMPOSED, GAP})

#: The tools a reader means by "top tools" in this space.
TOP_TOOLS: tuple[str, ...] = (
    "Slither",
    "Echidna",
    "Medusa",
    "Halmos",
    "Mythril",
    "CodeQL",
    "Semgrep",
    "Foundry",
    "Wake",
    "Manticore",
    "Scribble",
    "Certora",
)


@dataclass(frozen=True)
class Capability:
    tool: str
    capability: str
    module: str
    status: str
    evidence: str
    limitation: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


CAPABILITIES: tuple[Capability, ...] = (
    Capability(
        "Slither", "static detector suite", "blackheart.engines.external",
        EXTERNAL, "pinned adapter, gate-bound run, findings normalized"),
    Capability(
        "Slither", "inheritance and call graph", "blackheart.ingest",
        COMPOSED, "lexer/AST surface with bases and call edges"),
    Capability(
        "Echidna", "property-based fuzzing", "blackheart.engines.external",
        EXTERNAL, "pinned adapter; a solved property is a real counterexample"),
    Capability(
        "Medusa", "coverage-guided fuzzing", "blackheart.engines.external",
        EXTERNAL, "pinned adapter with normalized findings"),
    Capability(
        "Medusa", "coverage-guided corpus search", "blackheart.fuzz",
        NATIVE, "corpus keeps inputs that reach new behavioural coverage"),
    Capability(
        "Halmos", "symbolic execution", "blackheart.symbolic.evm",
        COMPOSED, "bounded symbolic EVM over runtime bytecode"),
    Capability(
        "Halmos", "symbolic harness execution", "blackheart.engines.external",
        EXTERNAL, "pinned adapter; unsupported cheatcodes are reported, not clean"),
    Capability(
        "Mythril", "symbolic EVM exploration", "blackheart.symbolic.evm",
        COMPOSED, "path conditions and witnesses; unsupported opcodes halt honestly"),
    Capability(
        "CodeQL", "semantic data-flow query", "blackheart.dataflow",
        COMPOSED, "SSA-lite def-use to a fixpoint; not a query language",
        "no CodeQL query engine or database build"),
    Capability(
        "Semgrep", "pattern and taint scan", "blackheart.scan",
        COMPOSED, "23-language rule packs with guarded twins",
        "rules are curated, not a general Semgrep rule runtime"),
    Capability(
        "Foundry", "PoC execution and fork tests", "blackheart.repro",
        NATIVE, "declarative repro rendered to Foundry and executed"),
    Capability(
        "Foundry", "stateful fuzzing", "blackheart.fuzz",
        COMPOSED, "coverage-guided corpus and random stateful fuzzer"),
    Capability(
        "Wake", "static analysis and detectors", "blackheart.engines.external",
        EXTERNAL, "pinned adapter; runs only under a bound compatibility record"),
    Capability(
        "Manticore", "symbolic execution", "blackheart.symbolic.evm",
        COMPOSED, "same bounded symbolic core; no Manticore API compatibility",
        "no Manticore scripting API"),
    Capability(
        "Scribble", "specification annotations", "",
        GAP, "no annotation language",
        "no Scribble annotation parser or instrumentation"),
    Capability(
        "Certora", "formal verification (CVL)", "",
        GAP, "no formal verifier",
        "no CVL specification language or SMT proof pipeline"),
)


def module_exists(module: str) -> bool:
    """Whether a mapped module is importable, without importing it."""
    if not module:
        return False
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ModuleNotFoundError, ValueError):
        return False


def catalog_payload() -> dict:
    counts = {status: 0 for status in sorted(STATUSES)}
    for row in CAPABILITIES:
        counts[row.status] = counts.get(row.status, 0) + 1
    return {
        "top_tools": list(TOP_TOOLS),
        "capabilities": [row.to_dict() for row in CAPABILITIES],
        "summary": {
            "tools": len(TOP_TOOLS),
            "capabilities": len(CAPABILITIES),
            "by_status": counts,
            "gaps": [row.to_dict() for row in CAPABILITIES if row.status == GAP],
        },
        "meaning": (
            "COMPOSED and EXTERNAL rows are not a claim of tool parity; a GAP is "
            "named rather than rounded up. The unique edge is cross-engine "
            "corroboration in `blackheart parity corroborate`."
        ),
    }


def render_catalog() -> str:
    lines = ["TOP-TOOL CAPABILITY LEDGER", ""]
    for row in CAPABILITIES:
        module = row.module or "-"
        lines.append(f"{row.tool:10} {row.status:9} {row.capability:32} {module}")
        if row.limitation:
            lines.append(f"{'':10} limit: {row.limitation}")
    lines.append("")
    lines.append("A GAP is named, never rounded up to parity.")
    return "\n".join(lines)
