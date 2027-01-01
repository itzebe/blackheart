"""The techniques: each way of looking, what it reads, and what it yields.

Five read a tree directly and run in this process. Eight are *deep*: they run
their own engine when the operator passes ``--deep`` (the certifier, the eight
levers, the relations, metamorphic divergence, the manipulation model, the
model's gap backlog, the bytecode of the tree's own compiled artifacts, and the
changed surface), and name their command otherwise. Three always name the
command that runs them, because they need a control runtime, a live venue or a
priced choice -- naming the command is honest, inventing a cheap version would
not be.

Nothing here repairs anything. A technique produces leads; a lead is a question
with a location, never a finding and never a patch.
"""

from __future__ import annotations

from typing import Callable

from .. import languages as registry
from .deep import DEEP_RUNNERS
from .model import DELEGATED_EXEC, DEEP, IN_PROCESS, AdapterResult, Technique, WayLead

ACCESS = "access-control"
STATE = "state-inconsistency"


def _rules(root: str) -> AdapterResult:
    from ..scan import scan_tree

    report = scan_tree(root)
    leads = tuple(
        WayLead(
            technique="rules",
            title=flag.rule,
            category=flag.category,
            location=f"{flag.path}:{flag.line}",
            evidence=flag.evidence,
            question=flag.question,
            severity=flag.severity_hint or "medium",
            reachability=flag.reachability,
        )
        for flag in report.flags
    )
    blocked = [coverage.language for coverage in report.coverage if coverage.blocked]
    note = ("no rule pack for production code in: " + ", ".join(blocked)) if blocked else ""
    return AdapterResult(leads, note, bool(blocked))


def _chain_primitives(root: str) -> AdapterResult:
    from ..chains.matrix import scan_chains

    report = scan_chains(root)
    leads = [
        WayLead(
            technique="chain-primitives",
            title=f"{lead.chain}: {lead.primitive} + {lead.business_rule}",
            category=lead.business_category,
            location=f"{lead.path}:{lead.chain_line}",
            evidence=f"{lead.primitive} at {lead.path}:{lead.chain_line}; "
                     f"{lead.business_rule} at {lead.path}:{lead.business_line}",
            question=lead.question,
            severity="high",
        )
        for lead in report.compound_leads
    ]
    leads.extend(
        WayLead(
            technique="chain-primitives",
            title=f"{lead.chain}: {lead.primitive}",
            category=lead.category,
            location=f"{lead.path}:{lead.line}",
            evidence=lead.evidence,
            question=lead.question,
            severity=lead.severity,
        )
        for lead in report.chain_leads
    )
    note = (
        f"{report.files_unattributed} file(s) not attributed to a chain"
        if report.files_unattributed else ""
    )
    return AdapterResult(tuple(leads), note)


def _siblings(root: str) -> AdapterResult:
    from ..ingest.guard_asymmetry import scan_tree

    found = scan_tree(root)
    leads = tuple(
        WayLead(
            technique="siblings",
            title=f"unguarded writer of {item.slot}",
            category=ACCESS,
            location=f"{item.path}:{item.line}",
            evidence=item.to_dict()["reason"],
            question=(
                f"can an ordinary caller reach {', '.join(item.unguarded)} and "
                f"write {item.slot}, which every guarded sibling protects?"
            ),
            severity="high",
        )
        for item in found
        if item.status == "LEAD"
    )
    unknown = [item for item in found if item.status != "LEAD"]
    note = (
        f"{len(unknown)} asymmetry(ies) UNKNOWN: a guard-shaped modifier is not "
        "declared in the tree (vendor the dependency that declares it)"
        if unknown else ""
    )
    return AdapterResult(leads, note, bool(unknown))


def _selector_clash(root: str) -> AdapterResult:
    from ..ingest.selector_clash import scan_tree

    report = scan_tree(root)
    leads = tuple(
        WayLead(
            technique="selector-clash",
            title=f"selector clash {clash.hex}",
            category=STATE,
            location=f"{clash.first} <-> {clash.second}",
            evidence=clash.render(),
            question=(
                "does the contract that dispatches this selector first shadow the "
                "other, and is the shadowing handler the weaker one?"
            ),
            severity="medium",
        )
        for clash in report.clashes
    )
    note = (
        f"{len(report.skipped)} function(s) had no canonical signature and were "
        "not checked"
        if report.skipped else ""
    )
    return AdapterResult(leads, note, bool(report.skipped))


def _short(text: str, limit: int = 80) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def _clone_drift(root: str) -> AdapterResult:
    from .clone_drift import scan_tree

    found, stats = scan_tree(root)
    leads = tuple(
        WayLead(
            technique="clone-drift",
            title=f"{item.name} lacks `{_short(item.missing_check)}`",
            category=ACCESS if item.severity == "high" else STATE,
            location=f"{item.path}:{item.line}",
            evidence=item.reason(),
            question=(
                f"is `{_short(item.missing_check)}` required in {item.name} where "
                + (f"{item.twin_name} has it" if item.name != item.twin_name
                   else f"the other `{item.twin_name}` has it")
                + ", and can a caller reach the gap?"
            ),
            severity=item.severity,
        )
        for item in found
    )
    note = f"compared {stats.units} unit(s) in {stats.files_read} file(s)"
    if stats.skipped_units:
        note += "; not compared: " + ", ".join(
            f"{count} {reason}" for reason, count in sorted(stats.skipped_units.items())
        )
    if stats.truncated:
        note += "; TRUNCATED at the unit or file cap"
    return AdapterResult(leads, note, stats.truncated)


RUNNERS: dict[str, Callable[[str], AdapterResult]] = {
    "rules": _rules,
    "chain-primitives": _chain_primitives,
    "siblings": _siblings,
    "selector-clash": _selector_clash,
    "clone-drift": _clone_drift,
}


TECHNIQUES: tuple[Technique, ...] = (
    Technique(
        key="rules",
        name="Language rule packs",
        discovers="known dangerous shapes in every language the scanner opens",
        needs=("source",),
        limitation=(
            "a rule is a proximity heuristic over text; its guard suppresses a "
            "lead, and a suppressed lead is recorded rather than dropped"
        ),
    ),
    Technique(
        key="chain-primitives",
        name="Chain primitives against value sinks",
        discovers=(
            "a chain-specific primitive (delegatecall, account owner, CPI, storage "
            "TTL) in the same file as a value-moving business flag"
        ),
        needs=("source",),
        limitation=(
            "same-file co-occurrence is not proof the two share an execution path"
        ),
    ),
    Technique(
        key="siblings",
        name="Guard asymmetry between siblings",
        discovers=(
            "an authority slot written by both a guarded and an unguarded function"
        ),
        needs=("source",),
        languages=("Solidity",),
        limitation=(
            "a guard-shaped modifier declared nowhere in the tree makes its writer "
            "UNKNOWN, never unguarded"
        ),
    ),
    Technique(
        key="selector-clash",
        name="Selector collision",
        discovers="one 4-byte selector produced by two different signatures",
        needs=("source",),
        languages=("Solidity",),
        limitation="a function whose canonical signature cannot be spelled is not checked",
    ),
    Technique(
        key="clone-drift",
        name="Copy drift",
        discovers=(
            "a check present in one copy of a near-identical function and absent "
            "from another"
        ),
        needs=("source",),
        limitation=(
            "text-level: a body the extractor cannot delimit is not compared, a "
            "check written differently is not a difference, and a copy past the "
            "similarity floor is not a clone"
        ),
    ),
    Technique(
        key="model-search",
        name="Certified model search",
        discovers="a sequence of operations that breaks a derived invariant",
        needs=("model",),
        executor=DEEP,
        command="blackheart pipeline --source PATH --compatibility RECORD",
        limitation="a witness is model-level until a PoC runs; a bounded miss is not clean",
    ),
    Technique(
        key="formulate",
        name="Exploitation derived from the codebase",
        discovers="hypotheses across eight levers (money, authority, delegation, state, ...)",
        needs=("model",),
        executor=DEEP,
        command="blackheart formulate --source PATH",
        limitation="a hypothesis is falsified by a search or named untestable, never assumed",
    ),
    Technique(
        key="relations",
        name="Relations the author relied on",
        discovers="a state relation a reachable sequence violates, with an oracle",
        needs=("model",),
        executor=DEEP,
        command="blackheart unnamed --source PATH",
        limitation="a relation with no oracle is UNVERIFIED, never a finding",
    ),
    Technique(
        key="metamorphic",
        name="Metamorphic divergence",
        discovers="a split-additivity, reversibility or commutativity break",
        needs=("model",),
        executor=DEEP,
        command="blackheart metamorphic --source PATH",
        limitation="NO_DIVERGENCE means not found in this relation set, never safe",
    ),
    Technique(
        key="manipulation",
        name="Market manipulation model",
        discovers="a priced scenario where the mechanism moves the price it settles at",
        needs=("model",),
        executor=DEEP,
        command="blackheart manipulation model --source PATH",
        limitation="an undeclared parameter is INCOMPLETE, never assumed",
    ),
    Technique(
        key="model-gaps",
        name="The model's own backlog",
        discovers="the constructs the model could not read, ranked by the classes they blind",
        needs=("model",),
        executor=DEEP,
        command="blackheart model-gaps PATH",
        limitation="a construct is a lead about the model, never a finding",
    ),
    Technique(
        key="blindspot",
        name="Differential fuzz on the blind region",
        discovers="a divergence between a target and its control on an unmodelled function",
        needs=("bytecode",),
        executor=DELEGATED_EXEC,
        command=("blackheart blindspot --source PATH --target-code HEX "
                 "--control-code HEX"),
        limitation=("it needs the two runtime programs, which this layer cannot "
                    "compile: with --target-code and --control-code it runs, and "
                    "without them it names the command. NO_DIVERGENCE is not "
                    "found within budget, never clean"),
    ),
    Technique(
        key="reverse",
        name="Closed component read from bytecode",
        discovers="dispatch-reachable functions, storage and call behaviour with no source",
        needs=("bytecode",),
        executor=DEEP,
        command="blackheart reverse --code HEX",
        limitation="a jump table leaves code unread and the result is INCOMPLETE",
    ),
    Technique(
        key="delta",
        name="Attack the change",
        discovers="the same pipeline, attributed to what changed since a git ref",
        needs=("git",),
        executor=DEEP,
        command="blackheart delta-audit --source PATH --since REF",
        limitation="a no-change run is INCOMPLETE, never a silent whole-tree audit",
    ),
    Technique(
        key="brain",
        name="Priced falsifier choice",
        discovers="which falsifier to spend on, from measured hit rates",
        needs=("model",),
        executor=DELEGATED_EXEC,
        command="blackheart brain think --source PATH",
        limitation="a ranking is not a result; every option still has to run",
    ),
    Technique(
        key="hunt",
        name="Whole-hunt composition",
        discovers="recall, search, certify, verify, order and remember in one run",
        needs=("model",),
        executor=DELEGATED_EXEC,
        command="blackheart hunt --source PATH",
        limitation="it never upgrades a lead; a bounded negative is not clean",
    ),
)

BY_KEY: dict[str, Technique] = {technique.key: technique for technique in TECHNIQUES}


def validate() -> list[str]:
    """Problems with the registry: a missing runner, a duplicate key, no reason."""
    problems: list[str] = []
    seen: set[str] = set()
    for technique in TECHNIQUES:
        if technique.key in seen:
            problems.append(f"duplicate technique key: {technique.key}")
        seen.add(technique.key)
        if technique.executor == IN_PROCESS:
            if technique.key not in RUNNERS:
                problems.append(f"{technique.key}: no runner registered")
            if technique.command:
                problems.append(f"{technique.key}: an in-process technique names a command")
        elif technique.executor == DEEP:
            if technique.key not in DEEP_RUNNERS:
                problems.append(f"{technique.key}: no deep runner registered")
            if not technique.command.startswith("blackheart "):
                problems.append(f"{technique.key}: deep technique names no command")
        elif technique.executor == DELEGATED_EXEC:
            if technique.key in RUNNERS or technique.key in DEEP_RUNNERS:
                problems.append(f"{technique.key}: delegated but has a runner")
            if not technique.command.startswith("blackheart "):
                problems.append(f"{technique.key}: delegated technique names no command")
        else:
            problems.append(f"{technique.key}: unknown executor {technique.executor!r}")
        if not technique.limitation:
            problems.append(f"{technique.key}: no limitation stated")
        for language in technique.languages:
            if language != "*" and registry.canonical(language) == "":
                problems.append(
                    f"{technique.key}: {language!r} is not a language this "
                    "repository knows"
                )
    return problems
