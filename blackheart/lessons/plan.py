"""Formulate executable attack conjectures from a digest.

Three sources, all deterministic and all bounded:

* a **compound** the chain matrix found -- a chain primitive next to a
  value-moving business flag in one file;
* a **tactic** the learned corpus matched -- a mechanism with a probe;
* an **undeclared pair** -- two matched classes in one file that the declared
  composition table does not chain. That is the engine *formulating* a new way in,
  and it is labelled a conjecture because the pairing has no evidence behind it.

Every conjecture names the executable model that can falsify it and the command
that runs that model. A conjecture is never a finding, and a model firing proves
the model works, not that the target is vulnerable.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from ..invariants.coverage import CATEGORY_EXTRA_KINDS, CATEGORY_KIND
from ..invariants.registry import TARGET_SPECS, differential_pairs
from ..tactics.compose import COMPOSES, MAX_MATCH_FILES, match_tree_report
from .digest import Digest

ORIGINS = ("compound", "tactic", "undeclared-pair")
_PRIORITY = {origin: index for index, origin in enumerate(ORIGINS)}


@dataclass
class Conjecture:
    id: str
    origin: str
    chain: str
    category: str
    path: str
    line: int
    evidence: str
    question: str
    model: str = ""
    guarded: str = ""
    falsify: str = ""
    status: str = "CONJECTURE"

    def to_dict(self) -> dict:
        return {
            "id": self.id, "origin": self.origin, "chain": self.chain,
            "category": self.category, "path": self.path, "line": self.line,
            "evidence": self.evidence, "question": self.question,
            "model": self.model, "guarded": self.guarded,
            "falsify": self.falsify, "status": self.status,
        }


@dataclass
class Plan:
    root: str
    conjectures: list[Conjecture] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    #: How much of the tree the plan actually read. A plan that read part of a
    #: tree is a partial plan, and it says so.
    coverage: dict = field(default_factory=dict)

    @property
    def verdict(self) -> str:
        return "CONJECTURES" if self.conjectures else "NO_CONJECTURES"

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "verdict": self.verdict,
            "conjectures": [c.to_dict() for c in self.conjectures],
            "by_origin": {origin: sum(1 for c in self.conjectures if c.origin == origin)
                          for origin in ORIGINS},
            "coverage": dict(self.coverage),
            "notes": list(self.notes),
            "doctrine": ("a conjecture is a question with a model; only a witness "
                         "that an independent verifier reproduces becomes a finding"),
        }


def _pairs_by_category() -> dict[str, tuple[str, str]]:
    """``category -> (vulnerable target, guarded target)``.

    Pairing follows the registry's own rule (``differential_pairs``): a guarded
    twin is the next entry with the same kind. Picking "the first guarded name in
    the category" instead would pair a model with a stranger's twin.
    """
    kinds = {spec.name: spec.kind for spec in TARGET_SPECS}
    categories_of_kind: dict[str, list[str]] = {}
    for category, kind in CATEGORY_KIND.items():
        categories_of_kind.setdefault(kind, []).append(category)
    for category, kinds_ in CATEGORY_EXTRA_KINDS.items():
        for kind in kinds_:
            categories_of_kind.setdefault(kind, []).append(category)
    out: dict[str, tuple[str, str]] = {}
    fallback: dict[str, tuple[str, str]] = {}
    for vulnerable, guarded in differential_pairs():
        # ``vulnerable``/``safe`` is the generic reference pair; a class with a
        # specific model should name that model, not the sanity-check pair.
        target = fallback if vulnerable == "vulnerable" else out
        for category in categories_of_kind.get(kinds.get(vulnerable, ""), ()):
            target.setdefault(category, (vulnerable, guarded))
    for category, pair in fallback.items():
        out.setdefault(category, pair)
    return out


def _conjecture_id(origin: str, path: str, line: int, category: str) -> str:
    raw = f"{origin}|{path}|{line}|{category}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _falsify(pair: tuple[str, str]) -> str:
    vulnerable, guarded = pair
    return f"blackheart demonstrate --pair {vulnerable}/{guarded}" if guarded else ""


def formulate(digest: Digest, tactics=(), corpus=None,
              max_conjectures: int = 60,
              max_files: int = MAX_MATCH_FILES) -> Plan:
    """Turn a digest into ranked, falsifiable conjectures."""
    plan = Plan(root=digest.root)
    pairs = _pairs_by_category()
    seen: set[tuple[str, int, str, str]] = set()

    def add(origin: str, chain: str, category: str, path: str, line: int,
            evidence: str, question: str) -> None:
        key = (origin, line, path, category)
        if key in seen:
            return
        seen.add(key)
        vulnerable, guarded = pairs.get(category, ("", ""))
        plan.conjectures.append(Conjecture(
            id=_conjecture_id(origin, path, line, category), origin=origin,
            chain=chain, category=category, path=path, line=line,
            evidence=evidence[:200], question=question, model=vulnerable,
            guarded=guarded, falsify=_falsify((vulnerable, guarded)) if vulnerable else "",
        ))

    if digest.chain_report is not None:
        for lead in digest.chain_report.compound_leads:
            add("compound", lead.chain, lead.business_category, lead.path,
                lead.business_line, f"{lead.chain_rule} + {lead.business_rule}",
                lead.question)

    report = (match_tree_report(list(tactics), digest.root, max_files=max_files)
              if tactics else None)
    matches = list(report.matches) if report else []
    if report is not None:
        plan.coverage = report.to_dict()
        if report.truncated:
            plan.notes.append(
                f"read {report.files_scanned} of {report.files_available} code "
                f"files (--max-files): the rest were not matched, so a missing "
                f"conjecture is not evidence of absence")
    for match in matches:
        if not match.category:
            continue
        add("tactic", "", match.category, match.file, match.line,
            f"{match.tactic_id}: {', '.join(match.hits[:3])}",
            (f"Does this mechanism reach a value-moving path in this file, and "
             f"can an unprivileged caller trigger it? (class: {match.category})"))

    # Undeclared pairs: two matched classes in one file that the declared
    # composition table does not chain. A conjecture, never a tactic.
    edges = {}
    if corpus is not None:
        edges = {**corpus.observed_edges(), **corpus.executed_edges()}
    by_file: dict[str, dict[str, int]] = {}
    for match in matches:
        if match.category:
            by_file.setdefault(match.file, {}).setdefault(match.category, match.line)
    for path, categories in sorted(by_file.items()):
        names = sorted(categories)
        for index, first in enumerate(names):
            for second in names[index + 1:]:
                if second in COMPOSES.get(first, ()) or first in COMPOSES.get(second, ()):
                    continue
                if f"{first}|{second}" in edges or f"{second}|{first}" in edges:
                    continue
                # The class that appears later is the effect; ties break by name.
                terminal = (second if categories[second] > categories[first]
                            else first if categories[first] > categories[second]
                            else second)
                add("undeclared-pair", "", terminal, path, categories[terminal],
                    f"{first} and {second} meet in one file",
                    (f"Class {first} and class {second} meet in this file and the "
                     f"declared composition table does not pair them. Is there a "
                     f"sequence where {first} sets up {second}? This pairing is a "
                     f"conjecture, not a learned tactic."))

    plan.conjectures.sort(key=lambda c: (_PRIORITY.get(c.origin, 9), c.chain,
                                         c.path, c.line))
    if len(plan.conjectures) > max_conjectures:
        plan.notes.append(f"{len(plan.conjectures) - max_conjectures} more "
                          f"conjecture(s) not shown; raise --max")
        plan.conjectures = plan.conjectures[:max_conjectures]

    plan.notes.append("a named model is the ledger's representative pair for the "
                      "class; running it shows whether that model is sound, not "
                      "whether this file is exploitable")
    plan.notes.append(f"the plan says where to look; `blackheart pursue --source "
                      f"{digest.root}` is the search that tries to make it happen")
    if not tactics:
        plan.notes.append("no tactic corpus loaded: run `blackheart lessons sync` "
                          "to learn from public sources")
    elif matches:
        plan.notes.append("a tactic match is a lead from the learned corpus; a "
                          "generic signal (a bare `withdraw` or `-=`) is weak, and "
                          "only the model run can tell them apart")
    unmodelled = sorted({c.category for c in plan.conjectures
                         if c.category and c.category not in pairs})
    for category in unmodelled:
        plan.notes.append(f"category {category} has no executable model; see "
                          f"`blackheart coverage` and `blackheart lessons backlog`")
    return plan


def render(plan: Plan) -> str:
    counts = ", ".join(f"{origin} {sum(1 for c in plan.conjectures if c.origin == origin)}"
                       for origin in ORIGINS)
    lines = [f"attack plan: {plan.root}",
             f"conjectures: {len(plan.conjectures)} ({counts})"]
    if plan.coverage:
        lines.append(f"coverage: read {plan.coverage['files_scanned']} of "
                     f"{plan.coverage['files_available']} code files"
                     + ("  (TRUNCATED: raise --max-files)"
                        if plan.coverage.get("truncated") else ""))
    for index, item in enumerate(plan.conjectures, start=1):
        model = f"{item.model} / {item.guarded}" if item.model else "UNMODELLED"
        lines.append(f"  {index:2}. [{item.origin.upper():14}] {item.category:24} "
                     f"{item.path}:{item.line}")
        lines.append(f"      evidence: {item.evidence}")
        lines.append(f"      model:    {model}")
        if item.falsify:
            lines.append(f"      falsify:  {item.falsify}")
        lines.append(f"      Q:        {item.question}")
    for note in plan.notes:
        lines.append(f"  note: {note}")
    lines.append("A conjecture is a question with a model, never a finding.")
    return "\n".join(lines)
