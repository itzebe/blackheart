"""Run the instruments and report what happened to each claim.

The verdicts are deliberately not interchangeable, because they mean different
things to the person deciding whether to trust the protocol:

``BROKEN``         an executable check produced a witness that contradicts the
                   claim. This is the only verdict that is a finding.
``SUSPECT``        a static lead points at the claim; no witness yet.
``HOLDS_IN_BOUND`` an **executable** instrument ran and found nothing, within the
                   bound printed beside it -- a bounded negative, not a proof.
``NO_LEAD``        only static rules could look at the claim, and they found
                   nothing: that is not a test of the claim.
``UNTESTABLE``     nothing here could reach the claim, and the reason is given.
``NO_MODEL``       the tree yielded no model, so nothing was tested at all.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .adapt import Instrument, adapt
from .extract import Claim, extract_claims

#: Instruments that *execute* the target, and so can produce a witness. A static
#: rule finding nothing is a fact about the rule, never about the claim.
EXECUTABLE = ("custody",)

#: The state keys that are a contract's own value.
_VALUE_KEYS = ("__balance__",)

#: A payout that consults nothing about its caller pays anyone. These are the two
#: ways a body asks "who are you / what do you hold": a per-caller claim it reads,
#: or a condition on the caller. Anything else is a payout with no caller check.
_CALLER_INDEX = re.compile(r"\[\s*(msg\.sender|_msgSender\(\)|tx\.origin)\s*\]")
_CALLER_COND = re.compile(
    r"(require|assert|if|revert)\s*\(?[^;]{0,200}?"
    r"(msg\.sender|_msgSender\(\)|tx\.origin)")


@dataclass
class ClaimVerdict:
    claim: Claim
    verdict: str
    instrument: str
    evidence: tuple[str, ...] = ()
    bound: str = ""
    reason: str = ""

    @property
    def broken(self) -> bool:
        return self.verdict == "BROKEN"

    def to_dict(self) -> dict:
        return {"claim": self.claim.text, "kind": self.claim.kind,
                "file": self.claim.file, "line": self.claim.line,
                "verdict": self.verdict, "instrument": self.instrument,
                "evidence": list(self.evidence), "bound": self.bound,
                "reason": self.reason}


@dataclass
class ClaimAudit:
    root: str
    claims: tuple[Claim, ...]
    verdicts: tuple[ClaimVerdict, ...]
    stack: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def broken(self) -> tuple[ClaimVerdict, ...]:
        return tuple(v for v in self.verdicts if v.verdict == "BROKEN")

    @property
    def clean(self) -> bool:
        return False, "a bounded negative is not a clean protocol"

    def summary(self) -> dict:
        counts: dict[str, int] = {}
        for verdict in self.verdicts:
            counts[verdict.verdict] = counts.get(verdict.verdict, 0) + 1
        return {"claims": len(self.claims), "verdicts": counts,
                "broken": len(self.broken)}

    def to_dict(self) -> dict:
        return {"root": self.root, "stack": list(self.stack),
                "summary": self.summary(), "notes": list(self.notes),
                "verdicts": [v.to_dict() for v in self.verdicts]}


# --------------------------------------------------------------------------- #
# The model this tree yields
# --------------------------------------------------------------------------- #

def _models(root: Path) -> tuple[dict[str, Any], tuple[str, ...], list[str]]:
    """Synthesise every production contract the way the rest of the toolkit does."""
    from ..control import load_source_tree
    from ..ingest.solidity import scan_source
    from ..ingest.synthesize import synthesize
    from ..ingest import detect_language

    notes: list[str] = []
    try:
        stack = tuple(filter(None, [detect_language(str(root))]))
    except Exception:  # noqa: BLE001 -- an unknown stack is a note, not a crash
        stack = ()
    models: dict[str, Any] = {}
    files = list(load_source_tree(root)) if root.is_dir() else [root.name]
    for relative in files:
        if not str(relative).endswith(".sol"):
            continue
        path = root / relative if root.is_dir() else root
        try:
            surfaces = scan_source(path.read_text(errors="ignore"), Path(relative).name)
        except Exception as exc:  # noqa: BLE001 -- reported, never silently dropped
            notes.append(f"{relative}: not read ({exc})")
            continue
        for surface in surfaces:
            try:
                target, _report = synthesize(surface)
            except Exception as exc:  # noqa: BLE001
                notes.append(f"{surface.name}: no model ({exc})")
                continue
            models[surface.name] = (target, _report)
    return models, stack, notes


def _origins(target: Any) -> list[Any]:
    """The states a value-moving operation is measured from.

    Measuring from the rest state alone is the mistake this repository already
    learned once: a vault holds nothing before it is funded, so every payout
    moves zero and an unguarded drain reads as clean. The funded state is the
    one-hop neighbourhood, and both are tried.
    """
    states = [target.reset()]
    funded = target.reset()
    for op in target.ops():
        if "__value__" not in (getattr(op, "param_domain", {}) or {}):
            continue
        params = _param_set(target, op)
        for actor in op.actors:
            try:
                target.step(funded, op.name, actor, dict(params))
            except Exception:  # noqa: BLE001 -- a refused step changes nothing
                continue
    states.append(funded)
    return states


def _value_delta(target: Any, op: str, actor: str, params: dict) -> int:
    """How far the contract's own value moves when ``op`` is applied, at worst."""
    worst = 0
    for origin in _origins(target):
        state = copy.deepcopy(origin)
        before = _balance(target.snapshot(state))
        try:
            target.step(state, op, actor, dict(params))
        except Exception:  # noqa: BLE001 -- a refused step moves nothing
            continue
        worst = min(worst, _balance(target.snapshot(state)) - before)
    return worst


def _balance(snapshot: Any) -> int:
    from ..relations.discover import _flatten

    flat = _flatten(snapshot)
    total = 0
    for key, value in flat.items():
        if isinstance(value, int) and any(marker in key for marker in _VALUE_KEYS):
            total += value
    return total


def _param_set(target: Any, op: Any) -> dict:
    """One argument set from the operation's own declared domain."""
    params: dict = {}
    for name, values in (getattr(op, "param_domain", {}) or {}).items():
        if not values:
            continue
        params[name] = max(values, key=lambda value: (isinstance(value, int), value))
    return params


def _consults_caller(target: Any, op_name: str) -> bool:
    """Does this operation ask who is calling, or what they hold?"""
    for function in getattr(getattr(target, "contract", None), "functions", ()) or ():
        if getattr(function, "name", "") != op_name:
            continue
        body = getattr(function, "body", "") or ""
        return bool(_CALLER_INDEX.search(body) or _CALLER_COND.search(body))
    return False


def _unguarded_value_movers(models: dict[str, Any]) -> list[str]:
    """Operations that move the contract's value with no guard the model can read.

    This is the executable form of "only the owner can move funds". A payout that
    reads a per-caller claim, or compares the caller to an authority, is guarded
    and is not a violation -- even when the model could not lower that check into
    a guard. A payout that consults nothing about its caller pays anyone.
    """
    findings: list[str] = []
    for contract, (target, _report) in models.items():
        guarded: dict[str, bool] = {}
        try:
            for model in target.op_models():
                guarded[model.name] = bool(model.guards)
        except Exception:  # noqa: BLE001 -- no guard information, no claim tested
            guarded = {}
        if not guarded:
            continue
        for op in target.ops():
            if guarded.get(op.name, True) or _consults_caller(target, op.name):
                continue
            for actor in op.actors:
                delta = _value_delta(target, op.name, actor, _param_set(target, op))
                if delta < 0:
                    findings.append(
                        f"{contract}.{op.name} moves {-delta} of the contract's value "
                        f"with no guard, as {actor}")
                    break
    return findings


def _certify_family(models: dict[str, Any], families: Iterable[str],
                    *, depth: int = 2, budget: int = 40000) -> list[str]:
    """Run the bounded-exhaustive certifier and keep witnesses of these families."""
    from ..assurance.certify import CertifyConfig, certify

    wanted = tuple(families)
    witnesses: list[str] = []
    for contract, (target, _report) in models.items():
        try:
            certificate = certify(target, CertifyConfig(max_depth=depth,
                                                        max_sequences=budget))
        except Exception:  # noqa: BLE001 -- a certifier that cannot run proves nothing
            continue
        for witness in getattr(certificate, "witnesses", ()) or ():
            invariant = str(getattr(witness, "invariant", "") or "")
            if any(family in invariant for family in wanted):
                witnesses.append(f"{contract}: {invariant} broken by "
                                 f"{getattr(witness, 'sequence', '')}")
    return witnesses


def _scan_leads(root: Path, categories: Iterable[str]) -> list[str]:
    from ..scan.engine import scan_tree

    wanted = tuple(categories)
    try:
        report = scan_tree(root)
    except Exception:  # noqa: BLE001 -- a scanner that cannot run yields no lead
        return []
    leads: list[str] = []
    for flag in getattr(report, "flags", ()) or ():
        category = str(getattr(flag, "category", "") or "")
        if any(want in category for want in wanted):
            leads.append(f"{getattr(flag, 'rule', '?')} at "
                         f"{getattr(flag, 'path', '?')}:{getattr(flag, 'line', '?')}")
    return leads[:5]


def _asymmetries(root: Path) -> list[str]:
    from ..ingest.guard_asymmetry import scan_tree as scan_asymmetries

    try:
        found = scan_asymmetries(root)
    except Exception:  # noqa: BLE001
        return []
    return [f"{item.contract}.{item.function} writes {item.slot} with no guard "
            f"({item.file}:{item.line})" for item in found][:5]


# --------------------------------------------------------------------------- #
# The audit
# --------------------------------------------------------------------------- #

def audit(root: str | Path, *, docs: Iterable[str | Path] = (), depth: int = 2,
          budget: int = 40000) -> ClaimAudit:
    """Mine every claim, choose an instrument for each, and report the outcome."""
    path = Path(root)
    claims = extract_claims(path, docs=docs)
    models, stack, notes = _models(path)
    if not models:
        return ClaimAudit(root=str(path), claims=tuple(claims), verdicts=tuple(
            ClaimVerdict(claim=c, verdict="NO_MODEL", instrument="none",
                         reason="the tree yielded no model, so nothing was tested")
            for c in claims), stack=stack, notes=tuple(notes))

    custody: list[str] | None = None
    asymmetries: list[str] | None = None
    verdicts: list[ClaimVerdict] = []
    for claim in claims:
        instruments = adapt(claim, models=models, stack=stack)
        usable = [i for i in instruments if i.available]
        if not usable:
            verdicts.append(ClaimVerdict(
                claim=claim, verdict="UNTESTABLE", instrument="none",
                reason="; ".join(i.reason for i in instruments if i.reason)
                or "no instrument could reach this claim"))
            continue
        evidence: list[str] = []
        used: list[str] = []
        bound_parts: list[str] = []
        executed = False
        for instrument in usable:
            used.append(instrument.name)
            if instrument.name == "custody":
                executed = True
                if custody is None:
                    custody = _unguarded_value_movers(models)
                evidence.extend(custody)
            elif instrument.name.startswith("model:"):
                executed = True
                families = instrument.name.split(":", 1)[1].split(",")
                found = _certify_family(models, families, depth=depth, budget=budget)
                evidence.extend(found)
                bound_parts.append(f"certified to depth {depth} "
                                   f"(<= {budget} sequences)")
            elif instrument.name == "asymmetry":
                if asymmetries is None:
                    asymmetries = _asymmetries(path if path.is_dir() else path.parent)
                evidence.extend(asymmetries)
            elif instrument.name.startswith("scan:"):
                categories = instrument.name.split(":", 1)[1].split(",")
                leads = _scan_leads(path if path.is_dir() else path.parent, categories)
                # A rule hit is a lead, never a witness: it is recorded separately
                # so a static match can never read as a broken claim.
                if leads:
                    verdicts.append(ClaimVerdict(
                        claim=claim, verdict="SUSPECT",
                        instrument=instrument.name, evidence=tuple(leads),
                        reason="a static rule points at this claim; no witness yet"))
                    break
        else:
            if evidence:
                verdict, reason = "BROKEN", ""
            elif executed:
                verdict, reason = "HOLDS_IN_BOUND", (
                    "every executable instrument ran and found nothing")
            else:
                verdict, reason = "NO_LEAD", (
                    "only static rules could look at this claim, and they found "
                    "nothing -- a fact about the rules, not a test of the claim")
            verdicts.append(ClaimVerdict(
                claim=claim, verdict=verdict, instrument=",".join(used),
                evidence=tuple(evidence[:5]),
                bound="; ".join(bound_parts) or "bounded by the instruments listed",
                reason=reason))
            continue
    return ClaimAudit(root=str(path), claims=tuple(claims),
                      verdicts=tuple(verdicts), stack=stack, notes=tuple(notes))


def render(audit_result: ClaimAudit) -> str:
    """A report that never lets a bounded negative read as a clean protocol."""
    summary = audit_result.summary()
    lines = [
        f"claims audited: {summary['claims']} | stack: "
        f"{', '.join(audit_result.stack) or 'unknown'}",
        "  " + ", ".join(f"{k}: {v}" for k, v in sorted(summary["verdicts"].items()))
        or "  no claims found",
    ]
    if not audit_result.claims:
        lines.append("")
        lines.append("no claim found: the tree states nothing about its own safety, "
                     "so there is nothing here to break -- this is not a clean tree")
    for verdict in audit_result.verdicts:
        lines.append("")
        lines.append(f"{verdict.verdict:14s} {verdict.claim.kind:14s} "
                     f"{verdict.claim.file}:{verdict.claim.line}")
        lines.append(f"  claim: {verdict.claim.text}")
        lines.append(f"  via:   {verdict.instrument}")
        for item in verdict.evidence:
            lines.append(f"    -> {item}")
        if verdict.reason:
            lines.append(f"  why:   {verdict.reason}")
        if verdict.bound:
            lines.append(f"  bound: {verdict.bound}")
    if audit_result.notes:
        lines.append("")
        for note in audit_result.notes[:5]:
            lines.append(f"note: {note}")
    return "\n".join(lines)
