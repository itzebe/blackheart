"""The adversarial research campaign: auto-activated after modelling.

BLACKHEART is not a scanner. This module is the layer that, once a codebase has
been modelled, runs the *whole* adversarial loop with no manual class selection:

  1. **Original hypotheses** -- ``formulate`` derives how the target can be
     exploited from its own structure (eight levers: money, authority,
     delegation, state, ordering, information, availability, input), never from a
     historical signature.
  2. **Real experiments** -- each hypothesis is falsified by a bounded search over
     the executable model; a witness is a reproduced attack, not a claim.
  3. **Adversarial self-challenge** -- an optional guarded twin is modelled the
     same way; a finding the twin does *not* break is independently corroborated,
     and a finding the twin *also* breaks (``CONTROL_ALSO_VULNERABLE``) is
     rejected rather than reported.
  4. **Five-class novelty** -- every reproduced finding is classified ``KNOWN`` /
     ``VARIANT`` / ``NOVEL_HYPOTHESIS`` / ``NOVEL_VERIFIED`` / ``UNRESOLVED``
     against a supplied known-issue corpus. Novelty is never claimed without an
     adequate comparison: no corpus is ``UNRESOLVED``, never "new".
  5. **Persistence** -- every outcome is written to the research memory so a later
     run sees the disproven hypotheses and does not repeat them.

It adds **no engine**: each step calls a tested module and carries that module's
own verdict. A ``HELD`` hypothesis is a bounded negative, never "safe"; a
``BLIND`` target (no executable model) is reported as blind, never clean; and the
campaign never submits, deploys or touches an external system.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Iterable, Optional

#: Token overlap at which a hypothesis is treated as the *same* known issue.
KNOWN_OVERLAP = 0.75
#: Token overlap at which a hypothesis is treated as a *variant* of a known one.
VARIANT_OVERLAP = 0.40


class NoveltyClass(str, Enum):
    """How a reproduced finding relates to what is already known.

    ``KNOWN``          -- matches a corpus entry.
    ``VARIANT``        -- partially overlaps a corpus entry (a variant of it).
    ``NOVEL_HYPOTHESIS`` -- an original, reproduced hypothesis with no corpus
                          match, but not independently verified.
    ``NOVEL_VERIFIED`` -- an original, reproduced hypothesis, no corpus match,
                          and corroborated by the adversarial control.
    ``UNRESOLVED``     -- reproduced but no corpus to compare against, so novelty
                          cannot be claimed (never "novel").
    """

    KNOWN = "known"
    VARIANT = "variant"
    NOVEL_HYPOTHESIS = "novel_hypothesis"
    NOVEL_VERIFIED = "novel_verified"
    UNRESOLVED = "unresolved"


@dataclass
class HypothesisOutcome:
    """One derived hypothesis, its experiment result and its novelty class."""

    hypothesis_id: str
    lever: str
    component: str
    claim: str
    verdict: str                      # FALSIFIED | HELD | UNTESTABLE | BLIND
    sequence: list = field(default_factory=list)
    impact: str = ""
    value_moved: int = 0
    engine: str = ""
    evidence: list = field(default_factory=list)
    blind_spot: str = ""
    novelty: Optional[str] = None     # a NoveltyClass.value for a finding, else None
    control: str = ""                 # CONFIRMED_BY_CONTROL | CONTROL_ALSO_VULNERABLE | NO_CONTROL
    research_status: str = ""         # the InvestigationStatus persisted
    record_id: str = ""

    @property
    def found(self) -> bool:
        return self.verdict == "FALSIFIED" and self.control != "CONTROL_ALSO_VULNERABLE"

    def to_dict(self) -> dict:
        return {
            "hypothesis_id": self.hypothesis_id, "lever": self.lever,
            "component": self.component, "claim": self.claim,
            "verdict": self.verdict, "sequence": [list(s) for s in self.sequence],
            "impact": self.impact, "value_moved": self.value_moved,
            "engine": self.engine, "evidence": list(self.evidence),
            "blind_spot": self.blind_spot, "novelty": self.novelty,
            "control": self.control, "research_status": self.research_status,
            "record_id": self.record_id, "found": self.found,
        }


@dataclass
class CampaignResult:
    """The whole campaign: hypotheses, findings, novelty tally and next steps."""

    path: str
    language: str = ""
    status: str = "BLIND"
    modelled: bool = False
    model: str = ""
    hypotheses: list = field(default_factory=list)
    novelty: dict = field(default_factory=dict)
    known_corpus: bool = False
    control: str = ""
    persisted: int = 0
    memory_root: str = ""
    residual: dict = field(default_factory=dict)
    next_actions: list = field(default_factory=list)
    blind_spots: list = field(default_factory=list)
    manipulation: dict = field(default_factory=dict)
    algebraic: dict = field(default_factory=dict)
    note: str = ""

    @property
    def findings(self) -> list:
        return [h for h in self.hypotheses if h.found]

    def novelty_of(self, cls: "NoveltyClass") -> list:
        return [h for h in self.hypotheses if h.novelty == cls.value]

    def to_dict(self) -> dict:
        return {
            "path": self.path, "language": self.language, "status": self.status,
            "modelled": self.modelled, "model": self.model,
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "findings": [h.to_dict() for h in self.findings],
            "novelty": dict(self.novelty), "known_corpus": self.known_corpus,
            "control": self.control, "persisted": self.persisted,
            "memory_root": self.memory_root, "residual": dict(self.residual),
            "next_actions": list(self.next_actions),
            "blind_spots": list(self.blind_spots),
            "manipulation": dict(self.manipulation),
            "algebraic": dict(self.algebraic), "note": self.note,
        }


def _tokens(text: str) -> tuple[str, ...]:
    return tuple(t for t in re.split(r"[^a-z0-9]+", (text or "").lower()) if t)


def _corpus_text(entry: Any) -> tuple[str, str]:
    """Read one corpus entry as ``(id, text)``. Accepts a dict or a str."""
    if isinstance(entry, str):
        return "", entry
    if isinstance(entry, dict):
        eid = str(entry.get("id") or entry.get("key") or "")
        text = " ".join(str(entry.get(k) or "") for k in
                        ("title", "text", "summary", "description"))
        return eid, text
    # A KnownIssue-like object from program_intel.known
    eid = str(getattr(entry, "id", "") or getattr(entry, "key", "") or "")
    toks = getattr(entry, "match_tokens", None)
    if callable(toks):
        try:
            return eid, " ".join(toks())
        except Exception:  # noqa: BLE001 -- a malformed entry is skipped, not crashed
            pass
    text = str(getattr(entry, "text", "") or getattr(entry, "title", "") or "")
    return eid, text


def _corpus_class(entry: Any) -> str:
    """The vulnerability class a corpus entry declares, if any (never guessed)."""
    for key in ("class", "lever", "kind", "category"):
        if isinstance(entry, dict) and entry.get(key):
            return str(entry[key]).lower()
        value = getattr(entry, key, None)
        if value:
            return str(value).lower()
    return ""


def screen_known(claim: str, corpus: Iterable[Any], *, lever: str = "") -> tuple[bool, bool, str]:
    """Return ``(known_match, related_match, matched_id)`` by token overlap.

    A one-token entry is never a match (the same honesty rule the repo's own
    known-issue screen uses): a single shared word excludes nothing. When a
    corpus entry declares its class and it disagrees with ``lever``, a wording
    overlap is **not** the same issue -- a different vulnerability class is a
    different bug, so it does not mark this one ``KNOWN``.
    """
    hay = set(_tokens(claim))
    if not hay:
        return False, False, ""
    best, best_id = 0.0, ""
    for entry in corpus:
        eid, text = _corpus_text(entry)
        entry_class = _corpus_class(entry)
        if lever and entry_class and entry_class != lever.lower():
            continue
        needle = set(_tokens(text))
        if len(needle) < 2:
            continue
        overlap = len(hay & needle) / len(needle)
        if overlap > best:
            best, best_id = overlap, eid
    return best >= KNOWN_OVERLAP, best >= VARIANT_OVERLAP, best_id


def classify_novelty(*, reproduced: bool, verified: bool,
                     corpus_available: bool, known_match: bool,
                     related_match: bool) -> Optional[NoveltyClass]:
    """The five-class verdict for a *finding* (``reproduced``); ``None`` else.

    A non-reproduced hypothesis is not a finding and has no novelty class. A
    reproduced finding is ``KNOWN``/``VARIANT`` when the corpus places it, and
    otherwise ``NOVEL_VERIFIED`` (corroborated) or ``NOVEL_HYPOTHESIS`` (not yet
    corroborated). With **no corpus** the answer is ``UNRESOLVED`` -- novelty is
    never claimed without a comparison.
    """
    if not reproduced:
        return None
    if known_match:
        return NoveltyClass.KNOWN
    if related_match:
        return NoveltyClass.VARIANT
    if not corpus_available:
        return NoveltyClass.UNRESOLVED
    return NoveltyClass.NOVEL_VERIFIED if verified else NoveltyClass.NOVEL_HYPOTHESIS


def _research_status(verdict: str, control: str) -> str:
    """Map a hypothesis result onto the persistent investigation lifecycle."""
    if control == "CONTROL_ALSO_VULNERABLE":
        return "DISPROVEN"
    if verdict == "FALSIFIED":
        return "CONFIRMED" if control == "CONFIRMED_BY_CONTROL" else "UNCONFIRMED"
    if verdict == "HELD":
        return "DISPROVEN"        # the relation held: the idea is refuted here
    return "INCOMPLETE"           # UNTESTABLE / BLIND


def _same_lever_falsified(report: Any, lever: str) -> bool:
    return any(h.found and h.lever.value == lever for h in report.hypotheses)


def run_campaign(
    source: str,
    *,
    contract: str = "",
    control: str = "",
    depth: int = 4,
    budget: int = 200_000,
    known_corpus: Optional[Iterable[Any]] = None,
    research_root: str = "research/private/research",
    engagement: str = "research",
    persist: bool = True,
    verify: Optional[Callable[[HypothesisOutcome], bool]] = None,
    prior_memory: Any = None,
) -> CampaignResult:
    """Model ``source`` and run the adversarial campaign end to end.

    ``control`` is the guarded twin: when supplied it is modelled the same way and
    used as an independent corroboration (a finding it does not reproduce is
    ``CONFIRMED_BY_CONTROL``; one it *also* reproduces is rejected). ``known_corpus``
    is a list of known issues (dicts, strings, or ``KnownIssue`` objects) used only
    to classify novelty. ``verify`` is an optional caller-supplied verifier for a
    finding the control cannot reach.
    """
    from ..formulate import FALSIFIED, formulate  # noqa: PLC0415
    from ..pursuit import residual_for_status  # noqa: PLC0415

    corpus = list(known_corpus or ())
    result = CampaignResult(path=source, known_corpus=bool(corpus),
                            control=control, memory_root=research_root)

    report = formulate(source=source, contract=contract, depth=depth, budget=budget)
    result.language = report.language
    result.model = report.model
    result.status = report.status
    result.blind_spots = list(report.blind_spots)
    result.note = report.note
    result.modelled = report.tier == "EXECUTABLE"
    if not result.modelled:
        # No executable model: the scanner may still see the tree, but nothing
        # here is falsifiable. Report the blind spot; never a clean result.
        result.hypotheses = _blind_hypotheses(report)
        result.residual = residual_for_status("BLIND").to_dict()
        result.next_actions = _next_actions(result.residual)
        result.note = result.note or "no executable model: this target is blind, not clean"
        return _persist(result, research_root, engagement, persist, prior_memory)

    # Manipulation ideation (lead layer). It is surface-based, so a tree with no
    # Solidity/Vyper surface is reported UNSUPPORTED rather than silently skipped.
    result.manipulation = _manipulation_phase(source, contract, report.target)
    control_report = None
    if control:
        control_report = formulate(source=control, contract=contract,
                                   depth=depth, budget=budget)
    result.algebraic = _algebraic_phase(report.target)
    control_algebraic = _algebraic_phase(control_report.target) if control_report else None

    tally: dict[str, int] = {}
    for hyp in report.hypotheses:
        outcome = HypothesisOutcome(
            hypothesis_id=_hyp_id(hyp), lever=hyp.lever.value,
            component=hyp.subject, claim=hyp.claim, verdict=hyp.verdict,
            sequence=[list(s) for s in hyp.sequence], impact=hyp.impact,
            value_moved=int(getattr(hyp, "value_moved", 0) or 0),
            engine=hyp.engine, evidence=list(hyp.evidence),
            blind_spot=hyp.blind_spot)

        reproduced = hyp.verdict == FALSIFIED
        if reproduced and control_report is not None:
            if _same_lever_falsified(control_report, hyp.lever.value):
                outcome.control = "CONTROL_ALSO_VULNERABLE"
            else:
                outcome.control = "CONFIRMED_BY_CONTROL"
        elif reproduced:
            outcome.control = "NO_CONTROL"

        verified = outcome.control == "CONFIRMED_BY_CONTROL"
        if not verified and verify is not None and reproduced \
                and outcome.control != "CONTROL_ALSO_VULNERABLE":
            try:
                verified = bool(verify(outcome))
            except Exception:  # noqa: BLE001 -- a broken verifier is a gap, not a crash
                verified = False

        known_match, related_match, matched = screen_known(
            f"{hyp.claim} {hyp.detail} {hyp.subject}", corpus, lever=hyp.lever.value)
        novelty = classify_novelty(
            reproduced=reproduced and outcome.control != "CONTROL_ALSO_VULNERABLE",
            verified=verified, corpus_available=bool(corpus),
            known_match=known_match, related_match=related_match)
        outcome.novelty = novelty.value if novelty else None
        if matched and novelty:
            outcome.blind_spot = (outcome.blind_spot +
                                  f" | matched known issue {matched}").strip(" |")
        outcome.research_status = _research_status(hyp.verdict, outcome.control)
        result.hypotheses.append(outcome)
        if novelty:
            tally[novelty.value] = tally.get(novelty.value, 0) + 1

    for outcome in _algebraic_outcomes(result.algebraic, control_algebraic):
        known, related, matched = screen_known(
            f"{outcome.claim} {outcome.component}", corpus, lever=outcome.lever)
        novelty = classify_novelty(
            reproduced=outcome.found,
            verified=outcome.control == "CONFIRMED_BY_CONTROL",
            corpus_available=bool(corpus), known_match=known, related_match=related)
        outcome.novelty = novelty.value if novelty else None
        if matched and novelty:
            outcome.blind_spot += f" | matched known issue {matched}"
        outcome.research_status = _research_status(outcome.verdict, outcome.control)
        result.hypotheses.append(outcome)
        if novelty:
            tally[novelty.value] = tally.get(novelty.value, 0) + 1

    if result.findings:
        # A broken linear relation is a reproduced finding: the campaign's
        # verdict must say so, not inherit the formulate tier's 'leads only'.
        result.status = "FALSIFIED"
    result.novelty = tally
    if not result.findings:
        result.note = result.note or (
            "no hypothesis was reproduced inside the bound; a bounded negative "
            "is not a clean target")
    result.residual = residual_for_status(result.status).to_dict()
    result.next_actions = _next_actions(result.residual)
    return _persist(result, research_root, engagement, persist, prior_memory)


def _hyp_id(hyp: Any) -> str:
    from ..models import sha256_of  # noqa: PLC0415

    return "hyp-" + sha256_of(
        f"{hyp.lever.value}|{hyp.subject}|{hyp.claim}".encode())[:16]


def _blind_hypotheses(report: Any) -> list[HypothesisOutcome]:
    out = []
    for hyp in report.hypotheses:
        out.append(HypothesisOutcome(
            hypothesis_id=_hyp_id(hyp), lever=hyp.lever.value,
            component=hyp.subject, claim=hyp.claim, verdict=hyp.verdict,
            engine=hyp.engine, evidence=list(hyp.evidence),
            blind_spot=hyp.blind_spot, research_status="INCOMPLETE"))
    return out


def _next_actions(residual: dict) -> list[dict]:
    actions = residual.get("next_actions") if isinstance(residual, dict) else None
    return list(actions or [])


def should_skip(memory: Any, target: str, lever: str, verdict: str) -> bool:
    """Whether a hypothesis (target, class) is already exhausted in memory.

    A disproven idea is not re-run unless the new run *reproduces* it (a
    ``FALSIFIED`` verdict is new evidence that changes the conditions). This is
    the "do not repeat an exhausted hypothesis" rule the loop depends on; the
    signature is ``(target, class)``, the same one ``ResearchMemory`` exposes.
    """
    if memory is None:
        return False
    try:
        return (target, lever) in memory.disproven_signatures() and verdict != "FALSIFIED"
    except Exception:  # noqa: BLE001 -- a broken memory never blocks the loop
        return False


def _manipulation_phase(source: str, contract: str = "", target: Any = None) -> dict:
    """Manipulation ideation: the surface catalog for Solidity/Vyper, plus the
    universal model-level ideation every modelled language gets.

    The surface catalog needs names; the model-level ideation reads the model's
    own invariants, so a tree with no surface is ``MODEL_ONLY`` (leads from the
    model) -- never ``UNSUPPORTED`` for a modelled target, and never "clean".
    """
    model_leads: list = []
    if target is not None:
        try:
            from ..manipulation.model_leads import derive_model_leads  # noqa: PLC0415
            model_leads = derive_model_leads(target)
        except Exception:  # noqa: BLE001 -- model ideation is best-effort
            model_leads = []

    surface: Optional[dict] = None
    try:
        from ..manipulation import build_plan, compose_chains, match_contract  # noqa: PLC0415
        from ..manipulation.model import contracts_from_source  # noqa: PLC0415

        surfaces = list(contracts_from_source(source))
        if contract:
            named = [s for s in surfaces if getattr(s, "name", "") == contract]
            surfaces = named or surfaces
        if surfaces:
            everything = tuple(surfaces)
            plans = []
            for one in surfaces:
                report = match_contract(one, surfaces=everything)
                plans.append(build_plan(report, compose_chains(report)))
            leads = sum(len(getattr(plan, "leads", ())) for plan in plans)
            chains = sum(len(getattr(plan, "chains", ())) for plan in plans)
            surface = {"leads": leads, "chains": chains,
                       "targets": [plan.to_dict() for plan in plans]}
    except Exception as exc:  # noqa: BLE001 -- a lead stage must not sink the campaign
        surface = {"leads": 0, "chains": 0, "targets": [],
                   "error": f"{type(exc).__name__}: {exc}"}

    if surface is not None:
        total = surface["leads"] + len(model_leads)
        return {"status": "LEADS" if total else "NO_LEADS", "leads": total,
                "chains": surface["chains"], "targets": surface["targets"],
                "model_leads": model_leads, "surface_leads": surface["leads"],
                "detail": surface.get("error", "")}
    if model_leads:
        return {"status": "MODEL_ONLY", "leads": len(model_leads), "chains": 0,
                "model_leads": model_leads, "surface_leads": 0,
                "detail": ("the surface catalog needs a Solidity/Vyper surface; "
                           "model-level ideation ran on the target's invariants")}
    return {"status": "NO_LEADS", "leads": 0, "chains": 0,
            "model_leads": [], "surface_leads": 0,
            "detail": "no surface and no model invariant to ideate on"}


def _algebraic_phase(target: Any) -> dict:
    """Derive the target's own linear invariants and let the search break them.

    A new bug class the fixed families do not name: an arithmetic relation the
    code relies on (``total == pending + settled``) that a sequence violates.
    Universal (reads the model's numeric state), so it works for every language.
    """
    if target is None:
        return {"status": "BLIND", "classes": []}
    try:
        from ..relations.algebra import derive_algebraic_relations  # noqa: PLC0415
        from ..relations.discover import discover  # noqa: PLC0415

        relations, note = derive_algebraic_relations(target)
        if not relations:
            return {"status": "NO_RELATION", "classes": [], "generated": 0,
                    "note": note or "no linear invariant holds on the observed states"}
        report = discover(target, relations=relations, max_depth=3, max_states=20_000)
        classes = []
        for verdict in report.verdicts:
            if verdict.status != "CANDIDATE":
                continue
            classes.append({"relation": verdict.relation.rel_id,
                            "claim": verdict.relation.title,
                            "sequence": [list(step) for step in verdict.sequence],
                            "detail": verdict.detail})
        return {"status": "BROKEN" if classes else "HOLDS",
                "classes": classes, "generated": len(relations), "note": note}
    except Exception as exc:  # noqa: BLE001 -- a lead phase must not sink the campaign
        return {"status": "ERROR", "classes": [], "detail": f"{type(exc).__name__}: {exc}"}


def _algebraic_outcomes(algebraic: dict, control: Optional[dict]) -> list[HypothesisOutcome]:
    """Turn the broken linear relations into hypotheses, control-corroborated."""
    from ..models import sha256_of  # noqa: PLC0415

    control_ids = {cls["relation"] for cls in (control or {}).get("classes", [])}
    outcomes: list[HypothesisOutcome] = []
    for cls in algebraic.get("classes", []):
        outcome = HypothesisOutcome(
            hypothesis_id="hyp-alg-" + sha256_of(cls["relation"].encode())[:16],
            lever="state", component=cls["relation"], claim=cls["claim"],
            verdict="FALSIFIED", sequence=cls["sequence"],
            impact="a linear accounting relation the target relies on is broken",
            engine="relations.algebraic", evidence=[cls["relation"]],
            blind_spot="a linear invariant over the model's own arithmetic")
        if control is not None:
            outcome.control = ("CONTROL_ALSO_VULNERABLE"
                               if cls["relation"] in control_ids
                               else "CONFIRMED_BY_CONTROL")
        else:
            outcome.control = "NO_CONTROL"
        outcomes.append(outcome)
    return outcomes


def _persist(result: CampaignResult, root: str, engagement: str, persist: bool,
             prior_memory: Any) -> CampaignResult:
    """Write one ResearchRecord per hypothesis; never raise on a memory error."""
    if not persist:
        return result
    try:
        from ..models import InvestigationStatus, ResearchRecord, sha256_of  # noqa: PLC0415
        from . import ResearchMemory  # noqa: PLC0415

        memory = prior_memory or ResearchMemory(root, engagement=engagement)
        saved = 0
        for outcome in result.hypotheses:
            # Skip a hypothesis already disproven with no new evidence: the loop
            # must not repeat an exhausted idea.
            if should_skip(memory, result.path, outcome.lever, outcome.verdict):
                continue
            record = ResearchRecord(
                record_id="rc-" + outcome.hypothesis_id.removeprefix("hyp-"),
                target=result.path,
                target_revision=result.model,
                vulnerability_class=outcome.lever,
                hypothesis=outcome.claim,
                attack_strategy=outcome.engine or "formulate",
                actual_outcome=outcome.verdict,
                evidence_hashes=[sha256_of(str(outcome.sequence).encode())]
                if outcome.sequence else [],
                exploitability_verdict=(
                    "reachable" if outcome.found else
                    "rejected" if outcome.control == "CONTROL_ALSO_VULNERABLE"
                    else "not_reachable"),
                impact=outcome.impact,
                lessons=[outcome.blind_spot] if outcome.blind_spot else [],
                confidence="high" if outcome.found else "low",
                independently_verified=outcome.control == "CONFIRMED_BY_CONTROL",
                status=outcome.research_status
                or InvestigationStatus.INCOMPLETE.value,
            )
            memory.save(record)
            outcome.record_id = record.record_id
            saved += 1
        result.persisted = saved
    except Exception as exc:  # noqa: BLE001 -- persistence is best-effort, never a crash
        result.blind_spots.append(
            f"research memory unavailable: {type(exc).__name__}: {exc}")
    return result


def render(result: CampaignResult) -> str:
    """A compact operator log: what was hypothesised, found and how novel."""
    lines = [f"adversarial campaign source={result.path} status={result.status}"
             f" modelled={'yes' if result.modelled else 'no'}"]
    if not result.modelled:
        lines.append(f"  BLIND  {result.note or 'no executable model'}")
        return "\n".join(lines)
    for h in result.hypotheses:
        mark = {"FALSIFIED": "!!", "HELD": "  ", "UNTESTABLE": " ?",
                "BLIND": " ?"}.get(h.verdict, " ?")
        nov = f" [{h.novelty}]" if h.novelty else ""
        ctl = f" ({h.control})" if h.control and h.control != "NO_CONTROL" else ""
        seq = (" | " + " -> ".join(f"{a}:{o}" for o, a in h.sequence[:6])
               if h.sequence else "")
        lines.append(f"  {mark} {h.lever:<12} {h.verdict:<10}{nov}{ctl}"
                     f" {h.component}: {h.claim[:80]}{seq}")
    if result.novelty:
        lines.append("  novelty: " + ", ".join(
            f"{k}={v}" for k, v in sorted(result.novelty.items())))
    if result.algebraic:
        alg = result.algebraic
        lines.append(f"  algebraic: {alg.get('status', '')}"
                     f" ({len(alg.get('classes', []))} broken linear relation(s))"
                     + (f" -- {alg['note']}" if alg.get("note") else ""))
    if result.manipulation:
        m = result.manipulation
        extra = f" -- {m['detail']}" if m.get("detail") else ""
        lines.append(f"  manipulation: {m.get('status', '')}"
                     f" ({m.get('leads', 0)} lead(s), {m.get('chains', 0)} chain(s)){extra}")
    if result.persisted:
        lines.append(f"  persisted {result.persisted} record(s) to {result.memory_root}")
    if result.next_actions:
        lines.append("  next: " + "; ".join(
            str(a.get("action") or a.get("kind") or a) for a in result.next_actions[:3]))
    if result.note:
        lines.append(f"  note: {result.note}")
    return "\n".join(lines)
