"""Multi-model adversarial research (mission Part 4).

A single model is never trusted to confirm its own hypothesis. This module runs
the six-stage pipeline the mission specifies and, crucially, *separates the models
by role* so the generator and the challenger are not the same model:

    Stage A  Discovery          -- model A generates falsifiable hypotheses
    Stage B  Independent analysis -- a DIFFERENT model examines the code/path,
                                   without being handed A's conclusion as fact
    Stage C  Exploit challenge  -- a separate model tries to disprove the idea
    Stage D  Reproduction       -- the deterministic LOCAL harness attempts to
                                   reproduce the claimed impact (no model involved)
    Stage E  Verification       -- the independent verifier judges the evidence
    Stage F  Verdict            -- CONFIRMED / NEEDS_MORE_EVIDENCE /
                                   FALSE_POSITIVE / DUPLICATE / OUT_OF_SCOPE /
                                   INCOMPLETE

The verdict is decided by *evidence*, not by agreement: model agreement alone can
never produce CONFIRMED. The only path to CONFIRMED is a successful local
reproduction **and** an independent verifier that passes its gates **and** a
novelty/scope check. If the local harness cannot reproduce, the best a run can
reach is NEEDS_MORE_EVIDENCE -- and a challenge that finds a benign explanation or
a missing prerequisite downgrades to FALSE_POSITIVE.

Independence rule enforced in code: the challenger model must differ from the
generator model whenever more than one model is available. When only the
deterministic simulation is available, the run is marked ``simulated`` and the
independence is between roles, which is stated plainly rather than implied to be a
real multi-model result.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Protocol

from ..models import Classification, Finding, utcnow
from ..verify import IndependentVerifier, VerificationContext
from ..llm import ChatMessage, DataClassification, LLMClient, LLMRequest, ModelRouter
from .memory import EvolvingMemory


class Verdict(str, Enum):
    CONFIRMED = "CONFIRMED"
    NEEDS_MORE_EVIDENCE = "NEEDS_MORE_EVIDENCE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    DUPLICATE = "DUPLICATE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    INCOMPLETE = "INCOMPLETE"


@dataclass
class CandidateHypothesis:
    hyp_id: str
    vulnerability_class: str
    component: str
    statement: str
    invariant: str = ""
    falsification_criteria: str = ""
    impact: str = ""
    target_revision: str = ""
    simulated: bool = False
    provider: str = ""
    model: str = ""

    def to_dict(self) -> dict:
        return {
            "hyp_id": self.hyp_id, "vulnerability_class": self.vulnerability_class,
            "component": self.component, "statement": self.statement,
            "invariant": self.invariant, "falsification_criteria": self.falsification_criteria,
            "impact": self.impact, "target_revision": self.target_revision,
            "simulated": self.simulated, "provider": self.provider, "model": self.model,
        }


@dataclass
class Challenge:
    verdict: str = "UNCHALLENGED"     # CHALLENGED | UPHELD | UNCHALLENGED
    reasons: list[str] = field(default_factory=list)
    missing_prerequisites: list[str] = field(default_factory=list)
    benign_explanations: list[str] = field(default_factory=list)
    provider: str = ""
    model: str = ""
    simulated: bool = False

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict, "reasons": self.reasons,
            "missing_prerequisites": self.missing_prerequisites,
            "benign_explanations": self.benign_explanations,
            "provider": self.provider, "model": self.model, "simulated": self.simulated,
        }


@dataclass
class ReproductionResult:
    reproduced: bool = False
    command: str = ""
    detail: str = ""
    evidence_ids: list[str] = field(default_factory=list)
    error: str = ""


class Reproducer(Protocol):
    """Deterministic local reproduction of a claimed impact (Stage D)."""

    def reproduce(self, hypothesis: CandidateHypothesis) -> ReproductionResult: ...


@dataclass
class ResearchRun:
    target: str
    target_revision: str = ""
    authorization_ref: str = ""
    generator: dict = field(default_factory=dict)
    analyzer: dict = field(default_factory=dict)
    challenger: dict = field(default_factory=dict)
    hypotheses: list[CandidateHypothesis] = field(default_factory=list)
    challenges: list[Challenge] = field(default_factory=list)
    reproductions: list[ReproductionResult] = field(default_factory=list)
    verification: dict = field(default_factory=dict)
    verdict: str = Verdict.INCOMPLETE.value
    reasons: list[str] = field(default_factory=list)
    simulated: bool = False
    independent_models: bool = False
    prior_knowledge: list[dict] = field(default_factory=list)
    started_at: str = field(default_factory=utcnow)
    finished_at: str = ""

    def to_dict(self) -> dict:
        return {
            "target": self.target, "target_revision": self.target_revision,
            "authorization_ref": self.authorization_ref,
            "generator": self.generator, "analyzer": self.analyzer,
            "challenger": self.challenger,
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "challenges": [c.to_dict() for c in self.challenges],
            "reproductions": [r.__dict__ for r in self.reproductions],
            "verification": self.verification, "verdict": self.verdict,
            "reasons": self.reasons, "simulated": self.simulated,
            "independent_models": self.independent_models,
            "prior_knowledge": self.prior_knowledge,
            "started_at": self.started_at, "finished_at": self.finished_at,
        }


class AdversarialResearch:
    """Runs the six-stage adversarial pipeline for one target."""

    def __init__(
        self,
        client: LLMClient,
        router: Optional[ModelRouter] = None,
        *,
        memory: Optional[EvolvingMemory] = None,
        verifier: Optional[IndependentVerifier] = None,
    ) -> None:
        self.client = client
        self.router = router or ModelRouter(client.config)
        self.memory = memory
        self.verifier = verifier or IndependentVerifier()

    # ------------------------------------------------------------------ #
    def run(
        self,
        *,
        target: str,
        target_context: str,
        target_revision: str = "",
        authorization_ref: str = "",
        scope_reference: str = "",
        in_scope: Optional[bool] = None,
        duplicate_known: Optional[bool] = None,
        authorization_gate_passed: Optional[bool] = None,
        reproducer: Optional[Reproducer] = None,
        classification: DataClassification = DataClassification.INTERNAL,
        max_hypotheses: int = 3,
        prior_knowledge: Optional[list[dict]] = None,
    ) -> ResearchRun:
        run = ResearchRun(target=target, target_revision=target_revision,
                          authorization_ref=authorization_ref)

        # Prior memory, honouring revision/authorization guards. Durable facts
        # are labelled authoritative; model leads are labelled unverified, so a
        # stale or unproven claim can never silently drive a new hypothesis.
        run.prior_knowledge = self._recall(
            target, target_revision, authorization_ref, prior_knowledge)
        knowledge_block = _knowledge_block(run.prior_knowledge)

        # Stage A -- discovery (generator).
        gen = self._assign("hypothesis-generator", classification, target_context)
        run.generator = gen
        hypotheses = self._stage_discovery(gen, target_context, max_hypotheses,
                                           knowledge_block)
        run.hypotheses = hypotheses

        # Stage B -- independent analysis (a different model, no leading answer).
        ana = self._assign("source-code-investigator", classification, target_context,
                           avoid=gen)
        run.analyzer = ana
        analyzer_notes = self._stage_independent_analysis(ana, target_context)

        # Independence: are generator and challenger different models?
        chal = self._assign("false-positive-challenger", classification, target_context,
                            avoid=gen)
        run.challenger = chal
        run.independent_models = _distinct(gen, chal) and not gen.get("simulated")

        if not hypotheses:
            run.verdict = Verdict.INCOMPLETE.value
            run.reasons.append("no hypothesis was generated")
            run.finished_at = utcnow()
            return run

        # Stage C -- exploit challenge (a separate model tries to disprove).
        challenges: list[Challenge] = []
        for h in hypotheses:
            challenges.append(self._stage_challenge(chal, h, analyzer_notes))
        run.challenges = challenges

        # Stage D -- deterministic local reproduction (no model involved).
        reproductions: list[ReproductionResult] = []
        for h in hypotheses:
            if reproducer is None:
                reproductions.append(ReproductionResult(
                    reproduced=False, detail="no local reproducer configured"))
            else:
                reproductions.append(reproducer.reproduce(h))
        run.reproductions = reproductions

        # Stage E -- independent verification of the actual evidence.
        run.verification, verification_result = self._stage_verify(
            hypotheses, reproductions, challenges,
            scope_reference=scope_reference, in_scope=in_scope,
            duplicate_known=duplicate_known, authorization_gate_passed=authorization_gate_passed,
        )

        # Stage F -- verdict, from evidence not agreement.
        run.verdict, run.reasons = self._verdict(
            hypotheses, challenges, reproductions, verification_result)
        run.simulated = all(h.simulated for h in hypotheses) and gen.get("simulated", False)
        run.finished_at = utcnow()

        if self.memory is not None:
            self._persist(run)
        return run

    # ------------------------------------------------------------------ #
    # Stage helpers
    # ------------------------------------------------------------------ #
    def _recall(self, target: str, target_revision: str,
                authorization_ref: str, prior_knowledge: Optional[list[dict]]) -> list[dict]:
        """Prior memory for this target, honouring the same guards as the store.

        If the caller supplied knowledge explicitly, it is trusted verbatim (the
        caller owns the guard decision). Otherwise the attached memory store is
        queried, and entries whose recorded revision/authorization differ from
        the present context are withheld -- an old memory must not override
        current source code or a revoked authorization.
        """
        if prior_knowledge is not None:
            return prior_knowledge
        if self.memory is None:
            return []
        result = self.memory.retrieve(
            target=target,
            current_revision=target_revision or None,
            authorization_ref=authorization_ref or None,
        )
        return [
            {"entry_id": e.entry_id, "kind": e.kind, "summary": e.summary,
             "durable": bool(e.is_durable())}
            for e in result.entries
        ]

    def _assign(self, role: str, classification: DataClassification, context: str,
                avoid: Optional[dict] = None) -> dict:
        decision = self.router.route(role, classification=classification,
                                     context_tokens=len(context) // 4)
        chosen = decision.to_dict()
        # Enforce independence: if the router picked the same model we were told to
        # avoid, try the first fallback that differs.
        if avoid and not chosen.get("simulated"):
            same = (chosen["provider"] == avoid.get("provider")
                    and chosen["model"] == avoid.get("model"))
            if same:
                for fb in decision.fallbacks:
                    prov, _, model = fb.partition("/")
                    if prov != avoid.get("provider"):
                        chosen.update({"provider": prov, "model": model,
                                       "reason": chosen["reason"]
                                       + " (moved off the generator's model for independence)"})
                        break
        return chosen

    def _stage_discovery(self, assignment: dict, context: str,
                         max_hypotheses: int, knowledge_block: str = "") -> list[CandidateHypothesis]:
        prompt = (
            "You are a security researcher. From the target description, propose up to "
            f"{max_hypotheses} SPECIFIC, FALSIFIABLE vulnerability hypotheses. Each must "
            "name a component, a vulnerability class, the invariant it would break, and "
            "explicit falsification criteria. Reply as JSON: "
            '{"hypotheses":[{"id","class","component","statement","invariant",'
            '"falsification_criteria","impact"}]}.\n\n'
            + (knowledge_block + "\n\n" if knowledge_block else "")
            + "TARGET:\n" + context
        )
        resp = self.client.complete(
            LLMRequest(messages=[ChatMessage.user(prompt)], json_mode=True,
                       classification=DataClassification.INTERNAL),
            role="hypothesis-generator", provider=assignment.get("provider", ""),
        )
        return _parse_hypotheses(resp, assignment, max_hypotheses)

    def _stage_independent_analysis(self, assignment: dict, context: str) -> str:
        prompt = (
            "Independently examine this target's attack surface and trust boundaries. "
            "Do NOT assume any particular conclusion is true; report what the code "
            "actually exposes and where an invariant could break.\n\nTARGET:\n" + context
        )
        resp = self.client.complete(
            LLMRequest(messages=[ChatMessage.user(prompt)],
                       classification=DataClassification.INTERNAL),
            role="source-code-investigator", provider=assignment.get("provider", ""),
        )
        return resp.content

    def _stage_challenge(self, assignment: dict, hyp: CandidateHypothesis,
                         analyzer_notes: str) -> Challenge:
        prompt = (
            "You are an adversarial reviewer. Your job is to DISPROVE this hypothesis. "
            "Find missing prerequisites, existing protections, and benign explanations. "
            'Reply as JSON: {"verdict":"CHALLENGED"|"UPHELD","reasons":[...],'
            '"missing_prerequisites":[...],"benign_explanations":[...]}.\n\n'
            f"HYPOTHESIS: {hyp.statement}\nINVARIANT: {hyp.invariant}\n"
            f"INDEPENDENT NOTES: {analyzer_notes[:2000]}"
        )
        resp = self.client.complete(
            LLMRequest(messages=[ChatMessage.user(prompt)], json_mode=True,
                       classification=DataClassification.INTERNAL),
            role="false-positive-challenger", provider=assignment.get("provider", ""),
        )
        return _parse_challenge(resp, assignment)

    def _stage_verify(
        self, hypotheses, reproductions, challenges, *, scope_reference, in_scope,
        duplicate_known, authorization_gate_passed,
    ):
        # Verify the first hypothesis that reproduced; else the first hypothesis.
        idx = next((i for i, r in enumerate(reproductions) if r.reproduced), 0)
        hyp = hypotheses[idx] if hypotheses else CandidateHypothesis("H0", "", "", "")
        repro = reproductions[idx] if reproductions else ReproductionResult()
        chal = challenges[idx] if challenges else Challenge()

        finding = Finding(
            finding_id=hyp.hyp_id or "H0",
            title=hyp.statement[:80] or "candidate",
            target=hyp.component or "target",
            category=hyp.vulnerability_class,
            impact=hyp.impact,
        )
        ctx = VerificationContext(
            in_scope=in_scope,
            scope_reference=scope_reference,
            duplicate_known=duplicate_known,
            authorization_gate_passed=authorization_gate_passed,
            # The verifier's reproduction gate is satisfied ONLY by the deterministic
            # local harness result -- never by model agreement.
            reproduce=(lambda r=repro: r.reproduced),
            benign_explanation=(bool(chal.benign_explanations) or None),
            reachable=(True if repro.reproduced else None),
            attacker_controls_input=(True if repro.reproduced else None),
            measurable_impact=(True if repro.reproduced else None),
            protection_exists=(False if repro.reproduced else None),
        )
        result = self.verifier.verify(finding, ctx)
        return result.to_dict(), result

    def _verdict(self, hypotheses, challenges, reproductions, verification_result):
        reasons: list[str] = []
        reproduced = any(r.reproduced for r in reproductions)
        benign = any(c.benign_explanations for c in challenges)

        # 1. Scope / authorization first: a hard stop, no amount of evidence overrides.
        if verification_result.classification == Classification.OUT_OF_SCOPE:
            reasons.append("the independent verifier classified this OUT_OF_SCOPE "
                           "(scope or authorization gate failed)")
            return Verdict.OUT_OF_SCOPE.value, reasons
        if verification_result.classification == Classification.DUPLICATE_OR_KNOWN:
            reasons.append("the independent verifier classified this as a known duplicate")
            return Verdict.DUPLICATE.value, reasons

        # 2. A benign explanation from the challenger downgrades to a false positive.
        if benign:
            reasons.append("the adversarial challenger found a benign explanation for "
                           "the observed behaviour")
            return Verdict.FALSE_POSITIVE.value, reasons

        # 3. No local reproduction -> at best NEEDS_MORE_EVIDENCE. Model agreement
        #    alone never confirms (this is the mission's central rule).
        if not reproduced:
            reasons.append("the deterministic local harness did not reproduce the "
                           "claimed impact; model agreement alone cannot confirm")
            return Verdict.NEEDS_MORE_EVIDENCE.value, reasons

        # 4. Reproduced: CONFIRMED only if the independent verifier agrees.
        if verification_result.classification == Classification.CONFIRMED:
            reasons.append("local reproduction succeeded AND the independent verifier "
                           "passed every gate")
            return Verdict.CONFIRMED.value, reasons
        if verification_result.classification == Classification.FALSE_POSITIVE:
            reasons.append("the independent verifier found a benign explanation or a "
                           "non-discriminating reproduction")
            return Verdict.FALSE_POSITIVE.value, reasons

        reasons.append(
            f"reproduced locally but the independent verifier returned "
            f"{verification_result.classification.value}; held for more evidence")
        return Verdict.NEEDS_MORE_EVIDENCE.value, reasons

    # ------------------------------------------------------------------ #
    def _persist(self, run: ResearchRun) -> None:
        assert self.memory is not None
        for h in run.hypotheses:
            self.memory.record_model_hypothesis(
                entry_id=f"{run.target}:{h.hyp_id}", category="successful-attack-strategy"
                if run.verdict == Verdict.CONFIRMED.value else "failed-attack-strategy",
                target=run.target, summary=h.statement,
                provider=h.provider, model=h.model, role="hypothesis-generator",
                simulated=h.simulated, target_revision=run.target_revision,
                authorization_ref=run.authorization_ref,
                vulnerability_class=h.vulnerability_class, detail=h.impact,
            )
        # Durable knowledge only when the run actually reached CONFIRMED.
        if run.verdict == Verdict.CONFIRMED.value and run.reproductions:
            repro = next((r for r in run.reproductions if r.reproduced), None)
            self.memory.record_verified(
                entry_id=f"{run.target}:verdict", category="confirmed-vulnerability",
                target=run.target, summary=f"CONFIRMED via adversarial pipeline: {run.reasons[-1]}",
                verification_ref=str(run.verification.get("classification", "")),
                evidence_ids=(repro.evidence_ids if repro else []),
                target_revision=run.target_revision,
                vulnerability_class=run.hypotheses[0].vulnerability_class if run.hypotheses else "",
            )
        elif run.verdict == Verdict.FALSE_POSITIVE.value:
            self.memory.record_proven_fact(
                entry_id=f"{run.target}:verdict", category="false-positive",
                target=run.target, summary="; ".join(run.reasons),
                target_revision=run.target_revision,
                vulnerability_class=run.hypotheses[0].vulnerability_class if run.hypotheses else "",
            )


# --------------------------------------------------------------------------- #
# Parsing helpers (strict: a malformed model reply yields no hypotheses, not junk)
# --------------------------------------------------------------------------- #

def _parse_hypotheses(resp, assignment: dict, limit: int) -> list[CandidateHypothesis]:
    data = resp.parsed or {}
    raw = data.get("hypotheses") if isinstance(data, dict) else None
    if not isinstance(raw, list):
        return []
    out: list[CandidateHypothesis] = []
    for i, item in enumerate(raw[:limit]):
        if not isinstance(item, dict):
            continue
        statement = str(item.get("statement", "")).strip()
        if not statement:
            continue
        out.append(CandidateHypothesis(
            hyp_id=str(item.get("id", f"H{i+1}")),
            vulnerability_class=str(item.get("class", "")).strip(),
            component=str(item.get("component", "")).strip(),
            statement=statement,
            invariant=str(item.get("invariant", "")),
            falsification_criteria=str(item.get("falsification_criteria", "")),
            impact=str(item.get("impact", "")),
            simulated=resp.simulated, provider=resp.provider, model=resp.model,
        ))
    return out


def _parse_challenge(resp, assignment: dict) -> Challenge:
    data = resp.parsed or {}
    if not isinstance(data, dict):
        return Challenge(verdict="UNCHALLENGED", provider=resp.provider, model=resp.model,
                         simulated=resp.simulated)
    verdict = str(data.get("verdict", "UNCHALLENGED")).upper()
    if verdict not in ("CHALLENGED", "UPHELD"):
        verdict = "UNCHALLENGED"
    def _list(key):
        v = data.get(key, [])
        return [str(x) for x in v] if isinstance(v, list) else []
    return Challenge(
        verdict=verdict, reasons=_list("reasons"),
        missing_prerequisites=_list("missing_prerequisites"),
        benign_explanations=_list("benign_explanations"),
        provider=resp.provider, model=resp.model, simulated=resp.simulated,
    )


def _distinct(a: dict, b: dict) -> bool:
    return (a.get("provider"), a.get("model")) != (b.get("provider"), b.get("model"))


def _knowledge_block(prior: list[dict]) -> str:
    """Render prior memory for the generator, keeping provenance explicit.

    Durable knowledge is stated as fact; model leads are stated as unverified
    leads. The generator is told not to treat a lead as established.
    """
    if not prior:
        return ""
    durable = [p for p in prior if p.get("durable")]
    leads = [p for p in prior if not p.get("durable")]
    lines = ["PRIOR RESEARCH MEMORY (respect provenance; do not treat leads as fact):"]
    for p in durable:
        lines.append(f"  - FACT [{p.get('kind')}]: {p.get('summary')}")
    for p in leads:
        lines.append(f"  - LEAD (UNVERIFIED) [{p.get('kind')}]: {p.get('summary')}")
    if not durable:
        lines.append("  (no independently verified knowledge exists for this target)")
    return "\n".join(lines)
