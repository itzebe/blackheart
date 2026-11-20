"""The autonomous assumption registry.

Every security property a system relies on is, underneath, an *assumption*: that
the caller is who the guard says, that a token transfer moves the amount it
reports, that an oracle price is fresh, that the proxy's storage layout matches
the implementation's, that an external callee returns or reverts but does not
silently do neither. None of that is stated in the code; it is believed by the
code. A vulnerability is, almost always, one of those beliefs being false in a
state the system can actually reach.

This module makes the belief explicit, so it can be attacked:

    Assumption  --(falsification)-->  what observation would prove it false
                --(experiment)----->  the runnable condition that would produce it

Design rules, all load-bearing:

  * **Derived, not supplied.** Assumptions are *discovered* from the target
    surface (:mod:`blackheart.forgotten.surface`): the operations, guards, state
    variables, dependencies, initializers, fallback paths and deployment facts.
    An operator may add one, but the registry never depends on being told.
  * **Stable identity.** ``assumption_id`` is a hash of (target, category,
    subject), so re-deriving the same assumption yields the same id and a change
    of subject yields a new one. Nothing here is positional.
  * **Unknown stays unknown.** ``confidence`` is capped by how much of the claim
    an artefact actually established; ``unknowns`` lists what was not read. An
    assumption the registry cannot ground is recorded as ``UNGROUNDED`` rather
    than emitted with a confident score.
  * **A testable hypothesis or nothing.** Each assumption carries an executable
    ``experiment`` (the mutation that would falsify it) and a ``falsification``
    observation. An assumption with neither is not a research lead and is
    reported as such.

Nothing here executes a target, and nothing here asserts a vulnerability. An
assumption is a *question with a stated way to answer it*.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Optional

from ..models import utcnow
from .surface import TargetSurface

# --------------------------------------------------------------------------- #
# The assumption categories -- the mission's list, as data
# --------------------------------------------------------------------------- #

# Each entry is (category, title, the security invariant the assumption supports).
# Kept as a tuple so the set is fixed, reviewable, and testable: a new category is
# an explicit edit, never an accident.
CATEGORIES: tuple[tuple[str, str, str], ...] = (
    ("caller-identity", "Caller identity and authorization",
     "an operation that requires a right is only effective for a caller holding it"),
    ("token-semantics", "Token transfer semantics",
     "a transfer moves exactly the reported amount to the intended recipient"),
    ("balance-accounting", "Balance and accounting consistency",
     "recorded balances equal the value actually held"),
    ("oracle-correctness", "Oracle correctness and freshness",
     "a price used for accounting is current and not attacker-controlled"),
    ("time-dependence", "Timestamp and block-number dependencies",
     "a time- or block-gated operation cannot be executed outside its window"),
    ("proxy-relationship", "Proxy and implementation relationships",
     "implementation code cannot affect the proxy's reserved state"),
    ("upgrade-process", "Upgrade and migration processes",
     "an upgrade preserves the invariants the previous implementation held"),
    ("external-dependency", "External contract dependencies",
     "an external callee's failure is observed and handled, never assumed benign"),
    ("callback-reentrancy", "Callback and reentrancy behaviour",
     "state is consistent when control returns from an external call"),
    ("signature-validity", "Signature validity, replay and domain separation",
     "a signed authorization is valid once, for one domain, for one purpose"),
    ("initialization", "Initialization and reinitialization",
     "initialization runs once and cannot be re-run by an unauthorized caller"),
    ("state-transition", "State transitions and transaction ordering",
     "a state transition's guard holds at the moment of effect, not only at entry"),
    ("cross-contract-trust", "Cross-contract trust boundaries",
     "a trusted peer's output is revalidated where it changes a protected asset"),
    ("economic-liquidity", "Economic and liquidity assumptions",
     "an accounting operation remains solvent under adversarial liquidity"),
    ("execution-context", "Chain and execution-context dependencies",
     "behaviour is correct on the chain and context it is actually deployed to"),
    ("legacy-path", "Legacy and undocumented path reachability",
     "a deprecated or undocumented entry point cannot cause a protected transition"),
)

CATEGORY_IDS: tuple[str, ...] = tuple(c for c, _, _ in CATEGORIES)
_CATEGORY_TITLE = {c: t for c, t, _ in CATEGORIES}
_CATEGORY_INVARIANT = {c: i for c, _, i in CATEGORIES}


class Grounding(str, Enum):
    """How much of an assumption an artefact actually established."""

    GROUNDED = "grounded"        # a concrete artefact names the subject
    INFERRED = "inferred"        # derived from a structural hint, not stated
    UNGROUNDED = "ungrounded"    # nothing in the artefacts supports it


@dataclass
class Experiment:
    """The runnable condition that would falsify an assumption.

    ``mutations`` name entries in the environment mutation catalogue
    (:mod:`blackheart.forgotten.mutations`); ``operations`` restrict the sequence
    to the operations the assumption is about. The planner is free to combine
    several experiments, which is how a combination is discovered.
    """

    mutations: tuple[str, ...] = ()
    operations: tuple[str, ...] = ()
    actor: str = ""
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "mutations": list(self.mutations),
            "operations": list(self.operations),
            "actor": self.actor,
            "note": self.note,
        }


@dataclass
class Assumption:
    """One implicit belief the target's security rests on."""

    assumption_id: str
    category: str
    subject: str                       # the operation/component the belief is about
    target: str
    statement: str                     # what the system assumes
    expected_behaviour: str             # what happens if the assumption holds
    alternative_behaviour: str         # what happens if it is false
    security_invariant: str            # the property that breaks when it is false
    testable_hypothesis: str           # the falsifiable claim
    falsification: str                 # the observation that would prove it false
    experiment: Experiment = field(default_factory=Experiment)
    evidence: list[str] = field(default_factory=list)
    grounding: Grounding = Grounding.UNGROUNDED
    confidence: float = 0.0            # 0..1, capped by the grounding
    uncertainty: str = ""              # what is not known about this claim
    requires: list[str] = field(default_factory=list)   # execution requirements
    created_at: str = field(default_factory=utcnow)

    # -- identity -------------------------------------------------------- #

    @staticmethod
    def make_id(target: str, category: str, subject: str) -> str:
        raw = f"{target}|{category}|{subject}".encode("utf-8")
        return "AS-" + hashlib.sha256(raw).hexdigest()[:12]

    # -- honesty --------------------------------------------------------- #

    def is_testable(self) -> bool:
        """A real lead: it has an experiment *and* a falsification observation."""
        return bool(self.experiment.mutations and self.falsification)

    def to_dict(self) -> dict:
        return {
            "assumption_id": self.assumption_id,
            "category": self.category,
            "category_title": _CATEGORY_TITLE.get(self.category, self.category),
            "subject": self.subject,
            "target": self.target,
            "statement": self.statement,
            "expected_behaviour": self.expected_behaviour,
            "alternative_behaviour": self.alternative_behaviour,
            "security_invariant": self.security_invariant,
            "testable_hypothesis": self.testable_hypothesis,
            "falsification": self.falsification,
            "experiment": self.experiment.to_dict(),
            "evidence": list(self.evidence),
            "grounding": self.grounding.value,
            "confidence": round(self.confidence, 3),
            "uncertainty": self.uncertainty,
            "requires": list(self.requires),
            "testable": self.is_testable(),
            "created_at": self.created_at,
        }


# --------------------------------------------------------------------------- #
# Confidence policy
# --------------------------------------------------------------------------- #

# The ceiling each grounding level permits. A claim inferred from a name hint can
# never be more than half-believed, and an ungrounded one is not believed at all.
_CONFIDENCE_CEILING: dict[Grounding, float] = {
    Grounding.GROUNDED: 0.9,
    Grounding.INFERRED: 0.5,
    Grounding.UNGROUNDED: 0.0,
}


def _confidence(grounding: Grounding, evidence: list[str], *, specifics: int = 1) -> float:
    """A transparent, monotone confidence: the ceiling, less for thin evidence."""
    ceiling = _CONFIDENCE_CEILING[grounding]
    if ceiling <= 0:
        return 0.0
    support = min(len(evidence), 3) / 3.0
    return round(min(ceiling, ceiling * (0.55 + 0.45 * support) * (1.0 if specifics else 0.8)), 3)


# --------------------------------------------------------------------------- #
# The registry
# --------------------------------------------------------------------------- #

class AssumptionRegistry:
    """Derives, stores and reports the assumptions a target rests on."""

    def __init__(self, target: str) -> None:
        self.target = target
        self._items: dict[str, Assumption] = {}

    # -- collection ------------------------------------------------------ #

    def add(self, a: Assumption) -> Assumption:
        self._items[a.assumption_id] = a
        return a

    def __len__(self) -> int:
        return len(self._items)

    def all(self) -> list[Assumption]:
        return sorted(self._items.values(), key=lambda a: (a.category, a.subject, a.assumption_id))

    def by_category(self, category: str) -> list[Assumption]:
        return [a for a in self.all() if a.category == category]

    def testable(self) -> list[Assumption]:
        return [a for a in self.all() if a.is_testable()]

    def get(self, assumption_id: str) -> Optional[Assumption]:
        return self._items.get(assumption_id)

    # -- reporting ------------------------------------------------------- #

    def coverage(self) -> dict:
        """Which categories were investigated, and how many are testable."""
        present = {a.category for a in self._items.values()}
        per_cat = {
            c: {
                "assumptions": len(self.by_category(c)),
                "testable": len([a for a in self.by_category(c) if a.is_testable()]),
            }
            for c in CATEGORY_IDS
        }
        return {
            "target": self.target,
            "total": len(self._items),
            "testable": len(self.testable()),
            "categories_investigated": sorted(present),
            "categories_uninvestigated": sorted(set(CATEGORY_IDS) - present),
            "per_category": per_cat,
        }

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "coverage": self.coverage(),
            "assumptions": [a.to_dict() for a in self.all()],
        }

    def summary_line(self) -> str:
        cov = self.coverage()
        return (
            f"{cov['total']} assumption(s) across "
            f"{len(cov['categories_investigated'])}/{len(CATEGORY_IDS)} categories; "
            f"{cov['testable']} testable. NOT a finding: an assumption is a question, "
            f"not a vulnerability."
        )


# --------------------------------------------------------------------------- #
# Derivation -- the discovery rules
# --------------------------------------------------------------------------- #

def derive(surface: TargetSurface, *, environment: Optional[dict] = None) -> AssumptionRegistry:
    """Discover the assumptions a target's surface rests on.

    Every rule reads only what the surface established. A rule that cannot ground
    its subject emits nothing (or an explicitly ``UNGROUNDED`` record), never a
    confident guess. The rules are deliberately independent so a target with only
    a model still yields the assumptions a model can support.
    """
    reg = AssumptionRegistry(surface.target)
    env = {**surface.environment, **(environment or {})}

    for rule in _RULES:
        try:
            for a in rule(surface, env):
                reg.add(a)
        except Exception:  # noqa: BLE001 -- one bad rule must not blind the rest
            continue
    return reg


def _mk(surface: TargetSurface, category: str, subject: str, *, statement: str,
        expected: str, alternative: str, hypothesis: str, falsification: str,
        experiment: Experiment, evidence: list[str], grounding: Grounding,
        uncertainty: str = "", requires: Optional[list[str]] = None,
        specifics: int = 1) -> Assumption:
    return Assumption(
        assumption_id=Assumption.make_id(surface.target, category, subject),
        category=category,
        subject=subject,
        target=surface.target,
        statement=statement,
        expected_behaviour=expected,
        alternative_behaviour=alternative,
        security_invariant=_CATEGORY_INVARIANT[category],
        testable_hypothesis=hypothesis,
        falsification=falsification,
        experiment=experiment,
        evidence=list(evidence),
        grounding=grounding,
        confidence=_confidence(grounding, evidence, specifics=specifics),
        uncertainty=uncertainty,
        requires=list(requires or []),
    )


# -- 1. Caller identity / authorization -------------------------------------- #

def _rule_authorization(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    for op in surface.operations:
        if not op.guard_roles:
            continue
        yield _mk(
            surface, "caller-identity", op.name,
            statement=(f"'{op.name}' is only effective for a caller holding "
                       f"{'/'.join(op.guard_roles)}"),
            expected="a caller without the role cannot change protected state",
            alternative="a caller without the role reaches the same effect",
            hypothesis=(f"an actor lacking {sorted(op.guard_roles)} can invoke "
                        f"'{op.name}' and change the protected asset"),
            falsification=(f"'{op.name}' succeeds for an actor without "
                           f"{sorted(op.guard_roles)} and its effect is observable"),
            experiment=Experiment(mutations=("caller-privilege",),
                                  operations=(op.name,), note="invoke as the weakest actor"),
            evidence=[f"surface:{op.name}:guard_roles={list(op.guard_roles)}"],
            grounding=Grounding.GROUNDED,
            requires=["a callable target that executes the operation"],
        )


# -- 2. Token transfer semantics --------------------------------------------- #

def _rule_token_semantics(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    token_ops = [op for op in surface.operations
                 if any(k in op.name.lower()
                        for k in ("deposit", "transfer", "swap", "withdraw", "repay", "supply"))]
    if not token_ops:
        return
    subject = token_ops[0].name
    yield _mk(
        surface, "token-semantics", subject,
        statement=("a token transfer the target performs moves exactly the reported "
                   "amount to the intended recipient"),
        expected="the credited amount equals the amount that actually moved",
        alternative=("a fee-on-transfer or non-standard token credits more than moved, "
                     "so the protocol's accounting exceeds its holdings"),
        hypothesis=("under a fee-on-transfer token, the target credits the nominal "
                    "amount rather than the received amount"),
        falsification=("after a deposit of N units of a fee-charging token, the credited "
                       "balance is N although only N-fee arrived"),
        experiment=Experiment(mutations=("token-fee-on-transfer",),
                              operations=tuple(op.name for op in token_ops[:3]),
                              note="substitute a fee-on-transfer token implementation"),
        evidence=[f"surface:{op.name}:token-movement" for op in token_ops[:3]],
        grounding=Grounding.INFERRED,
        uncertainty=("the token's real semantics are not known from the surface; the "
                     "assumption is derived from the operations that move value"),
        requires=["a token with fee-on-transfer or rebasing semantics"],
    )


# -- 3. Balance / accounting consistency ------------------------------------- #

def _rule_accounting(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    accounting_vars = [v for v in surface.state_variables
                       if any(k in v.name.lower() for k in
                              ("balance", "supply", "total", "credit", "debt", "share"))]
    if not accounting_vars:
        return
    subject = accounting_vars[0].name
    evidence = [f"surface:state_variable:{v.name}" for v in accounting_vars[:3]]
    yield _mk(
        surface, "balance-accounting", subject,
        statement=(f"'{subject}' equals the value the protocol actually holds at all times"),
        expected="a user cannot redeem more value than they contributed",
        alternative=("a sequence of legal operations leaves the recorded balance "
                     "inconsistent with the real holdings"),
        hypothesis=(f"a legal operation sequence makes '{subject}' diverge from the "
                    f"held value, so a later redemption over-pays"),
        falsification=(f"after the sequence, the sum of recorded balances exceeds the "
                       f"value actually held and a redemption succeeds"),
        experiment=Experiment(mutations=("initial-balance", "tx-ordering"),
                              operations=tuple(op.name for op in surface.mutating()[:4]),
                              note="vary starting balances and ordering"),
        evidence=evidence,
        grounding=Grounding.INFERRED,
        uncertainty="the intended accounting relation is not stated in the surface",
        requires=["an operation sequence that touches the accounting variable"],
    )


# -- 4. Oracle correctness --------------------------------------------------- #

def _rule_oracle(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    oracle_ops = [op for op in surface.operations
                  if any(k in op.name.lower() for k in ("oracle", "price", "borrow", "liquidat"))]
    deps = [d for d in surface.dependencies if any(k in d.lower() for k in ("oracle", "price"))]
    if not oracle_ops and not deps:
        return
    subject = (deps[0] if deps else oracle_ops[0].name)
    yield _mk(
        surface, "oracle-correctness", subject,
        statement=("a price used for accounting is current and not controllable by the "
                   "attacker within the transaction"),
        expected="accounting uses a price the attacker cannot move",
        alternative=("a stale or manipulated price lets the attacker borrow or liquidate "
                     "at a favourable value"),
        hypothesis=("with a stale or boundary oracle value, a borrow or liquidation "
                    "succeeds at an attacker-favourable price"),
        falsification=("setting the oracle to a boundary or stale value changes a borrow "
                       "or liquidation outcome in the attacker's favour"),
        experiment=Experiment(mutations=("oracle-staleness", "oracle-boundary"),
                              operations=tuple(op.name for op in oracle_ops[:3]),
                              note="drive the oracle to its staleness/boundary edge"),
        evidence=[f"surface:{s}" for s in ([deps[0]] if deps else [])]
                 + [f"surface:{op.name}:price-dependent" for op in oracle_ops[:2]],
        grounding=Grounding.GROUNDED if deps else Grounding.INFERRED,
        uncertainty="the oracle's update rules and staleness window are not read",
        requires=["an oracle value the test environment can move"],
    )


# -- 5. Time / block dependence ---------------------------------------------- #

def _rule_time(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    time_ops = [op for op in surface.operations
                if any(k in op.name.lower() for k in
                       ("expire", "deadline", "vest", "lock", "unlock", "claim", "epoch", "auction"))]
    if not time_ops:
        return
    subject = time_ops[0].name
    yield _mk(
        surface, "time-dependence", subject,
        statement=f"'{subject}' is only effective inside its intended time window",
        expected="an operation outside its window has no effect",
        alternative="the boundary is inclusive when it should not be, or the clock is "
                    "attacker-controllable within a block",
        hypothesis=(f"'{subject}' succeeds exactly at the boundary timestamp or after the "
                    f"deadline"),
        falsification="an operation succeeds at/after the boundary when it should not",
        experiment=Experiment(mutations=("timestamp-boundary", "block-number-boundary"),
                              operations=tuple(op.name for op in time_ops[:3]),
                              note="place the call exactly on the boundary"),
        evidence=[f"surface:{op.name}:time-gated" for op in time_ops[:3]],
        grounding=Grounding.INFERRED,
        uncertainty="the exact comparison (< vs <=) is not read from the surface",
        requires=["control of the block timestamp/number in the test environment"],
    )


# -- 6. Proxy / implementation relationship ----------------------------------- #

def _rule_proxy(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    if not surface.delegatecall_sites and "proxy" not in surface.target.lower():
        return
    subject = "proxy-storage"
    yield _mk(
        surface, "proxy-relationship", subject,
        statement=("implementation code cannot write the proxy's reserved "
                   "implementation/admin slots"),
        expected="implementation logic is confined to the proxy's data region",
        alternative="implementation code overwrites a reserved slot and changes the proxy's "
                    "control state",
        hypothesis=("an unprivileged operation reaches a delegatecall that writes a "
                    "reserved proxy slot"),
        falsification="a reserved slot changes value through a normal operation",
        experiment=Experiment(mutations=("implementation-swap", "storage-layout-shift"),
                              operations=tuple(surface.names()[:4]),
                              note="swap the implementation / shift the layout"),
        evidence=[f"surface:delegatecall:{s}" for s in surface.delegatecall_sites[:3]]
                 or [f"surface:target:{surface.target}"],
        grounding=Grounding.GROUNDED if surface.delegatecall_sites else Grounding.INFERRED,
        uncertainty="the reserved slot layout is not read from bytecode here",
        requires=["a proxy with a known implementation slot"],
    )


# -- 7. Upgrade / migration -------------------------------------------------- #

def _rule_upgrade(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    upgrade_ops = [op for op in surface.operations
                   if any(k in op.name.lower() for k in ("upgrade", "migrate", "setimplementation"))]
    if not upgrade_ops:
        return
    subject = upgrade_ops[0].name
    yield _mk(
        surface, "upgrade-process", subject,
        statement=f"'{subject}' preserves the invariants the previous implementation held",
        expected="an upgrade does not silently drop an authorization or accounting check",
        alternative="an upgrade removes a check, or a migration leaves stale state",
        hypothesis=(f"after '{subject}', an invariant the pre-upgrade implementation "
                    f"enforced is no longer enforced"),
        falsification="a protected action that was refused before the upgrade succeeds after",
        experiment=Experiment(mutations=("implementation-swap", "storage-layout-shift"),
                              operations=(subject,), note="upgrade then re-test the guard"),
        evidence=[f"surface:{subject}:upgrade"],
        grounding=Grounding.GROUNDED,
        requires=["an upgradeable proxy and a second implementation"],
    )


# -- 8. External dependency handling ----------------------------------------- #

def _rule_external(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    for dep in surface.dependencies:
        yield _mk(
            surface, "external-dependency", dep,
            statement=(f"'{dep}' either succeeds or reverts; its failure is observed "
                       f"and handled"),
            expected="a failed or silent external call is detected before state changes",
            alternative="a silent failure or partial revert leaves the caller's state "
                        "inconsistent",
            hypothesis=(f"a call to '{dep}' that silently fails (returns false / moves "
                        f"nothing) is treated as success"),
            falsification="state changes as if the external call succeeded while it did not",
            experiment=Experiment(mutations=("external-call-revert", "token-return-false"),
                                  note="make the dependency fail without reverting"),
            evidence=[f"surface:dependency:{dep}"],
            grounding=Grounding.GROUNDED,
            requires=["a controllable mock for the dependency"],
        )


# -- 9. Callback / reentrancy ------------------------------------------------ #

def _rule_callback(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    candidates = [op for op in surface.operations
                  if any(k in op.name.lower() for k in
                         ("withdraw", "redeem", "claim", "flashloan", "callback", "borrow"))]
    if not candidates:
        return
    subject = candidates[0].name
    yield _mk(
        surface, "callback-reentrancy", subject,
        statement=(f"state is consistent when control returns from the external call "
                   f"inside '{subject}'"),
        expected="a reentrant callback observes, and cannot exploit, a consistent state",
        alternative="a callback re-enters before the state is updated and observes a stale value",
        hypothesis=(f"a callback during '{subject}' re-enters and reads a pre-update balance"),
        falsification="a reentrant sequence extracts more than one non-reentrant call could",
        experiment=Experiment(mutations=("callback-reentry",),
                              operations=tuple(op.name for op in candidates[:2]),
                              note="re-enter from the external call"),
        evidence=[f"surface:{op.name}:external-call-risk" for op in candidates[:2]],
        grounding=Grounding.INFERRED,
        uncertainty="the external call site is not located from the surface alone",
        requires=["a callback-capable token or receiver"],
    )


# -- 10. Signature validity / replay ----------------------------------------- #

def _rule_signature(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    sig_ops = [op for op in surface.operations
               if any(k in op.name.lower() for k in ("permit", "signature", "execute", "meta", "claim"))]
    if not sig_ops:
        return
    subject = sig_ops[0].name
    yield _mk(
        surface, "signature-validity", subject,
        statement=(f"a signed authorization consumed by '{subject}' is valid once, for one "
                   f"domain, for one purpose"),
        expected="a signature cannot be replayed or reused across domains",
        alternative="a signature is reusable, or valid in a domain it was not signed for",
        hypothesis=f"a valid signature for '{subject}' is accepted a second time",
        falsification="the same signature produces the effect twice, or on another chain",
        experiment=Experiment(mutations=("signature-replay", "chain-id-shift"),
                              operations=(subject,), note="replay / shift the domain"),
        evidence=[f"surface:{subject}:signed-authorization"],
        grounding=Grounding.GROUNDED,
        requires=["a valid signature the environment can replay"],
    )


# -- 11. Initialization ------------------------------------------------------ #

def _rule_initialization(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    for name in surface.initializers:
        yield _mk(
            surface, "initialization", name,
            statement=f"'{name}' runs once and cannot be re-run by an unauthorized caller",
            expected="a second call to the initializer is rejected",
            alternative="the initializer can be re-run, resetting owner or state",
            hypothesis=f"'{name}' succeeds a second time (or for a non-deployer caller)",
            falsification="the initializer's effect is observed twice, or by another caller",
            experiment=Experiment(mutations=("reinitialize",),
                                  operations=(name,), note="call the initializer again"),
            evidence=[f"surface:{name}:initializer"],
            grounding=Grounding.GROUNDED,
            requires=["a target whose initializer state is reachable"],
        )


# -- 12. State transition / ordering ----------------------------------------- #

def _rule_state_transition(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    mutating = surface.mutating()
    if len(mutating) < 2:
        return
    subject = mutating[0].name
    yield _mk(
        surface, "state-transition", subject,
        statement=(f"the guard on '{subject}' holds at the moment of effect, not only at "
                   f"entry"),
        expected="reordering or interleaving legal operations cannot bypass the guard",
        alternative="a legal permutation reaches a state the guard never anticipated",
        hypothesis=(f"reordering '{mutating[0].name}' and '{mutating[1].name}' produces an "
                    f"outcome the canonical order forbids"),
        falsification="a reordered sequence yields an effect the canonical order prevents",
        experiment=Experiment(mutations=("tx-ordering",),
                              operations=tuple(op.name for op in mutating[:3]),
                              note="permute the legal order"),
        evidence=[f"surface:{op.name}:mutating" for op in mutating[:3]],
        grounding=Grounding.GROUNDED,
        requires=["a target that executes multi-step sequences"],
    )


# -- 13. Cross-contract trust ------------------------------------------------ #

def _rule_cross_contract(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    if not surface.trust_boundaries and not surface.dependencies:
        return
    subject = (surface.trust_boundaries or surface.dependencies)[0]
    yield _mk(
        surface, "cross-contract-trust", subject,
        statement=(f"the boundary '{subject}' is crossed only by a caller whose output is "
                   f"revalidated"),
        expected="a peer's value is checked where it changes a protected asset",
        alternative="a peer (or an impostor) returns a valid-but-unexpected value that is trusted",
        hypothesis=(f"a peer across '{subject}' can return a value that violates the "
                    f"receiving contract's invariant"),
        falsification="a fabricated peer response changes a protected asset without revalidation",
        experiment=Experiment(mutations=("external-call-revert", "callback-reentry"),
                              note="substitute a hostile peer"),
        evidence=[f"surface:boundary:{subject}"],
        grounding=Grounding.GROUNDED,
        requires=["a mock peer the environment can control"],
    )


# -- 14. Economic / liquidity ------------------------------------------------ #

def _rule_economic(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    value_ops = [op for op in surface.operations
                 if any(k in op.name.lower() for k in
                        ("swap", "borrow", "liquidat", "deposit", "redeem", "stake"))]
    if not value_ops:
        return
    subject = value_ops[0].name
    yield _mk(
        surface, "economic-liquidity", subject,
        statement=(f"'{subject}' remains solvent under adversarial liquidity and price "
                   f"conditions"),
        expected="the protocol cannot be made insolvent by an attacker's legal operations",
        alternative="an attacker drains or unbacks value through a liquidity/price edge",
        hypothesis=(f"under a thin-liquidity or boundary-price condition, '{subject}' lets "
                    f"the attacker extract more than they supplied"),
        falsification="the attacker's end balance exceeds their start balance after a legal sequence",
        experiment=Experiment(mutations=("liquidity-thin", "oracle-boundary"),
                              operations=tuple(op.name for op in value_ops[:3]),
                              note="drive liquidity/price to the edge"),
        evidence=[f"surface:{op.name}:value-moving" for op in value_ops[:3]],
        grounding=Grounding.INFERRED,
        uncertainty="the liquidity model is not read from the surface",
        requires=["a priceable target (the value engine must track an attacker balance)"],
    )


# -- 15. Execution context --------------------------------------------------- #

def _rule_execution_context(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    subject = "chain-context"
    chain_id = env.get("chain_id")
    evidence = [f"environment:chain_id={chain_id}"] if chain_id is not None else []
    yield _mk(
        surface, "execution-context", subject,
        statement=("the target behaves correctly only on the chain/context it was deployed "
                   "to, and its domain separators match"),
        expected="a message or signature valid on one chain is invalid on another",
        alternative="a domain separator or chain binding is missing, so an artefact from one "
                    "chain is accepted on another",
        hypothesis="an authorization valid on chain A is accepted on chain B",
        falsification="the same signed artefact produces an effect on a second chain id",
        experiment=Experiment(mutations=("chain-id-shift",),
                              note="shift the execution chain id"),
        evidence=evidence or ["surface:no-chain-binding-observed"],
        grounding=Grounding.GROUNDED if chain_id is not None else Grounding.UNGROUNDED,
        uncertainty="" if chain_id is not None else "the deployment chain id was not established",
        requires=["control of the chain id in the test environment"],
    )


# -- 16. Legacy / undocumented path reachability ----------------------------- #

def _rule_legacy(surface: TargetSurface, env: dict) -> Iterable[Assumption]:
    legacy = surface.deprecated() or surface.undocumented()
    for op in legacy:
        why = []
        if op.deprecated:
            why.append("deprecated")
        if not op.documented:
            why.append("undocumented")
        yield _mk(
            surface, "legacy-path", op.name,
            statement=(f"'{op.name}' ({'/'.join(why)}) is unreachable or has no "
                       f"security-relevant effect"),
            expected="a deprecated or undocumented entry point cannot cause a protected "
                     "transition",
            alternative="the path remains reachable and changes protected state",
            hypothesis=(f"'{op.name}' is still reachable and changes protected state "
                        f"without the current guard"),
            falsification=f"invoking '{op.name}' changes a protected asset",
            experiment=Experiment(mutations=("caller-privilege", "legacy-reentry"),
                                  operations=(op.name,), note="reach the forgotten path"),
            evidence=[f"surface:{op.name}:{'+'.join(why)}"],
            grounding=Grounding.GROUNDED,
            requires=["the path must be reachable on the executable target"],
        )


_RULES = (
    _rule_authorization,
    _rule_token_semantics,
    _rule_accounting,
    _rule_oracle,
    _rule_time,
    _rule_proxy,
    _rule_upgrade,
    _rule_external,
    _rule_callback,
    _rule_signature,
    _rule_initialization,
    _rule_state_transition,
    _rule_cross_contract,
    _rule_economic,
    _rule_execution_context,
    _rule_legacy,
)
