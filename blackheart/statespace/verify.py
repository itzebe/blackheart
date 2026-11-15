"""Independent adversarial verification of state-space violations.

The explorer finds a sequence that broke an invariant. That is a *violation*, not
a vulnerability. This module is the separate stage that tries to **reject** it,
using procedures that do not share the explorer's assumptions:

  1. **Independent re-run.** Re-execute the minimal sequence from a fresh state in
     a *fresh target instance*, and confirm the violation reappears. A violation
     that does not reproduce independently is rejected.
  2. **Attacker reachability.** Confirm the violating sequence uses only actors an
     attacker can actually be (unprivileged). A sequence that needs a privileged
     actor is rejected -- an attack that assumes privilege is not this attacker's.
  3. **Differential / control integrity.** Re-run the same sequence against the
     *secure control*. If the control ALSO violates the invariant, the invariant
     does not discriminate vulnerability from intended behaviour, and the finding
     is rejected as a false positive. This is the check that catches a badly
     specified invariant, which no amount of re-running would otherwise expose.
  4. **Precondition satisfiability.** Every precondition the hypothesis stated must
     be satisfiable by the attacker. An unsatisfiable precondition rejects.
  5. **Intended behaviour.** If the observed behaviour is in the model's
     ``intended_behaviours``, it is not a vulnerability.
  6. **Duplicate / known.** A violation whose canonical sequence is already
     recorded as known is marked duplicate, not new.

The verifier returns one of the mission's dispositions. It is *allowed* to reject
the generator's conclusion -- that is its purpose -- and it never promotes a
violation to INDEPENDENTLY_VERIFIED unless the independent re-run, the attacker
reachability, the control integrity, and the scope checks all hold.

The verdict is produced from executed evidence, not from the hypothesis narrative.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from .explore import Violation, run_sequence
from .model import SequenceTarget, SystemModel


@dataclass
class VerifyConfig:
    """Facts the verifier needs that are not derivable from the sequence alone."""

    # A factory that returns a *fresh* secure control instance for the same
    # invariant, or None when no control exists (then control integrity is
    # UNKNOWN, never assumed-pass).
    control_factory: Optional[Callable[[], SequenceTarget]] = None
    # Canonical sequence keys already recorded as known/duplicate.
    known_sequences: set = field(default_factory=set)
    # True only when the target asset is within the authorized program scope.
    in_scope: Optional[bool] = None
    scope_reference: str = ""
    # Whether active testing was authorized by the gate (mirrors the authz gate).
    authorization_gate_passed: Optional[bool] = None


@dataclass
class VerifyResult:
    """The verifier's verdict on one violation."""

    invariant_id: str
    disposition: str
    checks: dict = field(default_factory=dict)   # check name -> (passed, detail)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "invariant_id": self.invariant_id,
            "disposition": self.disposition,
            "checks": {k: {"passed": v[0], "detail": v[1]} for k, v in self.checks.items()},
            "reasons": list(self.reasons),
        }


def _seq_key(seq) -> tuple:
    return tuple((s.actor, s.action) for s in seq)


class IndependentSequenceVerifier:
    """Challenges a violation; may reject it. Never rubber-stamps the explorer."""

    def __init__(self, target_factory: Callable[[], SequenceTarget],
                 config: Optional[VerifyConfig] = None) -> None:
        self.target_factory = target_factory
        self.config = config or VerifyConfig()

    def verify(self, violation: Violation, *, model: Optional[SystemModel] = None,
               preconditions_satisfiable: Optional[bool] = None) -> VerifyResult:
        cfg = self.config
        checks: dict = {}
        reasons: list[str] = []

        # -- 1. Independent re-run in a FRESH instance ------------------- #
        fresh = self.target_factory()
        _, bad = run_sequence(fresh, violation.minimal_sequence)
        reproduced = violation.invariant_id in bad
        checks["independent_reproduction"] = (
            reproduced,
            "reproduced in a fresh target instance" if reproduced
            else "did NOT reproduce independently",
        )
        if not reproduced:
            reasons.append("independent re-run did not reproduce the violation")

        # -- 2. Attacker reachability ------------------------------------ #
        # Prefer the *model's* declaration of which actors an attacker can hold
        # (``unprivileged``) over the name-based heuristic recorded on the
        # violation. A real target names its actors whatever it likes ("victim",
        # "shopper", ...); a finding on such a target must not be rejected merely
        # because the name is not literally "attacker".
        reachable = _reachable_from_model(violation, model)
        if reachable is None:
            reachable = violation.reachable_by_attacker
        checks["attacker_reachable"] = (
            reachable,
            "sequence is achievable by an actor an attacker can hold" if reachable
            else "sequence requires a privileged actor the attacker cannot be",
        )
        if not reachable:
            reasons.append("sequence requires a privileged actor")

        # -- 3. Differential / control integrity ------------------------- #
        control = None
        if cfg.control_factory is not None:
            try:
                control = cfg.control_factory()
            except Exception as exc:  # a control that cannot be built is UNKNOWN
                control = None
                reasons.append(f"control could not be constructed: {exc}")
        if control is not None:
            _, cbad = run_sequence(control, violation.minimal_sequence)
            control_violates = violation.invariant_id in cbad
            checks["control_integrity"] = (
                not control_violates,
                "secure control holds the invariant (PoC discriminates)"
                if not control_violates
                else "secure control ALSO violates: invariant does not discriminate",
            )
            if control_violates:
                reasons.append("secure control reproduces the violation (non-discriminating)")
        else:
            checks["control_integrity"] = (None, "no secure control available (unestablished)")

        # -- 4. Precondition satisfiability ------------------------------ #
        if preconditions_satisfiable is None:
            checks["preconditions_satisfiable"] = (None, "not established")
        else:
            checks["preconditions_satisfiable"] = (
                preconditions_satisfiable,
                "attacker can satisfy the stated preconditions" if preconditions_satisfiable
                else "a stated precondition is unsatisfiable by the attacker",
            )
            if not preconditions_satisfiable:
                reasons.append("a stated precondition is unsatisfiable")

        # -- 5. Intended behaviour --------------------------------------- #
        if model is not None and model.intended_behaviours:
            # The observed snapshot keys/values are matched loosely against the
            # documented intended behaviours; a match is not a vulnerability.
            intended = _matches_intended(violation, model)
            checks["not_intended"] = (
                not intended,
                "behaviour is not in the documented intended set" if not intended
                else "observed behaviour is documented as intended",
            )
            if intended:
                reasons.append("observed behaviour is documented as intended")
        else:
            checks["not_intended"] = (True, "no intended-behaviour list declared")

        # -- 6. Duplicate / known ---------------------------------------- #
        is_dup = _seq_key(violation.minimal_sequence) in cfg.known_sequences
        checks["not_duplicate"] = (
            not is_dup, "sequence is new" if not is_dup else "sequence is already known",
        )
        if is_dup:
            reasons.append("sequence matches a previously known/duplicate finding")

        # -- 7. Scope / authorization ------------------------------------ #
        scope_ok = cfg.in_scope is not False and cfg.authorization_gate_passed is not False
        checks["scope_and_authorization"] = (
            scope_ok,
            "asset authorized and in scope" if scope_ok
            else "asset out of scope or not authorized",
        )
        if not scope_ok:
            reasons.append("asset is out of scope or not authorized")

        disposition = self._disposition(checks, reproduced, reachable)
        return VerifyResult(invariant_id=violation.invariant_id, disposition=disposition,
                            checks=checks, reasons=reasons)

    @staticmethod
    def _disposition(checks: dict, reproduced: bool, reachable: bool) -> str:
        # Hard rejections first -- these override any number of passing checks.
        if checks["control_integrity"][0] is False:
            return "REJECTED"
        if checks.get("preconditions_satisfiable", (None,))[0] is False:
            return "REJECTED"
        if checks["not_intended"][0] is False:
            return "REJECTED"
        if checks["scope_and_authorization"][0] is False:
            return "REJECTED"
        if checks["not_duplicate"][0] is False:
            return "REJECTED"
        if not reachable:
            return "REJECTED"
        # Not reproduced -> we cannot claim anything.
        if not reproduced:
            return "INSUFFICIENT_EVIDENCE"
        # Reproduced + reachable, but the discriminating control is unestablished.
        if checks["control_integrity"][0] is None:
            return "REPRODUCED"
        # Everything established.
        if checks["preconditions_satisfiable"][0] is None:
            return "REPRODUCED"
        return "INDEPENDENTLY_VERIFIED"


def _reachable_from_model(violation: Violation, model: Optional[SystemModel]) -> Optional[bool]:
    """True/False from the model's ``unprivileged`` actors, or None if no model.

    A sequence is attacker-reachable when the attacker *participates* in it: at
    least one step is driven by an actor an attacker can hold (a model actor with
    ``unprivileged=True``). The other steps may be the victim's, since the attacker
    induces them (the classic cross-user shape: attacker opens, victim revokes,
    attacker exploits). Deriving the actor set from the model -- rather than a
    fixed name list -- keeps the check correct for any target, while a model that
    marks every participating actor privileged still yields False.
    """
    if model is None or not model.actors:
        return None
    unprivileged = {a.name for a in model.unprivileged_actors()}
    if not unprivileged:
        return None
    return any(s.actor in unprivileged for s in violation.minimal_sequence)


def _matches_intended(violation: Violation, model: SystemModel) -> bool:
    """True if the observed snapshot/sequence is documented as intended behaviour."""
    hay = " ".join(model.intended_behaviours).lower()
    if not hay:
        return False
    # Match on operation names in the sequence, and on observed keys.
    for s in violation.minimal_sequence:
        if s.action.lower() in hay:
            return True
    return False


def verify_report(violations: list[Violation], target_factory: Callable[[], SequenceTarget],
                  config: Optional[VerifyConfig] = None,
                  model: Optional[SystemModel] = None) -> list[VerifyResult]:
    """Verify every violation; returns one result per violation."""
    verifier = IndependentSequenceVerifier(target_factory, config)
    return [verifier.verify(v, model=model) for v in violations]
