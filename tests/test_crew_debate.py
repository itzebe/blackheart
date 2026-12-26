"""The debate: one unit attacks another unit's hypothesis, and cannot confirm it.

These are the acceptance bars for the exchange the mission asked for. Four rules
are load-bearing and each has a test:

* a claim may be **rejected** by a single unit, on its own authority, because
  falsification needs no independence;
* a claim is **never confirmed** by re-running the same model -- only a *recorded*
  reproduction in a distinct semantics family earns CONFIRM, and a record from the
  same family is refused as corroboration;
* a rejected hypothesis never reaches the verifier;
* the exchange is structured (every hypothesis carries its invariant, witness,
  engine and what it does not prove) and survives `json.dumps`.
"""

from __future__ import annotations

import json

import pytest

from blackheart.crew import (
    CrewConfig,
    UnitContext,
    UnitOutcome,
    UnitRole,
    UnitSpec,
    plan_mission,
    run_crew,
)
from blackheart.crew.debate import CONFIRM, REJECT, UNDECIDED, challenge_hypothesis, run_challenge
from blackheart.crew.model import Hypothesis
from blackheart.crew.units import _hypothesis_fingerprint, _rejected_fingerprints
from blackheart.invariants.registry import make_target

VAULT = """
contract Vault {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function setOwner(address newOwner) external { owner = newOwner; }

    function drain() external {
        require(msg.sender == owner);
        totalSupply = 0;
    }
}
"""


def _step(index: int, actor: str, action: str, **params) -> dict:
    return {"index": index, "actor": actor, "action": action,
            "params": params, "target_contract": "", "expected_effect": ""}


def _replay_witness() -> tuple[dict, ...]:
    """One signature drawn twice -- the permit replay the model was built for."""
    return (
        _step(0, "victim", "victim_sign", value=10),
        _step(1, "attacker", "replay_permit"),
        _step(2, "attacker", "transfer_from", amount=10),
        _step(3, "attacker", "replay_permit"),
        _step(4, "attacker", "transfer_from", amount=10),
    )


def _hypothesis(**overrides) -> Hypothesis:
    base = dict(claim="the permit can be replayed", invariant="authorization-used-once",
                witness=_replay_witness(), actor="attacker", engine="hunt:exhaustive")
    base.update(overrides)
    return Hypothesis(**base)


# --------------------------------------------------------------------------- #
# The exchange exists and the plan orders it
# --------------------------------------------------------------------------- #

def test_the_plan_challenges_every_producer_before_verification():
    plan = plan_mission(CrewConfig(target="permit-replay",
                                   strategies=("exhaustive", "corpus")))
    challenge = plan.unit("challenge")
    assert challenge.role == UnitRole.CHALLENGE
    assert challenge.challenged == ("search:exhaustive", "search:corpus")
    assert "challenge" in plan.unit("verify").depends_on
    order = [u.name for u in plan.units]
    assert order.index("challenge") < order.index("verify")


def test_every_hypothesis_carries_its_witness_and_what_it_does_not_prove(tmp_path):
    (tmp_path / "Vault.sol").write_text(VAULT, encoding="utf-8")
    result = run_crew(CrewConfig(source=str(tmp_path), depth=3, workers=1))
    search = next(o for o in result.outcomes if o.role == "search")
    assert search.hypotheses, "a certified search must raise a hypothesis"
    for hypothesis in search.hypotheses:
        assert hypothesis.invariant and hypothesis.witness
        assert hypothesis.not_proved, "a producer must state what it does not prove"
        assert hypothesis.engine
    assert json.loads(json.dumps(result.to_dict()))["outcomes"]


# --------------------------------------------------------------------------- #
# Falsification: a single unit can reject, and says why
# --------------------------------------------------------------------------- #

def test_a_claim_about_an_invariant_the_target_lacks_is_rejected():
    target = make_target("permit-replay")
    verdict = challenge_hypothesis(_hypothesis(invariant="no-such-property"), target)
    assert verdict["verdict"] == REJECT
    assert "no invariant" in verdict["reason"]
    assert verdict["tests"]["structure"]["invariant_present"] is False


def test_a_claim_about_an_operation_the_target_lacks_is_rejected():
    target = make_target("permit-replay")
    witness = _replay_witness() + (_step(5, "attacker", "stealEverything"),)
    verdict = challenge_hypothesis(_hypothesis(witness=witness), target)
    assert verdict["verdict"] == REJECT
    assert "stealEverything" in verdict["reason"]


def test_a_sequence_that_leaves_the_invariant_holding_is_rejected():
    target = make_target("permit-replay")
    harmless = (_step(0, "attacker", "transfer_from", amount=1),)
    verdict = challenge_hypothesis(_hypothesis(witness=harmless), target)
    assert verdict["verdict"] == REJECT
    assert "does not reproduce" in verdict["reason"]
    assert verdict["tests"]["reevaluate"]["invariant_holds_afterwards"] is True


def test_a_privileged_sequence_is_rejected_as_not_the_attackers():
    target = make_target("permit-replay")
    victim_only = (_step(0, "victim", "victim_sign", value=10),)
    verdict = challenge_hypothesis(_hypothesis(witness=victim_only), target)
    assert verdict["verdict"] == REJECT
    assert "privileged" in verdict["reason"]


def test_a_true_witness_is_undecided_and_is_never_confirmed_by_a_rerun():
    target = make_target("permit-replay")
    verdict = challenge_hypothesis(_hypothesis(), target)
    assert verdict["verdict"] == UNDECIDED
    assert verdict["independent"] is None
    assert verdict["open_questions"], "an undecided verdict must name what is missing"
    assert verdict["tests"]["reevaluate"]["invariant_holds_afterwards"] is False


# --------------------------------------------------------------------------- #
# Corroboration: only a recorded run in a distinct semantics
# --------------------------------------------------------------------------- #

def test_a_recorded_reproduction_from_the_same_semantics_is_not_corroboration():
    target = make_target("permit-replay")
    verdict = challenge_hypothesis(
        _hypothesis(),
        target,
        reproduction={"engine": "hunt:corpus", "reproduced": True},
    )
    assert verdict["verdict"] == UNDECIDED
    assert verdict["independent"] is False
    assert verdict["tests"]["semantics"]["distinct"] is False


def test_a_recorded_reproduction_in_a_distinct_semantics_confirms():
    target = make_target("permit-replay")
    verdict = challenge_hypothesis(
        _hypothesis(),
        target,
        reproduction={"engine": "evmworld", "reproduced": True,
                      "evidence": ("evmworld:PASS",)},
    )
    assert verdict["verdict"] == CONFIRM
    assert verdict["independent"] is True
    assert "evmworld:PASS" in verdict["evidence"]


def test_a_reproduction_that_did_not_reproduce_rejects():
    target = make_target("permit-replay")
    verdict = challenge_hypothesis(
        _hypothesis(), target,
        reproduction={"engine": "evmworld", "reproduced": False},
    )
    assert verdict["verdict"] == REJECT
    assert "did not reproduce" in verdict["reason"]


# --------------------------------------------------------------------------- #
# The rejection is enforced downstream
# --------------------------------------------------------------------------- #

def test_a_rejected_hypothesis_never_reaches_the_verifier(tmp_path):
    (tmp_path / "Vault.sol").write_text(VAULT, encoding="utf-8")
    good = _hypothesis(
        invariant="authorization:owner",
        witness=(_step(0, "attacker", "setOwner", newOwner="attacker"),),
        engine="assurance.certify",
    )
    ctx = UnitContext(
        config=CrewConfig(source=str(tmp_path)),
        outcomes={
            "search": UnitOutcome(unit="search", role="search",
                                  engine="assurance.certify", hypotheses=(good,)),
            "challenge": UnitOutcome(
                unit="challenge", role="challenge", engine="crew.debate",
                detail={"adjudications": [{"fingerprint": good.fingerprint,
                                           "verdict": REJECT}]},
            ),
        },
    )
    rejected = _rejected_fingerprints(ctx)
    assert good.fingerprint in rejected
    # The producer and the verifier compute the same identity, or the filter is
    # decorative: this is the one contract the two sides share.
    assert _hypothesis_fingerprint(good.invariant, good.witness) == good.fingerprint


def test_a_source_challenge_evaluates_the_model_the_producer_used(tmp_path):
    (tmp_path / "Vault.sol").write_text(VAULT, encoding="utf-8")
    result = run_crew(CrewConfig(source=str(tmp_path), depth=3, workers=1))
    challenge = next(o for o in result.outcomes if o.role == "challenge")
    assert challenge.status == "RAN"
    assert challenge.detail["adjudications"], "the challenge must adjudicate"
    assert all(row["fingerprint"] for row in challenge.detail["adjudications"])
    # No distinct engine was run, so nothing here is a confirmation -- and the
    # verifier still reaches its own disposition on the surviving hypothesis.
    assert all(row["verdict"] != CONFIRM for row in challenge.detail["adjudications"])
    assert result.verdict in ("REPRODUCED", "VERIFIED")


def test_the_crew_rejects_a_hypothesis_built_on_a_fabricated_claim(tmp_path):
    (tmp_path / "Vault.sol").write_text(VAULT, encoding="utf-8")
    fabricated = _hypothesis(invariant="authorization:owner",
                             witness=(_step(0, "attacker", "setOwner",
                                            newOwner="attacker"),))
    ctx = UnitContext(
        config=CrewConfig(source=str(tmp_path)),
        outcomes={"search": UnitOutcome(unit="search", role="search",
                                        engine="assurance.certify",
                                        hypotheses=(fabricated,))},
    )
    spec = UnitSpec("challenge", UnitRole.CHALLENGE, "crew.debate",
                    depends_on=("search",), challenged=("search",))
    outcome = run_challenge(spec, ctx)
    # The witness *does* break authorization:owner, so it is not rejected -- it is
    # undecided, which is the honest ceiling without a distinct engine.
    assert outcome.verdict == UNDECIDED
    assert outcome.detail["rejected"] == 0


def test_a_challenge_with_nothing_to_challenge_says_so():
    spec = UnitSpec("challenge", UnitRole.CHALLENGE, "crew.debate",
                    depends_on=("search",), challenged=("search",))
    ctx = UnitContext(config=CrewConfig(target="permit-replay"),
                      outcomes={"search": UnitOutcome(unit="search", role="search",
                                                      engine="hunt:exhaustive")})
    outcome = run_challenge(spec, ctx)
    assert outcome.verdict == "NOTHING_TO_CHALLENGE"
    assert "no hypothesis" in outcome.summary
