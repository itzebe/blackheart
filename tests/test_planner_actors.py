"""A plan may need a second address and the id an earlier step created.

Two things a single-actor, single-parameter search cannot express, and both are
the caller's to choose rather than a privilege:

* **A second address.** ``vote`` refuses ``creator[id] == msg.sender``, so the
  proposal's author cannot carry it alone; an attacker holds more than one
  address. The planner therefore tries a sender-gated step as each actor the
  model allows, records which address ran it, and states the assumption on the
  result instead of leaving it implicit in a step list.
* **The id the plan created.** The first round is id 1 and nothing exists at 0,
  so the goal must name the key the earlier step *added*. The rule is
  structural -- whichever parameter indexes the container that grew -- and is
  proved here on a second contract whose names share nothing with the first.

Each pair is vulnerable/guarded. The guarded twin debits the claim it settles,
so the same search finds nothing; that bounded miss is stated as one, never as
safety.
"""
from pathlib import Path

import pytest

import blackheart.discovery.planner as planner
from blackheart.discovery.certify import certify_path
from blackheart.discovery.planner import plan_to_violation
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "planner_actors"


def _target(name: str):
    path = FIXTURE / f"{name}.sol"
    surfaces = {s.name: s for s in scan_source(path.read_text(), str(path))}
    return synthesize(surfaces[name], registry=surfaces)[0]


def _plan(name: str, goal: str, attempts: int = 20_000):
    return plan_to_violation(_target(name), goals=(goal,), max_depth=5,
                             attempts_cap=attempts, param_cap=12,
                             time_budget=120)


def test_a_plan_uses_a_second_address_and_the_id_it_created():
    result = _plan("RoundVault", "execute")
    assert result.found, result.reason
    actions = [step.action for step in result.steps]
    assert actions[-1] == "execute"
    assert "vote" in actions

    actors = {step.actor for step in result.steps}
    assert len(actors) > 1, "the creator's own vote is refused by the contract"

    created = max(step.params.get("id") or 0
                  for step in result.steps if step.action == "execute")
    assert created >= 1, "round 0 does not exist; the plan must name the id it made"
    assert any("more than one address" in line for line in result.assumptions)

    certificate = certify_path(_target("RoundVault"), result.steps)
    assert certificate.proven
    assert certificate.reproducible
    assert "solvency" in certificate.invariant_id

    # The honest note travels with the certificate the pipeline renders.
    from blackheart.discovery.certify import certify_planned

    planned = certify_planned(_target("RoundVault"), goals=("execute",),
                              max_depth=5, attempts_cap=20_000)
    assert planned.bound["assumptions"] == result.assumptions


def test_the_same_rules_work_when_every_name_is_different():
    """The rule is structural: `credit/create/approve(ticketId)/payout`."""
    result = _plan("TicketDesk", "payout")
    assert result.found, result.reason
    assert len({step.actor for step in result.steps}) > 1
    assert max(step.params.get("ticketId") or 0
               for step in result.steps) >= 1
    certificate = certify_path(_target("TicketDesk"), result.steps)
    assert certificate.proven
    assert "solvency" in certificate.invariant_id


def test_a_new_id_is_the_key_the_state_gained():
    before = {"rounds": {}, "balances": {"attacker": 1}, "__balance__": 0}
    after = {"rounds": {0: {"open": True}}, "balances": {"attacker": 1},
             "__balance__": 0}
    assert planner._new_container_keys(before, after) == {"rounds": {0}}

    grown = {"logs": {"length": 1}, "other": 1}
    later = {"logs": {"length": 3}, "other": 1}
    assert planner._new_container_keys(grown, later) == {"logs": {1, 2}}


def test_a_created_id_binds_only_the_parameter_that_indexes_that_container():
    target = _target("TicketDesk")
    bindings = planner._created_bindings(
        target, "payout", {"live": {2}, "approvals": {2}},
        {"ticketId": 0})
    assert bindings == {"ticketId": 2}

    unrelated = planner._created_bindings(target, "payout", {"credit": {2}},
                                          {"ticketId": 0})
    assert unrelated == {}


def test_a_plan_never_reapplies_an_operation_for_the_same_address():
    """One operation per address: without it a self-perpetuating gate fans out.

    ``open`` succeeds at every level once the first round exists, so a search
    that allows a second ``open`` by the same address grows the plan instead of
    moving the goal. The rule covers the *goal* as well as the flippers, and the
    steps a prefix already used count too.
    """
    result = _plan("TicketDesk", "payout")
    assert result.found, result.reason
    keys = [(step.action, step.actor) for step in result.steps]
    assert len(keys) == len(set(keys)), keys


def test_a_gate_about_the_sender_is_recognised():
    target = _target("RoundVault")
    p = planner._Planner(target, per_level=3, param_cap=6, attempts_cap=10,
                         actor="attacker")
    assert p.sender_gated("vote") is True
    assert p.sender_gated("execute") is False


def test_a_gate_that_reads_a_bytes_argument_byte_by_byte_names_its_wall():
    """`proof[0] == 0xde && proof[1] == 0xad` is calldata the model cannot supply.

    The gap is reported with the bytes and the value they spell -- an operator
    can act on that; "reverts" is not actionable. The DAO's own wall is the same
    shape: `_transactionData` compared against `0x6837ff1e` (`splitDAO()`).
    """
    result = _plan("ProofGate", "claim")
    assert not result.found
    walls = [diag.get("calldata_gap", "") for diag in result.diagnostics]
    assert any("0xdead" in wall for wall in walls), result.diagnostics
    assert any("calldata gap" in wall for wall in walls)


@pytest.mark.slow
def test_the_guarded_twins_are_not_funded_into_a_payout():
    for name, goal in (("RoundVaultGuarded", "execute"),
                       ("TicketDeskGuarded", "payout")):
        result = _plan(name, goal, attempts=12_000)
        assert not result.found, [step.action for step in result.steps]
        assert "not a proof" in result.reason
