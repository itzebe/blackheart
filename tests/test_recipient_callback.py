"""A call to an address the actor stored is a callback, not a gap.

``p.recipient = _recipient`` stores an address the caller chose, so a later
``p.recipient.call(...)`` reaches code the actor can be on the other end of --
the same callback ``msg.sender.call`` already models, one hop removed. The
composition offers the same bounded re-entry there, the executor decides at run
time whether the stored address is the actor, and the ledger counts the edge as
modelled.

The precision rule is the negative: a recipient the actor does not choose (a
literal, or another contract's address) is a payment, never a callback.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.model_coverage import coverage_for_target
from blackheart.ingest.protocol import _REENTER_PARAM, build_protocol
from blackheart.ingest.solidity import scan_source

FIXTURES = Path(__file__).parent / "fixtures" / "recipient"


def _compose(name: str):
    path = FIXTURES / f"{name}.sol"
    surfaces = {c.name: c for c in scan_source(path.read_text(), path.name)}
    return build_protocol(surfaces)[0]


def _domain(target, op: str) -> dict:
    for spec in target.ops():
        if spec.name == op or spec.name.endswith("." + op):
            return spec.param_domain
    raise AssertionError(f"{op} is not an operation of the composed target")


def test_the_actor_chosen_slot_is_recorded():
    target = _compose("RecipientBank")
    assert "payee" in target.targets["RecipientBank"].actor_chosen_slots


def test_a_stored_recipient_call_offers_the_bounded_reentry():
    domain = _domain(_compose("RecipientBank"), "pay")
    assert _REENTER_PARAM in domain
    assert "none" in domain[_REENTER_PARAM]
    assert len(domain[_REENTER_PARAM]) > 1


def test_the_ledger_counts_the_stored_recipient_edge_as_modelled():
    target = _compose("RecipientBank")
    ledger = coverage_for_target(target.targets["RecipientBank"])
    edges = [e for e in ledger.call_edges if e.callee_op == "call"]
    assert edges, "the payout call must be an edge"
    assert all(e.status == "MODELLED" for e in edges), [
        (e.callee, e.status, e.reason) for e in edges
    ]


def test_the_stored_recipient_bank_is_broken_and_its_twin_is_clean():
    vulnerable = _compose("RecipientBank")
    report = certify(vulnerable, CertifyConfig(max_depth=3, max_sequences=200_000))
    assert report.violations, report.verdict_line()
    witness = report.violations[0]["minimal_sequence"]
    actions = [step["action"].split(".")[-1] for step in witness]
    assert actions == ["setPayee", "deposit", "pay"], actions
    assert witness[0]["params"]["who"] == "attacker"
    assert witness[-1]["params"][_REENTER_PARAM] != "none"

    guarded = _compose("RecipientBankGuarded")
    clean = certify(guarded, CertifyConfig(max_depth=3, max_sequences=200_000))
    assert not clean.violations, clean.verdict_line()


def test_a_literal_recipient_is_a_payment_not_a_callback():
    target = _compose("LiteralPayeeBank")
    assert "payee" not in target.targets["LiteralPayeeBank"].actor_chosen_slots
    assert _REENTER_PARAM not in _domain(target, "pay")
    ledger = coverage_for_target(target.targets["LiteralPayeeBank"])
    edges = [e for e in ledger.call_edges if e.callee_op == "call"]
    assert edges and all(e.kind != "actor-callback" for e in edges), [
        (e.callee, e.kind) for e in edges
    ]


def test_a_renderable_impact_witness_is_preferred_for_a_poc():
    """The built witness is the one pocgen can render into a real control run.

    `RecipientBank` has both an unrenderable `share-price-never-falls` witness and
    a renderable, impact-bearing `ether:solvency:balances` one. With a PoC being
    rendered the selection must prefer the renderable one -- otherwise pocgen says
    `UNSUPPORTED`, there is no guarded-control run, and the reviewer can only
    reject. Without a render preference the strength ordering still decides.
    """
    from blackheart.pipeline import _best_violation
    from blackheart.pocgen import is_renderable

    target = _compose("RecipientBank")
    cert = certify(target, CertifyConfig(max_depth=4, max_sequences=20000))
    invs = {v.get("invariant_id", "") for v in cert.violations}
    assert any(i.endswith("ether:solvency:balances") for i in invs), invs
    assert any(i.endswith("share-price-never-falls") for i in invs), invs
    chosen, steps, _ = _best_violation(cert, target, prefer_renderable=True)
    assert steps
    assert is_renderable(chosen["invariant_id"]), chosen["invariant_id"]
    assert chosen["invariant_id"].endswith("ether:solvency:balances"), chosen["invariant_id"]


def test_a_zero_gain_solvency_witness_is_extended_to_a_profit_that_prices():
    """A self-funded solvency break is not a theft; the pipeline extends it to one.

    The raw `ether:solvency:balances` witness breaks the invariant with the actor
    breaking even (deposit 1, a value-out `pay` that never debits). When a PoC is
    being rendered the selection extends it -- a distinct actor funds the contract,
    the attacker repeats the value-out step -- and keeps it only because the value
    engine *replays it and prices a real gain*. The PoC still runs on the target and
    the guarded control, so this cannot fabricate a witness.
    """
    from blackheart.models import AttackStep
    from blackheart.pipeline import _best_violation, _profit_extension
    from blackheart.pocgen import is_renderable
    from blackheart.value import analyse

    target = _compose("RecipientBank")
    cert = certify(target, CertifyConfig(max_depth=4, max_sequences=20000))
    raw = next(v for v in cert.violations
               if v.get("invariant_id", "").endswith("ether:solvency:balances"))
    inv = raw["invariant_id"]
    raw_steps = [AttackStep(**s) for s in raw["minimal_sequence"]]
    raw_eco = analyse(target, raw_steps, invariant_id=inv).to_dict()
    assert raw_eco.get("attacker_profit", 0) == 0, raw_eco.get("attacker_profit")
    assert raw_eco.get("victim_loss", 0) == 0, raw_eco.get("victim_loss")
    extension = _profit_extension(target, raw, raw_steps, raw_eco)
    assert extension is not None
    ext_steps, ext_eco = extension
    assert ext_eco.get("attacker_profit", 0) > 0, ext_eco.get("attacker_profit")
    assert ext_eco.get("victim_loss", 0) > 0, ext_eco.get("victim_loss")
    assert ext_steps[0].actor != "attacker", ext_steps[0].actor
    # and the pipeline selects that renderable, profit-bearing witness for a PoC
    chosen, _steps, eco = _best_violation(cert, target, prefer_renderable=True)
    assert is_renderable(chosen["invariant_id"]), chosen["invariant_id"]
    assert eco.get("attacker_profit", 0) > 0, eco.get("attacker_profit")
