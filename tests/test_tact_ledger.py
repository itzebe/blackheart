"""A TON/Tact token is modelled as the shared ledger target and certified.

This extends `ledger_synth` with a Tact dialect so a TON contract's balance
accounting is derivable and searchable by the same invariant engine as the EVM,
Move, Cairo, JS/TS and Python models -- no bespoke parser, no new engine.

The load-bearing properties:

* an unguarded `mint` in Tact raises ``total`` with no access control -> the
  derived ``supply-authorization`` invariant is broken, found by the real
  certifier;
* the guarded twin (a ``require(sender() == owner)``) holds it -- so the break is
  the target's own defect, not an artefact of the model;
* both entry points (`mint`, `transfer`) are modelled, so the normalisation did
  not silently drop the value-moving body.

The model is accounting-only and its initial balances are declared, not read from
storage; it is a reference model of the class, never a deployment binding.
"""

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.ledger_synth import synthesize_ledger

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "tact"


def _synth(name: str):
    return synthesize_ledger(FIXTURES / f"{name}.tact", "tact")


def _violations(synthesis) -> list[dict]:
    assert synthesis.target is not None, synthesis.to_dict()
    cert = certify(synthesis.target,
                   CertifyConfig(max_depth=2, max_sequences=6_000,
                                 price_findings=False))
    return cert.to_dict().get("violations", [])


def test_tact_contract_is_modelled_as_a_ledger_target():
    synthesis = _synth("VulnerableToken")
    assert synthesis.target is not None, synthesis.to_dict()
    # Both value-moving entry points are modelled (the normalisation worked).
    assert set(synthesis.modelled) == {"mint", "transfer"}
    assert synthesis.target.name == "tact:VulnerableToken"


def test_unguarded_tact_mint_breaks_supply_authorization():
    violations = _violations(_synth("VulnerableToken"))
    ids = {v.get("invariant_id") for v in violations}
    assert "supply-authorization" in ids, violations
    # The shortest witness is a single unguarded mint.
    assert any(v.get("invariant_id") == "supply-authorization"
               and v.get("length") == 1 for v in violations), violations


def test_guarded_tact_mint_holds_it():
    violations = _violations(_synth("GuardedToken"))
    ids = {v.get("invariant_id") for v in violations}
    assert "supply-authorization" not in ids, violations


def test_every_ledger_language_now_shares_one_target_shape():
    # Tact produces the same TokenTarget family the other ledger dialects do,
    # so the poisons/vfmath/relations engines run on it unchanged.
    synthesis = _synth("VulnerableToken")
    target = synthesis.target
    assert hasattr(target, "step") and hasattr(target, "snapshot")
    assert {op.name for op in target.ops()} == {"mint", "transfer"}
