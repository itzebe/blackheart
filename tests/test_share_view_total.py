"""Conservation whose total is stated by a *view*, not by a named scalar.

A pool keeps ``mapping(address => uint256) shares`` and exposes the issued total
only through ``getTotalShares()`` (Lido's stETH is the live shape). The name
pairing in ``_conservation_invariants`` cannot see it, so the surface read as
``NO_PROPERTY``. The derivation reads the view, asserts
``sum(shares) == view()``, and **refuses** when the view is not evaluable --
a vacuous invariant would be worse than the gap it replaces.
"""
from __future__ import annotations

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

HERE = Path(__file__).parent / "fixtures" / "share_view_total"
INV = "conservation:shares-getTotalShares()"


def _model(name):
    path = HERE / f"{name}.sol"
    contracts = [c for c in scan_source(path.read_text(), str(path))
                 if c.kind == "contract"]
    target, report = synthesize(contracts[0])
    return target, report


def test_the_view_names_a_total_no_slot_names():
    _, report = _model("VulnerableVault")
    assert INV in report.invariants
    assert any("getTotalShares()" in note for note in report.notes)


def test_the_vulnerable_twin_certifies_the_relation():
    target, _ = _model("VulnerableVault")
    cert = certify(target, CertifyConfig(max_depth=2))
    assert any(v["invariant_id"] == INV for v in cert.violations), cert.violations


def test_the_guarded_twin_holds_the_relation():
    target, _ = _model("GuardedVault")
    cert = certify(target, CertifyConfig(max_depth=2))
    assert not any(v["invariant_id"] == INV for v in cert.violations)


def test_a_view_the_model_cannot_evaluate_derives_nothing_and_says_why():
    """Lido's own shape: ``return _getTotalShares();`` is refused, never guessed."""
    _, report = _model("OpaqueVault")
    assert not any(i.startswith("conservation:") for i in report.invariants)
    refused = [n for n in report.notes if "total view getTotalShares()" in n]
    assert refused, report.notes
    assert "not a bare sum" in refused[0]
