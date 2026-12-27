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

import json
import subprocess
import sys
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


def _run_ton_ledger(*extra: str) -> tuple[int, dict]:
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "ton", "ledger", *extra, "--json"],
        capture_output=True, text=True)
    return proc.returncode, json.loads(proc.stdout)


def test_ton_ledger_cli_reports_the_break():
    rc, payload = _run_ton_ledger(str(FIXTURES / "VulnerableToken.tact"))
    assert rc == 1, (rc, payload)
    assert payload["verdict"] == "BROKEN"
    ids = {v["invariant_id"] for v in payload["certificate"]["violations"]}
    assert "supply-authorization" in ids


def test_ton_ledger_cli_is_clean_on_the_guarded_twin():
    rc, payload = _run_ton_ledger(str(FIXTURES / "GuardedToken.tact"))
    assert rc == 0, (rc, payload)
    assert payload["verdict"] == "NO_VIOLATION"
    assert payload["certificate"]["violations"] == []


def test_ton_ledger_cli_control_discriminates():
    # The guarded control holds the invariant, so the target's break is its own.
    rc, payload = _run_ton_ledger(
        str(FIXTURES / "VulnerableToken.tact"),
        "--control", str(FIXTURES / "GuardedToken.tact"))
    assert rc == 1 and payload["verdict"] == "BROKEN", (rc, payload)
    assert payload["control_certificate"]["violations"] == []

    # A control with the same defect is not a discriminating twin.
    rc, payload = _run_ton_ledger(
        str(FIXTURES / "VulnerableToken.tact"),
        "--control", str(FIXTURES / "VulnerableToken.tact"))
    assert payload["verdict"] == "CONTROL_ALSO_VIOLATES", payload


def test_tact_is_a_first_class_ledger_language():
    # Circuit, not a generic extension dispatch: `hunt --source` models Tact by
    # the SAME derive_model_target path the Move/Cairo ledger models use.
    from blackheart.ingest import detect_language
    from blackheart.ingest.source_model import derive_model_target

    assert detect_language(str(FIXTURES / "VulnerableToken.tact")) == "tact"
    assert detect_language(str(FIXTURES)) == "tact"  # a tree, not just a file
    derived = derive_model_target(str(FIXTURES / "VulnerableToken.tact"))
    assert derived.kind == "tact"
    assert {op.name for op in derived.target.ops()} == {"mint", "transfer"}
    # The guarded twin derives too, so a control can be supplied.
    assert derive_model_target(str(FIXTURES / "GuardedToken.tact")).kind == "tact"


def _hunt_source(source: str, control: str = "") -> dict:
    args = [sys.executable, "-m", "blackheart", "hunt", "--source", source,
            "--stages", "search,certify", "--depth", "2",
            "--max-sequences", "3000", "--json"]
    if control:
        args += ["--control-source", control]
    proc = subprocess.run(args, capture_output=True, text=True)
    return json.loads(proc.stdout)


def test_hunt_source_models_tact_through_the_generic_path():
    # The generic `hunt --source` path reproduces the break on the target -- a
    # certified LEAD (not a finding), exactly as it does for Move/Cairo.
    payload = _hunt_source(str(FIXTURES / "VulnerableToken.tact"),
                           str(FIXTURES / "GuardedToken.tact"))
    verdict = payload.get("verdict") or ""
    assert "CERTIFIED LEAD" in verdict, verdict
    assert "supply-authorization" in verdict, verdict


def test_hunt_source_is_a_bounded_negative_on_the_guarded_twin():
    payload = _hunt_source(str(FIXTURES / "GuardedToken.tact"))
    verdict = payload.get("verdict") or ""
    # No counterexample is reproduced, and the verdict is a bounded negative --
    # never "clean".
    assert payload.get("candidates") == [], payload.get("candidates")
    assert "CERTIFIED LEAD" not in verdict, verdict
    assert "NOT FOUND" in verdict, verdict
