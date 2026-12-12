"""A benchmark case can declare a deployment seed and a caller invariant.

The Euler case needs both: the incident lives in a *configured* market (a seeded
``eTokenLookup`` entry), and its property -- the sum of user balances must equal
the recorded total -- is not one the model derives on its own. These fields are
manifest data, carried through the loader and into the source pipeline.
"""

from __future__ import annotations

import json

from blackheart.benchmark.corpus import Case, Outcome, case_invariants, load_manifest
from blackheart.benchmark.run import run_case

LEDGER = """pragma solidity 0.8.0;
contract Ledger {
    mapping(address => uint) public ledger;
    uint public sum;
    function donate(uint amount) external { ledger[msg.sender] -= amount; }
}
"""


def _write_case(tmp_path, *, with_invariant: bool) -> Case:
    (tmp_path / "Ledger.sol").write_text(LEDGER, encoding="utf-8")
    return Case(
        id="ledger-donation", title="a donation desyncs the ledger", klass="accounting",
        contract="Ledger", kind="training", source="Ledger.sol",
        max_depth=2, budget=20000, expect_contracts=("Ledger",),
        setup={"ledger": {"attacker": 100}, "sum": 100},
        invariant=({"id": "ledger-conservation", "balances": "ledger",
                    "supply": "sum"} if with_invariant else {}),
    )


def test_manifest_carries_setup_and_invariant(tmp_path):
    manifest = {
        "version": 1,
        "cases": [{
            "id": "ledger-donation", "title": "t", "class": "accounting",
            "contract": "Ledger", "source": "Ledger.sol",
            "setup": {"ledger": {"attacker": 100}, "sum": 100},
            "invariant": {"id": "ledger-conservation", "balances": "ledger",
                          "supply": "sum"},
        }],
    }
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    cases = load_manifest(path)
    assert cases[0].setup == {"ledger": {"attacker": 100}, "sum": 100}
    assert cases[0].invariant["id"] == "ledger-conservation"
    # The declared invariant is contract-prefixed, so the witness names it.
    specs = case_invariants(cases[0])
    assert len(specs) == 1
    assert specs[0].inv_id == "Ledger:ledger-conservation"


def test_a_seeded_case_with_a_declared_invariant_is_a_hit(tmp_path):
    case = _write_case(tmp_path, with_invariant=True)
    result = run_case(case, tmp_path)
    assert result.outcome is Outcome.HIT, result.reason
    assert result.invariant_id == "Ledger:ledger-conservation"


def test_without_the_declared_invariant_the_seed_alone_is_not_accused(tmp_path):
    """Not accused -- and not declared clean either.

    With no invariant the search has nothing to falsify, so the pipeline
    returns INCOMPLETE and the scorecard reduces it to UNMODELLED. Calling that
    NO_VIOLATION was a vacuous negative, not evidence.
    """
    case = _write_case(tmp_path, with_invariant=False)
    result = run_case(case, tmp_path)
    assert result.outcome is Outcome.UNMODELLED, result.reason
    assert "invariant" in result.reason
