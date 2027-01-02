"""Can a class be minted that nobody described?

The generator instantiates laws over the target's own state and uses agreement
among sibling operations as the oracle. These tests pin the two properties that
make it worth anything: it finds the defect on the vulnerable twin, and it stays
silent on the guarded one. A detector that fires on the control is worthless
however clever its law space is.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.relations.generate import (
    Law,
    _Observation,
    evaluate,
    families,
    mint,
    render,
)

FIXTURES = Path("tests/fixtures/unfunded_credit")


def _target(path: Path):
    contract = scan_source(path.read_text(), path.name)[0]
    target, _report = synthesize(contract)
    return target


# --------------------------------------------------------------------------- #
# The oracle: agreement among siblings
# --------------------------------------------------------------------------- #

def _law(check, template="bounded-by", scope=""):
    return Law(template=template, families=("a", "b"), text="a <= b",
               check=check, scope=scope)


def test_an_operation_that_breaks_a_law_its_siblings_keep_is_the_candidate():
    observations = [
        _Observation(op="deposit", before={"a": 0, "b": 0}, after={"a": 1, "b": 1}),
        _Observation(op="claim", before={"a": 1, "b": 1}, after={"a": 0, "b": 0}),
        _Observation(op="credit", before={"a": 0, "b": 0}, after={"a": 5, "b": 0}),
    ]
    verdict = evaluate(_law(lambda s: s.get("a", 0) <= s.get("b", 0)), observations)
    assert verdict is not None
    assert verdict.status == "OUTLIER"
    assert verdict.outlier == "credit"
    assert "sibling operation(s) keep the law" in verdict.note


def test_a_law_every_operation_keeps_is_held_and_never_minted():
    observations = [
        _Observation(op="deposit", before={"a": 0, "b": 0}, after={"a": 1, "b": 1}),
        _Observation(op="credit", before={"a": 0, "b": 0}, after={"a": 1, "b": 1}),
    ]
    verdict = evaluate(_law(lambda s: s.get("a", 0) <= s.get("b", 0)), observations)
    assert verdict is not None and verdict.status == "HELD"


def test_a_payout_that_raises_a_quantity_is_judged_on_the_transition():
    law = Law(template="debit-on-payout", families=("a",), text="a payout reduces a",
              check=lambda s: s.get("a", 0), scope="payout",
              transition="decrease", keys=("a",))
    observations = [
        _Observation(op="withdraw", before={"a": 10}, after={"a": 4}),
        _Observation(op="claim", before={"a": 10}, after={"a": 12}),  # wrong way
    ]
    verdict = evaluate(law, observations)
    assert verdict is not None and verdict.status == "OUTLIER"
    assert verdict.outlier == "claim"


# --------------------------------------------------------------------------- #
# The real pair: one class on the vulnerable twin, none on the guarded one
# --------------------------------------------------------------------------- #

def test_the_funding_class_is_minted_without_anyone_naming_it():
    minted = mint(_target(FIXTURES / "CreditVault.sol"))
    ids = {row.class_id for row in minted}
    assert any("bounded-by" in cid and "deposits" in cid for cid in ids), ids
    law = next(row for row in minted if "bounded-by" in row.class_id)
    assert law.outlier == "credit"
    assert law.status == "OUTLIER"


def test_the_guarded_twin_mints_nothing():
    """The control is the whole point: a law the twin keeps is not a class."""
    assert mint(_target(FIXTURES / "SafeCreditVault.sol")) == []


def test_the_minted_class_is_not_a_catalogue_category():
    """Novelty, mechanically: the class id exists in no taxonomy row."""
    from blackheart.objectives import _OBJECTIVE_CATALOG

    minted = mint(_target(FIXTURES / "CreditVault.sol"))
    assert minted, "expected at least one minted class"
    for row in minted:
        assert row.class_id not in _OBJECTIVE_CATALOG
        # the category is looked up *after* the find, never used to make it
        assert row.kind in _OBJECTIVE_CATALOG


def test_the_report_never_reads_as_clean():
    assert "never a clean target" in render([])


def test_families_read_a_flat_and_a_composed_model_alike():
    flat = families({"deposits.attacker": 5, "__balance__": 1})
    assert set(flat) == {"deposits", "__balance__"}
    composed = families({"Bank.balanceOf.attacker": 5, "Bank.__balance__": 1})
    assert set(composed) == {"Bank.balanceOf", "Bank.__balance__"}


# --------------------------------------------------------------------------- #
# From the class to a runnable bundle
# --------------------------------------------------------------------------- #

def test_the_minted_witness_carries_the_step_that_broke_the_law():
    """A class with an operation and no arguments is a lead, not a bundle."""
    minted = mint(_target(FIXTURES / "CreditVault.sol"))
    law = next(row for row in minted if "bounded-by" in row.class_id)
    step = law.witness[0]
    assert step["action"].endswith("credit")
    assert step["actor"] == "attacker"
    assert step["params"], "the probe's parameters are the witness"


def test_the_extraction_step_is_read_from_the_declarations():
    from blackheart.exploit.novel import extraction_step

    surfaces = list(scan_source((FIXTURES / "CreditVault.sol").read_text(),
                               "CreditVault.sol"))
    step = extraction_step(surfaces)
    assert step is not None and step["action"].endswith("claim")
    assert step["params"] == {}, "no argument is invented"


def test_a_payout_that_needs_arguments_is_not_guessed():
    from blackheart.exploit.novel import extraction_step
    from blackheart.ingest.solidity import scan_source as scan

    source = "contract V { function withdraw(uint256 a) external {} }"
    assert extraction_step(list(scan(source, "V.sol"))) is None


def test_the_bundle_is_the_break_then_the_payout():
    from blackheart.exploit.novel import bundle_for_class

    surfaces = list(scan_source((FIXTURES / "CreditVault.sol").read_text(),
                               "CreditVault.sol"))
    cls = next(row for row in mint(derive_target()) if "bounded-by" in row.class_id)
    bundle = bundle_for_class(cls, surfaces, target="0x" + "11" * 20,
                              actors={"attacker": "0x" + "22" * 20},
                              amount=10**18)
    assert [s.signature.split("(")[0] for s in bundle.steps] == ["credit", "claim"]
    # by default the symbolic name resolves to the target, and every probe the
    # caller can choose is offered rather than one being assumed
    assert bundle.steps[0].args[0][1].lower() == "0x" + "11" * 20

    from blackheart.exploit.novel import symbolic_probes
    probes = symbolic_probes(surfaces, "0x" + "11" * 20, {"attacker": "0x" + "22" * 20})
    assert [label for label, _m in probes][0].startswith("aimed at the attacker")
    aimed_at_attacker = bundle_for_class(
        cls, surfaces, target="0x" + "11" * 20,
        actors={"attacker": "0x" + "22" * 20}, amount=10**18,
        symbolic=probes[0][1])
    assert aimed_at_attacker.steps[0].args[0][1].lower() == "0x" + "22" * 20


def test_a_loopback_rpc_is_used_directly_and_a_stranger_is_forked():
    """Forking a node we own changed who signed, and the payout vanished."""
    from blackheart.exploit.bundle import DirectNode, is_loopback, local_node

    assert is_loopback("http://127.0.0.1:8545")
    assert is_loopback("http://localhost:8545")
    assert not is_loopback("https://mainnet.example.org")
    assert isinstance(local_node("http://127.0.0.1:8545"), DirectNode)


def derive_target():
    from blackheart.ingest.source_model import derive_model_target

    return derive_model_target(str(FIXTURES / "CreditVault.sol")).target
