"""A relation lifts to BOUND on real Solidity, or names the field it cannot read.

The model-level oracle says a relation is broken; ``execute_relations`` replays
the witness on the real source and evaluates the relation's own predicate against
the guarded twin. Solidity replay renders a Foundry test that seeds the model's
declared pre-state with ``vm.store``, runs each step with ``vm.prank`` under a
``try/catch`` (a reverted step stops the sequence), and writes the relation's
fields to a snapshot file.

The renderer is tested without forge; the replay is ``live`` and skips when
``forge`` is absent, so the ``test`` job runs the renderer and the ``poc-live``
job runs the real sequence.
"""

from __future__ import annotations

import pytest

from blackheart.control import load_source_tree
from blackheart.engines.solidity.base import resolve_tool
from blackheart.ingest.source_model import derive_model_target
from blackheart.relations import investigate
from blackheart.relations.discover import _flatten
from blackheart.relations.execute import execute_relations
from blackheart.relations.solidity import render_snapshot_test, run_solidity_snapshot

VULN = "tests/fixtures/natspec_vault"
GUARD = "tests/fixtures/ledger_guard"


def _require_forge() -> None:
    if resolve_tool("forge") is None:
        pytest.skip("forge is not installed; install it with `blackheart engines bootstrap`")


def test_the_renderer_reads_public_state_through_its_getters():
    derived = derive_model_target(VULN)
    files = load_source_tree(VULN)
    reset = _flatten(derived.target.snapshot(derived.target.reset()))
    source, error = render_snapshot_test(
        files, "LedgerVault", (), ("LedgerVault.totalSupply",
                                   "LedgerVault.balances.attacker"),
        reset, import_path="../src/LedgerVault.sol")
    assert error == "", error
    assert "target.totalSupply()" in source
    assert 'target.balances(_addr("attacker"))' in source
    # The model's declared pre-state is written to storage, not assumed.
    assert "vm.store(address(target)" in source


def test_a_packed_field_is_refused_by_name():
    files = {"P.sol": "pragma solidity ^0.8.0;\n"
                      "contract P { uint8 public small; function f() public {} }\n"}
    source, error = render_snapshot_test(
        files, "P", (), ("P.small",), {}, import_path="../src/P.sol")
    assert source is None
    assert "uint8" in error


def test_a_field_of_another_contract_is_refused():
    files = {"P.sol": "pragma solidity ^0.8.0;\n"
                      "contract P { uint256 public n; function f() public {} }\n"}
    source, error = render_snapshot_test(
        files, "P", (), ("Other.n",), {}, import_path="../src/P.sol")
    assert source is None
    assert "Other" in error


def test_a_composed_target_is_unexecutable():
    derived = derive_model_target("tests/fixtures/solvency")
    run = run_solidity_snapshot(derived, (), "tests/fixtures/solvency",
                                ("SolvencyToken.balanceOf.attacker",))
    assert run.status == "UNEXECUTABLE"
    assert "composes" in run.detail


def test_a_using_directive_is_not_mistaken_for_state():
    files = {"P.sol": "pragma solidity ^0.8.0;\n"
                      "contract P { using L for uint256; uint256 public n;"
                      " function f() public {} }\n"}
    source, error = render_snapshot_test(files, "P", (), ("P.n",), {},
                                         import_path="../src/P.sol")
    assert error == "", error
    assert "target.n()" in source


def test_inherited_state_is_refused():
    files = {"C.sol": "pragma solidity ^0.8.0;\n"
                      "contract B { uint256 public b; }\n"
                      "contract C is B { uint256 public x; }\n"}
    source, error = render_snapshot_test(files, "C", (), ("C.x",), {},
                                         import_path="../src/C.sol")
    assert source is None
    assert "inherits" in error


def test_an_overloaded_step_is_refused():
    files = {"O.sol": "pragma solidity ^0.8.0;\n"
                      "contract O { function f(uint256 a) public {}"
                      " function f(address a) public {} }\n"}
    steps = ({"action": "O.f", "actor": "attacker", "params": {"a": 1}},)
    source, error = render_snapshot_test(files, "O", steps, (), {},
                                         import_path="../src/O.sol")
    assert source is None
    assert "overloaded" in error


def test_a_payable_step_is_funded_from_the_model_value():
    files = {"D.sol": "pragma solidity ^0.8.0;\n"
                      "contract D { uint256 public total;"
                      " function deposit() public payable { total += msg.value; } }\n"}
    steps = ({"action": "D.deposit", "actor": "attacker",
              "params": {"__value__": 5}},)
    source, error = render_snapshot_test(files, "D", steps, ("D.total",), {},
                                         import_path="../src/D.sol")
    assert error == "", error
    assert "target.deposit{value: 5}()" in source
    assert 'vm.deal(_addr("attacker"), 5)' in source


@pytest.mark.slow
@pytest.mark.live
def test_a_broken_supply_relation_is_bound_on_real_solidity():
    _require_forge()
    report = execute_relations(investigate(path=VULN), source=VULN,
                               control_source=GUARD)
    assert report.bounded, report.to_dict().get("executions")
    assert all(v.execution == "BOUND" for v in report.verdicts if v.steps)


@pytest.mark.slow
@pytest.mark.live
def test_a_twin_that_also_breaks_is_control_unsound():
    _require_forge()
    report = execute_relations(investigate(path=VULN), source=VULN,
                               control_source=VULN)
    assert not report.bounded
    assert all(v.execution == "CONTROL_UNSOUND" for v in report.verdicts if v.steps)


@pytest.mark.slow
@pytest.mark.live
def test_without_a_twin_the_replay_is_uncontrolled():
    _require_forge()
    report = execute_relations(investigate(path=VULN), source=VULN)
    assert not report.bounded
    assert all(v.execution == "REPRODUCED_UNCONTROLLED"
               for v in report.verdicts if v.steps)
