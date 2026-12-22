"""An early ``if (cond) revert`` is a guard the planner can chain against.

The DAO's ``onlyTokenholders`` is ``if (balanceOf(msg.sender) == 0) throw;``. It
used to become a declared input (a branch), so ``guards`` was empty, the planner
could not see that the guard reads ``balances``, and ``newProposal`` refused at
step 0 with no way back to the deposit that satisfies it. Recording the early
revert as a *precondition* fixes the chain: the fixture below is unreachable at
depth 1 for the forward search and certified backwards from ``withdraw``.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from blackheart.discovery.planner import _paths_in
from blackheart.ingest.source_model import derive_model_target

FIXTURE = Path(__file__).parent / "fixtures" / "holder_guard"


def _node_text(node: tuple) -> str:
    return repr(node)


def test_an_early_revert_through_a_view_is_a_guard_that_names_the_state():
    model = derive_model_target(str(FIXTURE), contract="HolderVault").target
    op = model.op_model("HolderVault.withdraw")
    assert op.guards, "the modifier guard must be recorded, not a declared input"
    guard = op.guards[0]
    text = _node_text(guard)
    assert "'balanceOf'" in text and "not" in text
    # The guard reads through the view, so the planner resolves what the view
    # reads; without that it has nothing to work backwards from.
    state = {"balances"}
    assert _paths_in(guard[1][2], state, lambda call: {"balances[*]"}) == {"balances[*]"}


def test_a_function_without_the_guard_records_none():
    model = derive_model_target(str(FIXTURE), contract="HolderVault").target
    assert not model.op_model("HolderVault.deposit").guards


def test_the_planner_chains_the_deposit_the_guard_requires():
    """Depth 1 cannot reach ``withdraw``; the plan puts ``deposit`` in front."""
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "solve", "--source", str(FIXTURE),
         "--contract", "HolderVault", "--depth", "4", "--certify-depth", "1",
         "--budget", "180"],
        capture_output=True, text=True, timeout=600)
    assert "CERTIFIED" in result.stdout, result.stdout[-1200:]
    witness = [line for line in result.stdout.splitlines() if line.strip()[:2] in {"1.", "2."}]
    assert witness and "HolderVault.deposit" in witness[0], result.stdout[-1200:]
    assert "HolderVault.withdraw" in witness[1], result.stdout[-1200:]


def test_the_guarded_twin_is_not_certified():
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "solve", "--source", str(FIXTURE),
         "--contract", "HolderVaultSafe", "--depth", "4", "--certify-depth", "1",
         "--budget", "180"],
        capture_output=True, text=True, timeout=600)
    assert "CERTIFIED" not in result.stdout, result.stdout[-1200:]
