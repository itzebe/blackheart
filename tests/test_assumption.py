"""Environment-assumption falsification: poison a token counterparty, judge the break.

These tests pin the load-bearing properties of the layer:

* a counterparty variant is a *consistent* token -- it delivers less but conserves
  its own supply, so it models a real fee/silent-failure token, not corrupt state;
* substitution re-points a composed protocol's token so its *own* code runs
  unchanged against the hostile behaviour;
* `screen` yields `VALIDATED` only when the target breaks and a control twin
  survives the same poison (`NaiveBank` breaks, the fee-aware `CheckedBank` holds);
* a control that also breaks is `CONTROL_ALSO_BREAKS`, never a confirmation;
* a target with no counterparty is `INAPPLICABLE`, never clean.
"""

from pathlib import Path

from blackheart.assumption import (
    FeeToken,
    RebaseToken,
    SilentTransferToken,
    inject_token_variants,
    render,
    screen,
    token_names,
)
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "assumption" / "Bank.sol"
SEED = 10 ** 18
TOKEN = "IGuestToken"


def _surfaces() -> dict:
    text = FIXTURE.read_text(encoding="utf-8")
    return {contract.name: contract for contract in scan_source(text, "Bank.sol")}


def _build(root: str):
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=(root,))
    return target


class _Flat:
    """A target with no sub-targets: there is no counterparty to re-point."""

    name = "flat"

    def reset(self):
        return {"held": 0}

    def ops(self):
        return []

    def invariants(self):
        return []

    def step(self, state, op_name, actor, params):
        return None

    def snapshot(self, state):
        return dict(state)


# --------------------------------------------------------------------------- #
# The variant is a consistent token, and the substitution reaches the caller.
# --------------------------------------------------------------------------- #

def _funded_state() -> dict:
    return {"balanceOf": {"attacker": SEED, "victim": SEED},
            "allowance": {}, "totalSupply": 2 * SEED}


def test_fee_token_credits_less_than_it_debits_and_burns_the_fee():
    base = _build("NaiveBank").targets[TOKEN]
    fee = FeeToken(base, fee_bps=500)
    state = _funded_state()
    fee.step(state, "transfer", "attacker", {"to": "victim", "amount": 100})
    # 5% of 100 is 5: the recipient gets 95, the sender pays 100, the fee is burned.
    assert state["balanceOf"]["victim"] == SEED + 95
    assert state["balanceOf"]["attacker"] == SEED - 100
    assert state["totalSupply"] == 2 * SEED - 5
    # Conservation still holds: the variant is a real token, not corrupt state.
    assert sum(state["balanceOf"].values()) == state["totalSupply"]


def test_silent_transfer_moves_nothing():
    base = _build("NaiveBank").targets[TOKEN]
    silent = SilentTransferToken(base)
    state = _funded_state()
    silent.step(state, "transfer", "attacker", {"to": "victim", "amount": 100})
    # A silent-failure token reports success but moves nothing net.
    assert state["balanceOf"]["attacker"] == SEED
    assert state["balanceOf"]["victim"] == SEED
    assert state["totalSupply"] == 2 * SEED


def test_rebase_token_rescales_every_holder_and_conserves_supply():
    base = _build("NaiveBank").targets[TOKEN]
    rebase = RebaseToken(base, num=1, den=2)
    state = _funded_state()
    rebase.step(state, "transfer", "attacker", {"to": "victim", "amount": 100})
    balances = state["balanceOf"]
    # The transfer happened, then every holder balance was halved.
    assert balances["attacker"] == (SEED - 100) // 2
    assert balances["victim"] == (SEED + 100) // 2
    # Conservation is restored exactly from the scaled balances.
    assert state["totalSupply"] == sum(balances.values())


def test_substitution_repoints_the_assumed_token():
    protocol = _build("NaiveBank")
    assert token_names(protocol) == (TOKEN,)
    poisoned, names = inject_token_variants(
        protocol, lambda base: FeeToken(base, 500))
    assert names == (TOKEN,)
    assert isinstance(poisoned.targets[TOKEN], FeeToken)
    # The original is untouched -- clean and poisoned runs are independent.
    assert not isinstance(protocol.targets[TOKEN], FeeToken)


# --------------------------------------------------------------------------- #
# The verdict: VALIDATED only when a control survives the same poison.
# --------------------------------------------------------------------------- #

def test_screen_validates_a_fee_dependence_the_control_rejects():
    report = screen(_build("NaiveBank"), control=_build("CheckedBank"),
                    poison="fee-on-transfer", depth=3, sequences=50_000,
                    relations=False)
    row = report.rows[0]
    assert row.verdict == "VALIDATED", render(report)
    assert any("solvency" in inv for inv in row.target_breaks)
    assert any("deposit" in action for action in row.witness)
    assert row.control_breaks == []
    assert report.validated == [row]


def test_screen_reports_control_also_breaks_when_the_twin_is_not_fee_aware():
    # The same naive bank as its own control also breaks -- proving nothing.
    report = screen(_build("NaiveBank"), control=_build("NaiveBank"),
                    poison="fee-on-transfer", depth=3, sequences=50_000,
                    relations=False)
    row = report.rows[0]
    assert row.verdict == "CONTROL_ALSO_BREAKS", render(report)
    assert report.validated == []


def test_screen_runs_the_relation_pass_and_reports_it():
    # A cheap relation pass: the verdict carries the (possibly empty) set of
    # derived relations the poison newly broke, so a class no invariant names can
    # still be shown to depend on the poisoned assumption.
    report = screen(_build("NaiveBank"), control=_build("CheckedBank"),
                    poison="fee-on-transfer", depth=2, sequences=6_000,
                    relations=True, relation_budget=2_000)
    row = report.rows[0]
    assert isinstance(row.new_relations, list)
    assert "new_relations" in row.to_dict()


def test_a_target_without_a_counterparty_is_inapplicable_never_clean():
    report = screen(_Flat(), poison="fee-on-transfer", depth=2, sequences=1000)
    row = report.rows[0]
    assert row.verdict == "INAPPLICABLE"
    assert "counterparty" in row.note or "sub-target" in row.note
