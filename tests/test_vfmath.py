"""Value-function mathematics: the shape of x -> f(x), falsified against a control.

Load-bearing properties:

* a fair 1:1 map is monotone, positive and homogeneous; the sampler sees it that way;
* a tiered map breaks homogeneity while the fair twin holds it -> ``VALIDATED``;
* a zero-share map breaks positivity -> ``VALIDATED``;
* a map that cannot be sampled is ``UNEVALUABLE``, never "no defect";
* the whole thing runs end-to-end from the CLI on real Solidity.
"""

import subprocess
import sys
from pathlib import Path

from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.vfmath import screen

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "vfmath" / "Vaults.sol"
ROOT = Path(__file__).resolve().parents[1]


class _Vault:
    """A flat dict-state vault: deposit(param) credits shares to the actor."""

    def __init__(self, name, mint):
        self.name = name
        self._mint = mint

    def reset(self):
        return {"shares": {"attacker": 0}}

    def ops(self):
        return []

    def invariants(self):
        return []

    def step(self, state, op_name, actor, params):
        if op_name == "deposit":
            state["shares"][actor] += self._mint(int(params["amount"]))

    def snapshot(self, state):
        return state


def _linear() -> _Vault:
    return _Vault("linear", lambda a: a)


def _tiered() -> _Vault:
    return _Vault("tiered", lambda a: a * 2 if a >= 10 else a)


def _zero() -> _Vault:
    return _Vault("zero", lambda a: a if a >= 100 else 0)


def _surfaces() -> dict:
    text = FIXTURE.read_text(encoding="utf-8")
    return {contract.name: contract for contract in scan_source(text, "Vaults.sol")}


def _build(root: str):
    target, _ = build_protocol(_surfaces(), infer_links=True, roots=(root,))
    return target


# --------------------------------------------------------------------------- #
# The properties, on pure-Python maps (deterministic, fast).
# --------------------------------------------------------------------------- #

def test_a_fair_map_is_unchallenged():
    report = screen(_linear(), op="deposit", param="amount", output="shares.attacker")
    assert report.validated == []
    assert all(r.verdict in ("UNCHALLENGED", "UNEVALUABLE") for r in report.rows)


def test_a_tiered_map_breaks_homogeneity_and_the_fair_twin_holds_it():
    report = screen(_tiered(), control=_linear(), op="deposit", param="amount",
                    output="shares.attacker")
    assert "homogeneous" in [r.property for r in report.validated], report.to_dict()
    homo = next(r for r in report.rows if r.property == "homogeneous")
    assert homo.verdict == "VALIDATED"
    assert homo.control_status == "HOLDS"


def test_a_zero_share_map_breaks_positivity():
    report = screen(_zero(), control=_linear(), op="deposit", param="amount",
                    output="shares.attacker")
    positive = next(r for r in report.rows if r.property == "positive")
    assert positive.verdict == "VALIDATED"
    # The witness names a positive input that produced no output.
    assert positive.target_witness and positive.target_witness[1] == 0


def test_the_same_defect_in_the_control_is_not_validated():
    # Comparing a tiered target against another tiered "control" proves nothing.
    report = screen(_tiered(), control=_tiered(), op="deposit", param="amount",
                    output="shares.attacker")
    homo = next(r for r in report.rows if r.property == "homogeneous")
    assert homo.verdict == "CONTROL_ALSO_VIOLATES"


def test_an_unsampleable_map_is_unevaluable_never_clean():
    # A missing output leaf yields no samples: every property is UNEVALUABLE.
    report = screen(_linear(), op="deposit", param="amount",
                    output="missing.field")
    assert all(r.verdict == "UNEVALUABLE" for r in report.rows)


# --------------------------------------------------------------------------- #
# End to end: on real Solidity, and from the CLI.
# --------------------------------------------------------------------------- #

def test_tiered_and_zero_vaults_break_on_real_source():
    tiered = screen(_build("TieredVault"), control=_build("LinearVault"),
                    op="deposit", param="amount", output="shares.attacker")
    assert "homogeneous" in [r.property for r in tiered.validated], tiered.to_dict()
    zero = screen(_build("ZeroShareVault"), control=_build("LinearVault"),
                  op="deposit", param="amount", output="shares.attacker")
    assert "positive" in [r.property for r in zero.validated], zero.to_dict()


def test_vfmath_cli_runs_end_to_end():
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "vfmath",
         "--source", str(FIXTURE), "--contract", "TieredVault",
         "--control-source", str(FIXTURE), "--control-contract", "LinearVault",
         "--op", "deposit", "--param", "amount", "--output", "shares.attacker",
         "--json"],
        cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "homogeneous" in result.stdout
