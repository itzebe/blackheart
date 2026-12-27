"""The stale-rate class, found from source without a hand-written invariant.

The hyUSD / Hylo shape used to be a model only: the engine could break it when a
human wrote the invariant, and a source tree that contained the same defect
returned ``INCOMPLETE`` because nothing was derived. These tests pin the three
pieces that close that gap:

* a cached rate read at settlement, beside a live source, derives the
  ``stale-rate-settlement`` invariant from the surface alone;
* the vulnerable source yields an attacker-reachable witness, and the guarded
  twin -- which refreshes the rate before using it -- is clean at the same bound;
* nothing is derived for a shape that is *not* the defect (a cached rate with no
  live source, or a rate nobody settles against), so the check cannot invent a
  finding.

They also pin two modelling fixes the class depends on: a declared initialiser is
part of the deployed state, and an internal call's return assigned to a state
variable is a state write (it used to bind a local and leave the stale value).
"""

from __future__ import annotations

import textwrap

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import _model_reads, synthesize

EARN_POOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract EarnPool {
    uint256 public poolBase = 1000e18;
    uint256 public poolLp = 1000e18;
    uint256 public storedPrice = 1e18;
    uint256 public earnBase;
    mapping(address => uint256) public shares;

    function livePrice() public view returns (uint256) {
        return poolBase * 1e18 / poolLp;
    }

    function donate(uint256 amount) external {
        poolBase += amount;
    }

    function deposit(uint256 amount) external {
        uint256 credited = amount * 1e18 / storedPrice;
        shares[msg.sender] += credited;
        earnBase += amount;
    }

    function syncRate() external {
        storedPrice = livePrice();
    }
}
"""

#: The same contract with the one missing control: the rate is refreshed before
#: the settlement uses it.
GUARDED = EARN_POOL.replace(
    "contract EarnPool",
    "contract EarnPoolGuarded",
).replace(
    "uint256 credited = amount * 1e18 / storedPrice;",
    "storedPrice = livePrice();\n        uint256 credited = amount * 1e18 / storedPrice;",
)

#: A cached rate with no live source to contradict it: nothing can be derived.
NO_LIVE_SOURCE = """\
pragma solidity ^0.8.20;
contract Cached {
    uint256 public storedPrice = 1e18;
    mapping(address => uint256) public shares;
    function setPrice(uint256 p) external { storedPrice = p; }
    function buy(uint256 amount) external { shares[msg.sender] += amount * 1e18 / storedPrice; }
}
"""

#: A cached rate that is only ever *refreshed*, never settled against.
NO_SETTLEMENT = """\
pragma solidity ^0.8.20;
contract Refresher {
    uint256 public poolBase = 1000e18;
    uint256 public poolLp = 1000e18;
    uint256 public storedPrice = 1e18;
    function livePrice() public view returns (uint256) { return poolBase * 1e18 / poolLp; }
    function syncRate() external { storedPrice = livePrice(); }
}
"""


def _target(source: str):
    contract = scan_source(textwrap.dedent(source), "EarnPool.sol")[0]
    target, report = synthesize(contract)
    return target, report


def test_the_invariant_is_derived_from_the_surface_alone() -> None:
    target, report = _target(EARN_POOL)
    assert [i.inv_id for i in target.invariants()] == ["stale-rate-settlement"]
    assert any("stale-rate settlement modelled" in note for note in report.notes)


def test_the_vulnerable_source_yields_an_attacker_witness() -> None:
    target, _ = _target(EARN_POOL)
    cert = certify(target, CertifyConfig(max_depth=4))
    assert cert.violations, cert.verdict_line()
    first = cert.violations[0]
    assert first["invariant_id"] == "stale-rate-settlement"
    assert first["reachable_by_attacker"] is True
    assert [step["action"] for step in first["minimal_sequence"]] == ["donate", "deposit"]


def test_the_guarded_twin_is_clean_at_the_same_bound() -> None:
    target, _ = _target(GUARDED)
    cert = certify(target, CertifyConfig(max_depth=4))
    assert not cert.violations, cert.verdict_line()
    assert cert.exhaustive is True


def test_a_cached_rate_with_no_live_source_derives_nothing() -> None:
    target, _ = _target(NO_LIVE_SOURCE)
    assert [i.inv_id for i in target.invariants()] == []


def test_a_cached_rate_nobody_settles_against_derives_nothing() -> None:
    target, _ = _target(NO_SETTLEMENT)
    assert [i.inv_id for i in target.invariants()] == []


def test_a_declared_initialiser_is_part_of_the_deployed_state() -> None:
    target, _ = _target(EARN_POOL)
    state = target.reset()
    assert state["poolBase"] == 1000 * 10**18
    assert state["storedPrice"] == 10**18
    assert target.seed["poolBase"] == 1000 * 10**18


def test_an_internal_call_return_assigned_to_state_is_written() -> None:
    """``storedPrice = livePrice()`` must move the state, not a local."""
    target, _ = _target(EARN_POOL)
    state = target.reset()
    assert target.step(state, "donate", "attacker", {"amount": 10**17}) is True
    assert target.step(state, "syncRate", "attacker", {}) is True
    live = state["poolBase"] * 10**18 // state["poolLp"]
    assert state["storedPrice"] == live
    assert state["__stale_rate__"] == 0


def test_the_alphabet_can_move_the_rate() -> None:
    """A domain of {0,1,2,100} against a 1000e18 pool cannot move a 1e18 price."""
    target, _ = _target(EARN_POOL)
    scales = target._rate_scales()
    assert scales, "no rate-moving value derived"
    deposit = next(spec for spec in target.ops() if spec.name == "deposit")
    assert any(value >= 10**16 for value in deposit.param_domain["amount"])


def test_a_settlement_that_reads_the_cached_rate_is_recognised() -> None:
    target, _ = _target(EARN_POOL)
    assert _model_reads(target.op_model("deposit"), "storedPrice") is True
    assert _model_reads(target.op_model("donate"), "storedPrice") is False
