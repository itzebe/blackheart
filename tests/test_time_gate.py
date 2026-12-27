"""A deadline-gated operation needs the clock as an input, or it is unreachable.

`require(block.timestamp >= unlock)` decides whether the operation applies at
all, and the model's clock is a constant, so before this rule the operation could
never run: the search reported a bounded negative for a contract whose drain is
one step behind a deadline. Waiting is free and needs no privilege -- an attacker
chooses *when* to send -- so the block time is an input of exactly those
operations, and only those: a timestamp read inside arithmetic (an accrual)
gates nothing and is deliberately not offered.

The acceptance bar is a pair. `TimelockBank` never debits the claim, so a
deposit followed by a withdrawal past the deadline leaves the contract owing more
than it holds; `TimelockBankGuarded` debits the claim and its total and stays
clean. The same vulnerable contract with the clock input removed is clean too,
which is what proves the input is what made the drain reachable.
"""
from dataclasses import replace
from pathlib import Path

from blackheart.assurance import certify
from blackheart.assurance.certify import CertifyConfig
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "timelock"


def _target(name: str):
    path = FIXTURE / f"{name}.sol"
    surfaces = {s.name: s for s in scan_source(path.read_text(), str(path))}
    return synthesize(surfaces[name], registry=surfaces)[0]


class _WithoutClock:
    """The same target with `block.timestamp` no longer an input.

    This is the model before the rule, kept here so the test can show what the
    rule buys instead of asserting it.
    """

    def __init__(self, target):
        self._target = target

    def __getattr__(self, name):
        return getattr(self._target, name)

    def ops(self):
        return [replace(op, param_domain={
            key: value for key, value in op.param_domain.items()
            if key != "__block_timestamp__"}) for op in self._target.ops()]


def _certify(target):
    return certify(target, CertifyConfig(max_depth=3, max_sequences=200_000))


def test_a_deadline_gated_operation_takes_the_clock_as_an_input():
    domains = {op.name: op.param_domain for op in _target("TimelockBank").ops()}
    assert domains["withdraw"]["__block_timestamp__"] == [
        1, 2, 86401, 2592001, 31536001]
    # `deposit` reads no clock at all, so its alphabet is not multiplied.
    assert "__block_timestamp__" not in domains["deposit"]


def test_an_accrual_that_reads_the_clock_gets_no_time_input():
    """A timestamp in arithmetic gates nothing, so it is not an input."""
    source = """
pragma solidity ^0.8.0;
contract Accrual {
    mapping(address => uint256) public balances;
    uint256 public total;
    uint256 public last = 1;
    uint256 public rate = 2;
    function accrue() public {
        uint256 elapsed = block.timestamp - last;
        last = block.timestamp;
        total += elapsed * rate;
        balances[msg.sender] += elapsed * rate;
    }
}
"""
    surface = {s.name: s for s in scan_source(source, "<memory>")}
    domains = {op.name: op.param_domain
               for op in synthesize(surface["Accrual"], registry=surface)[0].ops()}
    assert "__block_timestamp__" not in domains["accrue"]


def test_the_deadline_gated_drain_is_reachable_only_with_the_clock():
    target = _target("TimelockBank")
    broken = _certify(target)
    assert broken.violations, broken.verdict_line()
    witness = broken.violations[0]["minimal_sequence"]
    withdrawal = [s for s in witness if s["action"] == "withdraw"][-1]
    # The deadline is 86401 (base time 1 + one day); only a later clock passes it.
    assert withdrawal["params"]["__block_timestamp__"] >= 86401
    assert broken.violations[0]["reachable_by_attacker"] is True

    # Without the clock the guard can never pass, and the same contract is not
    # reached -- which is exactly the false negative the rule removes.
    blind = _certify(_WithoutClock(target))
    assert not blind.violations, blind.verdict_line()


def test_the_guarded_twin_stays_clean():
    guarded = _certify(_target("TimelockBankGuarded"))
    assert not guarded.violations, guarded.verdict_line()
    assert guarded.complete_to_depth == 3
