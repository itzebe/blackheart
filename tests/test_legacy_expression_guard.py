"""Legacy spellings live in expressions, not only in statements.

``execute`` compares the stored hash against ``sha3(to, amount)`` inside its
guard. The statement path lowered ``sha3`` to ``keccak256``; the guard path did
not, so the condition could not be evaluated and the operation was refused --
the shape that kept the DAO's ``executeProposal`` unmodelled.
"""

from pathlib import Path

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

HERE = Path(__file__).parent / "fixtures" / "legacy_expression_guard"


def _target():
    path = HERE / "LegacyGuard.sol"
    contracts = [c for c in scan_source(path.read_text(), str(path))
                 if c.kind == "contract"]
    target, report = synthesize(contracts[0])
    assert report.model_coverage.get("complete") is True, report.model_coverage
    return target


def _run(target, steps):
    state = target.reset()
    for action, params in steps:
        target.step(state, action, "attacker", params)
    return state


def test_a_legacy_hash_comparison_in_a_guard_is_read():
    target = _target()
    same = _run(target, [
        ("propose", {"id": 1, "to": "attacker", "amount": 5}),
        ("execute", {"id": 1, "to": "attacker", "amount": 5}),
    ])
    assert same.get("balances") == {"attacker": 5}

    other = _run(target, [
        ("propose", {"id": 1, "to": "attacker", "amount": 5}),
        ("execute", {"id": 1, "to": "attacker", "amount": 6}),
    ])
    assert not other.get("balances")
    # The hash comparison is a precondition, so the refusal is the guard's --
    # what matters is that the legacy expression was *read* and refused.
    failure = target.last_failure or ""
    assert "refused" in failure and "sha3" in failure
