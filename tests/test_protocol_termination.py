"""A wide protocol terminates, and says what its bound left out.

An unbounded enumeration over a composed protocol's alphabet did not finish: a
200-contract tree ran for more than ten minutes with no output, because the
sequence budget is a count of sequences and each one costs a step per symbol.
The budget is now scaled by the alphabet, the composition names the contracts
its root cap left out, and an unattended run carries a wall-clock bound. The
verdict is INCOMPLETE with the budget it spent -- never a clean result.
"""

from __future__ import annotations

import time

from blackheart.pipeline import (
    PipelineConfig, _MAX_PROTOCOL_COMPOSITION, run_source_pipeline,
)


def _tree(root, count: int) -> str:
    for i in range(count):
        (root / f"C{i}.sol").write_text(f"""pragma solidity ^0.8.19;
contract C{i} {{
    mapping(address => uint256) public balances;
    uint256 public total;
    function deposit(uint256 a) public {{ balances[msg.sender] += a; total += a; }}
    function withdraw(uint256 a) public {{ require(balances[msg.sender] >= a); balances[msg.sender] -= a; total -= a; }}
}}
""", encoding="utf-8")
    return str(root)


def test_a_wide_protocol_terminates_and_names_its_bound(tmp_path):
    source = _tree(tmp_path, 40)
    started = time.monotonic()
    result = run_source_pipeline(PipelineConfig(
        source_path=source, protocol=True, time_budget=120.0))
    elapsed = time.monotonic() - started
    assert elapsed < 240, f"the bounded run took {elapsed:.0f}s"
    # A truncated search is never a clean target.
    assert result.status == "INCOMPLETE", [
        (s.stage, s.status, s.summary) for s in result.stages]
    model = next(s for s in result.stages if s.stage == "model")
    assert f"{_MAX_PROTOCOL_COMPOSITION} contract(s)" in model.summary
    assert "left out" in model.summary, model.summary
    certify = next(s for s in result.stages if s.stage == "certify")
    assert "sequence budget" in certify.summary, certify.summary


def test_the_composition_cap_is_configurable():
    """The cap is a search-budget trade-off, so the operator can widen it.

    It was a module constant with no way to change it: a run whose gap reason
    said "the composition did not include the callee" named a remedy the CLI
    did not have.
    """
    assert PipelineConfig().protocol_max_contracts == _MAX_PROTOCOL_COMPOSITION
    from blackheart.cli import build_parser

    parser = build_parser()
    args = parser.parse_args(["pipeline", "--source", "/tmp", "--protocol",
                              "--protocol-max-contracts", "24"])
    assert args.protocol_max_contracts == 24
    default = parser.parse_args(["pipeline", "--source", "/tmp", "--protocol"])
    assert default.protocol_max_contracts == _MAX_PROTOCOL_COMPOSITION
