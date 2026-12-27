"""EIP-150's 63/64 rule, replayed on a real EVM.

The model in ``blackheart.invariants.grief_targets`` encodes the arithmetic; this
test proves the mechanism on Foundry: a callee that burns 63/64 of the gas it is
given leaves the caller 1/64, so a caller with cleanup to run fails, while the
control that forwards a bounded amount completes.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

FIXTURE = Path(__file__).parent / "fixtures" / "gas_griefing"


def _forge() -> str | None:
    from blackheart.engines.solidity.base import resolve_tool

    resolved = resolve_tool("forge")
    return resolved.binary if resolved is not None else None


@pytest.mark.slow
def test_the_63_64_rule_starves_the_cleanup_on_a_real_evm():
    forge = _forge()
    if forge is None:
        pytest.skip("forge is not installed")
    proc = subprocess.run(
        [forge, "test", "--offline"],
        cwd=FIXTURE,
        capture_output=True,
        text=True,
        timeout=300,
    )
    output = proc.stdout + proc.stderr
    assert proc.returncode == 0, output
    # All three behaviours: the cheap callback completes, the gas hog starves the
    # vulnerable cleanup, and the bounded-forward control completes anyway.
    assert "3 tests passed" in output, output
    assert "test_the_63_64_rule_starves_the_cleanup" in output
    assert "test_the_guard_reserves_gas_and_completes" in output
    assert "test_without_a_hog_the_cleanup_runs" in output
