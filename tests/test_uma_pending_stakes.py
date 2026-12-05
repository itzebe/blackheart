"""Live proof of the real UMA VotingV2 pending-stakes harness.

The harness is hand-written against the pinned UMA source, not generated. The
tests pass at the pinned commit, so the suspected stale ``pendingStakes``
underflow is not present. This is a negative, not safety.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from blackheart.engines.solidity.base import resolve_tool

pytestmark = [pytest.mark.slow, pytest.mark.live]

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "harnesses/uma-votingv2"


def test_uma_pending_stakes_on_the_real_votingv2() -> None:
    if not (HARNESS / "vendor/protocol").is_dir():
        pytest.skip("run harnesses/uma-votingv2/fetch.sh first")
    forge = resolve_tool("forge")
    if forge is None:
        pytest.skip("forge is not installed")
    result = subprocess.run(
        [forge.binary, "test", "-vv"], cwd=HARNESS,
        capture_output=True, text=True, timeout=600,
    )
    assert result.returncode == 0, result.stdout[-4000:] + result.stderr[-2000:]
    assert "9 passed" in result.stdout
