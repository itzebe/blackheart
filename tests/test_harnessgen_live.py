"""Live proof that a generated harness drives a real engine.

The vulnerable vault must produce a counterexample from the generated harness;
the guarded twin must stay clean under the same harness. A pass here is a real
execution of the installed Echidna, not an adapter contract.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.engines import get_adapter
from blackheart.engines.stage import run_engine_stage
from blackheart.toolchain.enforce import self_test_record

pytestmark = [pytest.mark.live, pytest.mark.slow]

HARNESS = Path(__file__).resolve().parents[1] / "harnesses" / "erc4626"


def _require_echidna() -> None:
    if not get_adapter("echidna", "/tmp").detect_installation():
        pytest.skip("echidna is not installed on this host")


@pytest.mark.parametrize("contract,expect_finding", [
    ("VulnerableVault", True),
    ("SafeVault", False),
])
def test_generated_harness_discriminates(tmp_path: Path, contract: str,
                                         expect_finding: bool) -> None:
    _require_echidna()
    report = run_engine_stage(
        str(HARNESS),
        engines=("echidna",),
        generate_harness=True,
        contract=contract,
        compatibility=self_test_record(),
        target_component=contract,
        repository="blackheart",
        workspace=tmp_path,
        options={"test_limit": 5000, "seq_len": 50},
    )
    entry = report.entries[0]
    assert entry.invoked, entry.detail
    assert entry.state == "COMPLETED", entry.detail
    assert entry.harness["template"] == "erc4626:attacker-profit"
    assert entry.harness["contract"] == contract
    assert bool(entry.findings) is expect_finding
    if expect_finding:
        assert any("echidna_no_attacker_profit" in f["title"]
                   for f in entry.findings)
