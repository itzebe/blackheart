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

ROOT = Path(__file__).resolve().parents[1]
PAIRS = [
    ("harnesses/erc4626", "VulnerableVault", "SafeVault",
     "erc4626:attacker-profit", "echidna_no_attacker_profit"),
    ("harnesses/adversarial", "VulnerableAccess", "SafeAccess",
     "authorization:protected-state", "echidna_protected_state_unchanged"),
    ("harnesses/historical-corpus", "VulnerableRegistry", "SafeRegistry",
     "authorization:protected-state", "echidna_protected_state_unchanged"),
    ("harnesses/historical-corpus", "VulnerableBank", "SafeBank",
     "reentrancy:balance-conservation", "echidna_no_reentrancy_profit"),
    ("harnesses/historical-corpus", "VulnerablePermit", "SafePermit",
     "permit:replay", "echidna_no_permit_replay"),
]


def _require_echidna() -> None:
    if not get_adapter("echidna", "/tmp").detect_installation():
        pytest.skip("echidna is not installed on this host")


@pytest.mark.parametrize("path,vuln,safe,template,prop", PAIRS)
def test_generated_harness_discriminates(tmp_path: Path, path: str, vuln: str,
                                         safe: str, template: str,
                                         prop: str) -> None:
    _require_echidna()
    for contract, expect in ((vuln, True), (safe, False)):
        report = run_engine_stage(
            str(ROOT / path),
            engines=("echidna",),
            generate_harness=True,
            contract=contract,
            compatibility=self_test_record(),
            target_component=contract,
            repository="blackheart",
            workspace=tmp_path / contract,
            options={"test_limit": 5000, "seq_len": 50},
        )
        entry = report.entries[0]
        assert entry.invoked, entry.detail
        assert entry.state == "COMPLETED", entry.detail
        assert entry.harness["template"] == template
        assert entry.harness["contract"] == contract
        assert bool(entry.findings) is expect, (contract, entry.findings)
        if expect:
            assert any(prop in f["title"] for f in entry.findings), entry.findings
