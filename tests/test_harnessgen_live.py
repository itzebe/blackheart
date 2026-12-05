"""Live proof that a generated harness drives a real engine.

The vulnerable vault must produce a counterexample from the generated harness;
the guarded twin must stay clean under the same harness. A pass here is a real
execution of the installed Echidna, not an adapter contract.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from blackheart.engines import get_adapter
from blackheart.engines.stage import run_engine_stage
from blackheart.toolchain.enforce import self_test_record

pytestmark = [pytest.mark.live, pytest.mark.slow]

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/upgradeable"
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
    ("tests/fixtures/solvency", "VulnerableBank", "SafeBank",
     "solvency:withdraw-reuse", "echidna_no_attacker_profit"),
    ("tests/fixtures/governance", "VulnerableGovernor", "SafeGovernor",
     "governance:vote-double-count", "echidna_no_double_vote"),
    ("tests/fixtures/token", "VulnerableToken", "SafeToken",
     "generic:token-conservation", "echidna_total_supply_unchanged"),
    ("tests/fixtures/token", "VulnerableTokenWithOwner", "SafeTokenWithOwner",
     "generic:token-conservation", "echidna_total_supply_unchanged"),
    ("tests/fixtures/token", "VulnerableOwnerToken", "SafeTokenWithOwner",
     "generic:token-conservation", "echidna_owner_unchanged"),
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


def _safe_dvdf_tree(tmp_path: Path) -> Path:
    source = ROOT / "harnesses/dvdf/src"
    target = tmp_path / "safe-src"
    target.mkdir()
    for path in source.glob("*.sol"):
        shutil.copy(path, target / path.name)
    text = (source / "UnstoppableVault.sol").read_text()
    text = text.replace("contract UnstoppableVault {", "contract SafeUnstoppableVault {")
    text = text.replace(
        "        uint256 balanceBefore = totalAssets();\n"
        "        // ERC4626 requirement the challenge authors added as a safety check.\n"
        "        if (convertToShares(totalSupply) != balanceBefore) revert InvalidBalance();\n",
        "        uint256 balanceBefore = totalAssets();\n        balanceBefore;\n",
    )
    (target / "SafeUnstoppableVault.sol").write_text(text)
    return target


def test_generic_token_on_real_weth9(tmp_path: Path) -> None:
    source = (ROOT / "harnesses/twyne-aave-wrapper/vendor/lib/aave-v3-origin/"
              "src/contracts/dependencies/weth/WETH9.sol")
    if not source.is_file():
        pytest.skip("the vendored WETH9 source is not checked out")
    _require_echidna()
    target = tmp_path / "weth9"
    target.mkdir()
    shutil.copy(source, target / "WETH9.sol")
    report = run_engine_stage(
        str(target), engines=("echidna",), generate_harness=True,
        contract="WETH9", harness_template="generic:token-conservation",
        compatibility=self_test_record(), target_component="WETH9",
        repository="blackheart", workspace=tmp_path / "weth9-stage",
        options={"test_limit": 2000, "seq_len": 20},
    )
    entry = report.entries[0]
    assert entry.invoked, entry.detail
    assert entry.state == "COMPLETED", entry.detail
    assert entry.harness["template"] == "generic:token-conservation"
    assert entry.findings == [], entry.findings


def test_donation_dos_on_the_real_dvdf_vault_and_control(tmp_path: Path) -> None:
    _require_echidna()
    cases = [
        (ROOT / "harnesses/dvdf", "UnstoppableVault", True, tmp_path / "vuln"),
        (_safe_dvdf_tree(tmp_path), "SafeUnstoppableVault", False, tmp_path / "safe"),
    ]
    for source, contract, expect, workspace in cases:
        report = run_engine_stage(
            str(source), engines=("echidna",), generate_harness=True,
            contract=contract, compatibility=self_test_record(),
            target_component=contract, repository="blackheart",
            workspace=workspace,
            options={"test_limit": 5000, "seq_len": 50},
        )
        entry = report.entries[0]
        assert entry.invoked, entry.detail
        assert entry.state == "COMPLETED", entry.detail
        assert entry.harness["template"] == "denial-of-service:donation-breaks-flashloan"
        assert bool(entry.findings) is expect, (contract, entry.findings)
        if expect:
            assert any("echidna_flash_loan_survives_donation" in f["title"]
                       for f in entry.findings), entry.findings


def test_upgradeable_openzeppelin_harness_runs(tmp_path: Path) -> None:
    _require_echidna()
    project = tmp_path / "project"
    shutil.copytree(FIXTURE, project)
    report = run_engine_stage(
        str(project), engines=("echidna",), generate_harness=True,
        contract="VulnerableUpgradeableVault", compatibility=self_test_record(),
        target_component="VulnerableUpgradeableVault", repository="blackheart",
        workspace=tmp_path / "stage",
        options={"test_limit": 5000, "seq_len": 50},
    )
    entry = report.entries[0]
    assert entry.invoked, entry.detail
    assert entry.state == "COMPLETED", entry.detail
    assert entry.harness["template"] == "erc4626:attacker-profit"


def test_oracle_manipulation_pair_discriminates(tmp_path: Path) -> None:
    _require_echidna()
    cases = [
        ("VulnerableLendingMarket", "SafeLendingMarket", "SpotOracle", "TwapOracle", True),
        ("SafeLendingMarket", "VulnerableLendingMarket", "TwapOracle", "SpotOracle", False),
    ]
    for target, control, oracle, control_oracle, expect in cases:
        report = run_engine_stage(
            str(ROOT / "harnesses/adversarial"), engines=("echidna",),
            generate_harness=True, contract=target,
            harness_template="lending:oracle-manipulation",
            control=control, oracle=oracle, control_oracle=control_oracle,
            compatibility=self_test_record(), target_component=target,
            repository="blackheart", workspace=tmp_path / target,
            options={"test_limit": 5000, "seq_len": 50},
        )
        entry = report.entries[0]
        assert entry.invoked, entry.detail
        assert entry.state == "COMPLETED", entry.detail
        assert entry.harness["template"] == "lending:oracle-manipulation"
        assert bool(entry.findings) is expect, (target, entry.findings)
        if expect:
            assert any("echidna_no_borrow_beyond_true_ltv" in f["title"]
                       for f in entry.findings), entry.findings


def test_aave_wrapper_deploys_behind_a_proxy(tmp_path: Path) -> None:
    _require_echidna()
    vendor = ROOT / "harnesses/twyne-aave-wrapper/vendor"
    if not (vendor / "src" / "AaveV3ATokenWrapper.sol").is_file():
        pytest.skip("the Aave wrapper vendor tree is not checked out")
    report = run_engine_stage(
        str(vendor), engines=("echidna",), generate_harness=True,
        contract="AaveV3ATokenWrapper",
        harness_template="aave:stata-wrapper",
        compatibility=self_test_record(),
        target_component="AaveV3ATokenWrapper", repository="blackheart",
        workspace=tmp_path / "aave",
        options={"test_limit": 2000, "seq_len": 30},
    )
    entry = report.entries[0]
    assert entry.invoked, entry.detail
    assert entry.state == "COMPLETED", entry.detail
    assert entry.harness["template"] == "aave:stata-wrapper"
    assert len(entry.findings) == 1, entry.findings
    assert "echidna_no_attacker_profit" in entry.findings[0]["title"]


def test_aave_wrapper_control_rejects_the_skim(tmp_path: Path) -> None:
    """The patched ``skim`` (onlyOwner) must be clean under the same harness."""
    _require_echidna()
    vendor = ROOT / "harnesses/twyne-aave-wrapper/vendor"
    if not (vendor / "src" / "AaveV3ATokenWrapper.sol").is_file():
        pytest.skip("the Aave wrapper vendor tree is not checked out")
    control = tmp_path / "control"
    shutil.copytree(
        vendor, control,
        ignore=shutil.ignore_patterns(".git", "out", "cache"))
    source = (control / "src/AaveV3ATokenWrapper.sol").read_text()
    patched = source.replace(
        "function skim(address receiver) external {",
        "function skim(address receiver) external onlyOwner {")
    assert patched != source, "the skim signature changed; update the control"
    (control / "src/AaveV3ATokenWrapper.sol").write_text(patched)
    report = run_engine_stage(
        str(control), engines=("echidna",), generate_harness=True,
        contract="AaveV3ATokenWrapper", harness_template="aave:stata-wrapper",
        compatibility=self_test_record(),
        target_component="AaveV3ATokenWrapper", repository="blackheart",
        workspace=tmp_path / "control-stage",
        options={"test_limit": 5000, "seq_len": 30},
    )
    entry = report.entries[0]
    assert entry.invoked, entry.detail
    assert entry.state == "COMPLETED", entry.detail
    assert entry.findings == [], entry.findings
