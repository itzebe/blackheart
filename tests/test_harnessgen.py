"""Auto-generated property harnesses and the engine stage that runs them."""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.control import load_source_tree
from blackheart.engines import stage as stage_mod
from blackheart.engines.contract import (
    EngineState,
    ExecutionMetadata,
    ExecutionResult,
    Health,
)
from blackheart.engines.harnessgen import HarnessError, generate_harness, write_harness
from blackheart.engines.schema import NormalizedFinding
from blackheart.models import utcnow

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "harnesses" / "erc4626"

#: The repo's real vulnerable/guarded pairs the generator can model today.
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


def _files() -> dict[str, str]:
    return load_source_tree(HARNESS)


def test_generates_an_erc4626_harness_from_the_fixture() -> None:
    plan = generate_harness(_files(), "VulnerableVault")
    assert plan.template == "erc4626:attacker-profit"
    assert plan.asset == "MockERC20"
    assert "echidna_no_attacker_profit" in plan.solidity
    assert "echidna_no_zero_share_deposit" in plan.solidity
    assert "action_deposit" in plan.solidity
    assert "action_donate" in plan.solidity
    assert "action_withdraw" in plan.solidity
    assert "VulnerableVaultEchidnaHarness" in plan.solidity
    # The two modelled operations are the only state-changing entries on this
    # fixture; nothing else is silently claimed as covered.
    assert plan.skipped == ()


def test_generated_project_has_the_expected_layout(tmp_path: Path) -> None:
    plan = generate_harness(_files(), "VulnerableVault")
    test = write_harness(plan, tmp_path)
    assert test.is_file()
    assert test.name == "VulnerableVaultEchidnaHarness.t.sol"
    assert (tmp_path / "foundry.toml").is_file()
    assert (tmp_path / "src" / "VulnerableVault.sol").is_file()
    assert (tmp_path / "src" / "MockERC20.sol").is_file()
    # Test sources are not copied into the generated project.
    assert not (tmp_path / "src" / "test").exists()


def test_auto_selection_chooses_a_supported_contract() -> None:
    plan = generate_harness(_files())
    assert plan.contract in {"VulnerableVault", "SafeVault", "MockERC20"}


def test_refuses_a_surface_it_cannot_model() -> None:
    files = {"Empty.sol": "pragma solidity ^0.8.20;\ncontract Empty { function f() external {} }\n"}
    with pytest.raises(HarnessError, match="no contract could be modelled"):
        generate_harness(files)


def test_refuses_an_engine_that_does_not_consume_the_harness() -> None:
    with pytest.raises(HarnessError, match="does not consume"):
        generate_harness(_files(), "VulnerableVault", engine="halmos")


def test_stage_keeps_normalized_findings_as_dicts(monkeypatch, tmp_path: Path) -> None:
    """The stage used to drop every NormalizedFinding object, hiding engine hits."""

    class FakeAdapter:
        def verify_health(self) -> Health:
            return Health(state=EngineState.INSTALLED, version="fake", detail="ok")

        def execute_scan(self, target: str, **kw) -> ExecutionResult:
            return ExecutionResult(metadata=ExecutionMetadata(
                engine="fake", version="fake", argv=[], cwd=str(target),
                started_at=utcnow(), target=str(target),
                state=EngineState.COMPLETED))

        def normalize_findings(self, result: ExecutionResult):
            return [NormalizedFinding(
                source_engine="fake", title="a real hit", description="d",
                component="C").finalize()]

    monkeypatch.setattr(stage_mod, "get_adapter", lambda *a, **k: FakeAdapter())
    report = stage_mod.run_engine_stage(
        str(tmp_path), engines=("fake",), compatibility=object(),
        workspace=tmp_path)
    entry = report.entries[0]
    assert entry.invoked
    assert len(entry.findings) == 1
    assert isinstance(entry.findings[0], dict)
    assert entry.findings[0]["title"] == "a real hit"


@pytest.mark.parametrize("path,vuln,safe,template,prop", PAIRS)
def test_each_real_pair_selects_the_expected_template(
        path: str, vuln: str, safe: str, template: str, prop: str) -> None:
    files = load_source_tree(ROOT / path)
    for contract in (vuln, safe):
        plan = generate_harness(files, contract)
        assert plan.contract == contract
        assert plan.template == template
        assert prop in plan.solidity
        assert "function echidna_" in plan.solidity


def test_generic_token_harness_asserts_owner_when_present() -> None:
    files = load_source_tree(ROOT / "tests/fixtures/token")
    with_owner = generate_harness(files, "VulnerableTokenWithOwner")
    assert "echidna_owner_unchanged" in with_owner.solidity
    assert "token.owner() == initialOwner" in with_owner.solidity
    without_owner = generate_harness(files, "VulnerableToken")
    assert "echidna_owner_unchanged" not in without_owner.solidity


def test_generic_token_accepts_public_state_var_getters() -> None:
    source = (ROOT / "harnesses/twyne-aave-wrapper/vendor/lib/aave-v3-origin/"
              "src/contracts/dependencies/weth/WETH9.sol")
    if not source.is_file():
        pytest.skip("the vendored WETH9 source is not checked out")
    plan = generate_harness({"WETH9.sol": source.read_text()}, "WETH9")
    assert plan.template == "generic:token-conservation"
    assert "function action_deposit_0() public {" in plan.solidity
    assert "token.deposit.selector));" in plan.solidity


def test_protected_state_harness_uses_an_unprivileged_actor() -> None:
    plan = generate_harness(load_source_tree(ROOT / "harnesses/historical-corpus"),
                            "VulnerableRegistry")
    assert "vm.prank(ATTACKER)" in plan.solidity
    assert "target.setProtectedValue" in plan.solidity
    assert "target.owner() == originalOwner" in plan.solidity


def test_reentrancy_harness_has_payable_actions() -> None:
    plan = generate_harness(load_source_tree(ROOT / "harnesses/historical-corpus"),
                            "VulnerableBank")
    assert "function action_fund() public payable" in plan.solidity
    assert "function action_attack() public payable" in plan.solidity
    assert "attacker.received() <= attackerIn" in plan.solidity


def test_permit_harness_replays_the_same_call() -> None:
    plan = generate_harness(load_source_tree(ROOT / "harnesses/historical-corpus"),
                            "VulnerablePermit")
    assert plan.solidity.count("target.permit(ATTACKER, ATTACKER, amount") == 2
    assert "function echidna_no_permit_replay()" in plan.solidity


@pytest.mark.parametrize("path,vuln,safe,template,prop", PAIRS)
def test_each_real_pair_writes_a_foundry_project(tmp_path: Path, path: str,
                                                 vuln: str, safe: str,
                                                 template: str, prop: str) -> None:
    files = load_source_tree(ROOT / path)
    for contract in (vuln, safe):
        plan = generate_harness(files, contract)
        test = write_harness(plan, tmp_path / contract)
        assert test.is_file()
        assert (tmp_path / contract / "foundry.toml").is_file()
        assert (tmp_path / contract / "src").is_dir()


def test_donation_dos_on_the_real_dvdf_vault() -> None:
    plan = generate_harness(load_source_tree(ROOT / "harnesses/dvdf"),
                            "UnstoppableVault")
    assert plan.template == "denial-of-service:donation-breaks-flashloan"
    assert "echidna_flash_loan_survives_donation" in plan.solidity
    assert "new UnstoppableVault(asset, address(this), address(this))" in plan.solidity
    assert "vault.deposit(1_000e18, address(this))" in plan.solidity


def test_standard_erc4626_receiver_is_passed_to_deposit_and_withdraw() -> None:
    plan = generate_harness(load_source_tree(ROOT / "harnesses/dvdf"),
                            "UnstoppableVault", template="erc4626:attacker-profit")
    assert "vault.deposit(assets, actor)" in plan.solidity
    assert "vault.withdraw(shares, actor)" in plan.solidity


def test_oracle_pair_harness_on_the_adversarial_lending_market() -> None:
    files = load_source_tree(ROOT / "harnesses/adversarial")
    plan = generate_harness(
        files, "VulnerableLendingMarket", control="SafeLendingMarket",
        oracle="SpotOracle", control_oracle="TwapOracle",
        template="lending:oracle-manipulation",
    )
    assert plan.template == "lending:oracle-manipulation"
    for needle in (
        "echidna_no_borrow_beyond_true_ltv",
        "new SpotOracle(1000, 1000)",
        "new TwapOracle(1e18)",
        "new VulnerableLendingMarket(collateral, debt, targetOracle)",
        "new SafeLendingMarket(collateral, debt, controlOracle)",
        "target.debtOf(ATTACKER) <= control.debtOf(ATTACKER)",
        "vm.prank(ATTACKER)",
    ):
        assert needle in plan.solidity


RECALL = [
    ("harnesses/erc4626", "VulnerableVault", {}, "erc4626:attacker-profit"),
    ("harnesses/adversarial", "VulnerableAccess", {},
     "authorization:protected-state"),
    ("harnesses/historical-corpus", "VulnerableRegistry", {},
     "authorization:protected-state"),
    ("harnesses/historical-corpus", "VulnerableBank", {},
     "reentrancy:balance-conservation"),
    ("harnesses/historical-corpus", "VulnerablePermit", {}, "permit:replay"),
    ("harnesses/dvdf", "UnstoppableVault", {},
     "denial-of-service:donation-breaks-flashloan"),
    ("tests/fixtures/upgradeable", "VulnerableUpgradeableVault",
     {"project_root": ROOT / "tests/fixtures/upgradeable"},
     "erc4626:attacker-profit"),
    ("harnesses/adversarial", "VulnerableLendingMarket",
     {"control": "SafeLendingMarket", "oracle": "SpotOracle",
      "control_oracle": "TwapOracle"},
     "lending:oracle-manipulation"),
    ("harnesses/twyne-aave-wrapper/vendor", "AaveV3ATokenWrapper",
     {"project_root": ROOT / "harnesses/twyne-aave-wrapper/vendor"},
     "aave:stata-wrapper"),
    ("tests/fixtures/solvency", "VulnerableBank", {}, "solvency:withdraw-reuse"),
    ("tests/fixtures/governance", "VulnerableGovernor", {},
     "governance:vote-double-count"),
    ("tests/fixtures/ownership", "VulnerableOwnable", {},
     "authorization:owner-unchanged"),
    ("tests/fixtures/token", "VulnerableToken", {},
     "generic:token-conservation"),
    ("tests/fixtures/token", "VulnerableTokenWithOwner", {},
     "generic:token-conservation"),
]


def test_recall_over_every_real_pair() -> None:
    selected = []
    for path, contract, kwargs, template in RECALL:
        files = load_source_tree(ROOT / path)
        if not files:
            continue  # a nested vendor checkout is absent in CI
        plan = generate_harness(files, contract, **kwargs)
        assert plan.template == template, (contract, plan.template)
        selected.append(plan.template)
    assert len(set(selected)) >= 10


def test_aave_wrapper_selects_the_stata_template() -> None:
    vendor = ROOT / "harnesses/twyne-aave-wrapper/vendor"
    files = load_source_tree(vendor)
    if not files:
        pytest.skip("the Aave wrapper vendor tree is not checked out")
    plan = generate_harness(files, "AaveV3ATokenWrapper", project_root=vendor)
    assert plan.template == "aave:stata-wrapper"
    for needle in (
        "ERC1967Proxy",
        "abi.encodeCall",
        "MockPool",
        "getReserveNormalizedIncome",
        "wrapper.redeem",
        "action_donate",
        "action_skim",
        "echidna_no_attacker_profit",
    ):
        assert needle in plan.solidity


def test_owner_unchanged_fixture_exercises_the_fallback() -> None:
    plan = generate_harness(
        load_source_tree(ROOT / "tests/fixtures/ownership"), "VulnerableOwnable")
    assert plan.template == "authorization:owner-unchanged"
    assert "echidna_owner_unchanged" in plan.solidity
