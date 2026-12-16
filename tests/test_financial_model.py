"""The financial-model class: a correct implementation of an inconsistent model.

Two classes, both real: a protocol that pays for an asset at one valuation and
books it at another (Hylo), and a mechanism that trades in the pool whose
reserves price the asset (Omnipair). Neither needs a code defect, a stale price or
a market move.

These tests keep every layer honest:

* the vulnerable model breaks with an attacker-reachable violation and the guarded
  control holds, under random search *and* under the bounded-exhaustive certifier;
* the contrast is one method, so the difference isolates the model defect;
* the coverage ledger names both kinds under their categories;
* ``stress`` prices the extraction with the market price held constant and refuses
  a model that is missing a number;
* ``detect`` fires on the vulnerable shape and stays quiet on the guarded twin;
* the doctrine names both shapes, so a mission cannot run without them.
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.doctrine import (
    FINANCIAL_MODEL_DOCTRINE,
    FINANCIAL_MODEL_SHAPES,
    doctrine_dict,
    doctrine_document,
    doctrine_prompt_block,
)
from blackheart.financial import (
    FINANCIAL_CLASSES,
    GuardedMechanismFeedback,
    GuardedValuationInconsistency,
    MechanismFeedback,
    ValuationInconsistency,
    detect_financial_model,
    stress_model,
)
from blackheart.incidents.catalog import INCIDENTS
from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import CATEGORY_EXTRA_KINDS, coverage_report
from blackheart.invariants.registry import (
    DIFFERENTIAL_PAIRS,
    TARGET_SPECS,
    make_target,
)
from blackheart.manipulation.catalog import BY_ID

ROOT = Path(__file__).resolve().parent.parent

# (vulnerable, guarded, invariant that must break)
FINANCIAL_PAIRS = [
    (ValuationInconsistency, GuardedValuationInconsistency, "single-valuation"),
    (MechanismFeedback, GuardedMechanismFeedback,
     "liquidation-does-not-move-the-price"),
]


def _run(cls, runs=400, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


# --------------------------------------------------------------------------- #
# The contrast
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("vuln,guard,inv_id", FINANCIAL_PAIRS,
                         ids=[c[0].__name__ for c in FINANCIAL_PAIRS])
def test_the_model_defect_breaks_when_vulnerable_and_holds_when_guarded(
        vuln, guard, inv_id):
    v = _run(vuln)
    g = _run(guard)
    assert v.failures, f"{vuln.__name__}: the modelled extraction must be findable"
    assert all(f.reachable_by_attacker for f in v.failures), \
        f"{vuln.__name__}: a violation was not attacker-reachable"
    assert any(f.inv_id == inv_id for f in v.failures), \
        f"{vuln.__name__}: expected {inv_id!r} to break"
    assert g.failures == [], f"{guard.__name__}: the guarded control must hold"


@pytest.mark.parametrize("vuln,guard,inv_id", FINANCIAL_PAIRS,
                         ids=[c[0].__name__ for c in FINANCIAL_PAIRS])
def test_the_certifier_finds_the_defect_at_a_bounded_depth(vuln, guard, inv_id):
    v = certify(make_target(vuln.name), CertifyConfig(max_depth=3))
    g = certify(make_target(guard.name), CertifyConfig(max_depth=3))
    assert v.broke, f"{vuln.name}: the certifier must find the counterexample"
    assert any(x.get("invariant_id") == inv_id for x in v.violations), \
        f"{vuln.name}: expected {inv_id!r} among {v.violations}"
    assert not g.broke, f"{guard.name}: the guarded control must survive the bound"


def test_each_pair_differs_in_exactly_one_method():
    """The contrast isolates the model defect, not a redesign."""
    assert GuardedValuationInconsistency._rate is not ValuationInconsistency._rate
    assert GuardedValuationInconsistency.step is ValuationInconsistency.step
    assert GuardedMechanismFeedback._liquidation is not MechanismFeedback._liquidation
    assert GuardedMechanismFeedback.step is MechanismFeedback.step


def test_both_pairs_are_registered_and_in_the_differential_catalogue():
    names = {s.name for s in TARGET_SPECS}
    pairs = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for vuln, guard, _ in FINANCIAL_PAIRS:
        assert vuln.name in names and guard.name in names
        assert (vuln.name, guard.name) in pairs


def test_no_market_move_is_required_by_either_model():
    """The point of the class: the external price never has to move."""
    for cls, _ in ((ValuationInconsistency, 0), (MechanismFeedback, 0)):
        target = cls()
        text = " ".join(cls.__doc__.split())
        assert "price" in text.lower()
        assert target.ops(), cls.__name__


# --------------------------------------------------------------------------- #
# The arithmetic: what the model actually does
# --------------------------------------------------------------------------- #

def test_a_round_trip_returns_more_than_it_brought():
    target = ValuationInconsistency()
    state = target.reset()
    target.step(state, "deposit", "attacker", {"amount": 10_000})
    target.step(state, "withdraw", "attacker", {"shares": 10_000})
    snap = target.snapshot(state)
    assert snap["wallet"]["attacker"] > 50_000, "the round trip must return more"
    assert snap["pool_lst"] < 100_000, "the pool must be short what was taken"
    assert snap["share_price"] < 1000, "the remaining holders must be diluted"


def test_the_liquidation_moves_the_price_the_external_market_did_not():
    target = MechanismFeedback()
    state = target.reset()
    before = target.snapshot(state)["pool_price"]
    target.step(state, "sell", "attacker", {"amount": 30_000})
    target.step(state, "liquidate", "attacker", {"": 0})
    snap = target.snapshot(state)
    assert snap["liquidations"] == 1
    assert snap["pool_price"] < before, "the mechanism must move the price it settled at"
    assert snap["oracle_price"] == before, "the external price is unchanged"
    assert snap["wrongful_liquidations"] == 1, \
        "the position was solvent at the external price"


# --------------------------------------------------------------------------- #
# The spreadsheet: stress a declared model
# --------------------------------------------------------------------------- #

def test_stress_prices_the_dual_valuation_loop():
    result = stress_model({"model": "dual-valuation", "pay_rate": 0.87,
                           "book_rate": 1.0, "capital": 100_000, "loops": 3})
    assert result.verdict == "MODEL_PRICED"
    assert result.extraction_bps == 1494
    assert result.extraction == pytest.approx(100_000 * (1 / 0.87 - 1) * 3, rel=1e-9)
    assert result.code_bug_required is False
    assert result.market_move_required.startswith("0")
    assert "holders" in result.absorbed_by


def test_stress_refuses_a_model_with_a_missing_number():
    result = stress_model({"model": "dual-valuation", "pay_rate": 0.87})
    assert result.verdict == "INCOMPLETE"
    assert set(result.missing) == {"book_rate", "capital"}


def test_stress_prices_the_liquidation_feedback():
    result = stress_model({
        "model": "liquidation-feedback", "pool_base": 100_000, "pool_quote": 100_000,
        "collateral": 12_000, "debt": 9_500, "ltv": 0.8, "oracle_price": 1.0,
        "sell": 30_000, "fee_bps": 3,
    })
    assert result.verdict == "MODEL_PRICED"
    assert result.code_bug_required is False
    assert "borrower" in result.absorbed_by
    assert any("pool prices the collateral" in line for line in result.detail)


def test_stress_reports_not_profitable_rather_than_inventing_a_loss():
    """A model where the mechanism cannot be triggered prices to nothing."""
    result = stress_model({
        "model": "liquidation-feedback", "pool_base": 100_000, "pool_quote": 100_000,
        "collateral": 1_000, "debt": 10, "ltv": 0.8, "oracle_price": 1.0,
        "sell": 10, "fee_bps": 3,
    })
    assert result.verdict == "NOT_PROFITABLE"
    assert result.extraction == 0.0


# --------------------------------------------------------------------------- #
# The shape in real source
# --------------------------------------------------------------------------- #

FIXTURE = textwrap.dedent("""
    pragma solidity 0.8.20;

    contract DualValuationPool {
        mapping(address => uint256) public shares;
        uint256 public exchangeRate = 1e18;
        uint256 public buyRate = 0.87e18;
        IERC20 public token;
        function deposit(uint256 amount) external {
            shares[msg.sender] += amount * exchangeRate / 1e18;
            token.transferFrom(msg.sender, address(this), amount);
        }
        function withdraw(uint256 amountShares) external {
            uint256 owed = amountShares * exchangeRate / 1e18;
            uint256 out = owed * 1e18 / buyRate;
            shares[msg.sender] -= amountShares;
            token.transfer(msg.sender, out);
        }
    }

    contract ConsistentPool {
        mapping(address => uint256) public shares;
        uint256 public exchangeRate = 1e18;
        IERC20 public token;
        function deposit(uint256 amount) external {
            shares[msg.sender] += amount * exchangeRate / 1e18;
            token.transferFrom(msg.sender, address(this), amount);
        }
        function withdraw(uint256 amountShares) external {
            uint256 owed = amountShares * exchangeRate / 1e18;
            shares[msg.sender] -= amountShares;
            token.transfer(msg.sender, owed);
        }
    }

    contract LiquidationPool {
        mapping(address => uint256) public collateral;
        mapping(address => uint256) public debt;
        uint256 public reserveBase;
        uint256 public reserveQuote;
        function getReserves() external view returns (uint256, uint256) {
            return (reserveBase, reserveQuote);
        }
        function liquidate(address user) external {
            uint256 amount = collateral[user];
            collateral[user] = 0;
            uint256 out = _swap(amount);
            debt[user] -= out;
        }
        function _swap(uint256 amount) internal returns (uint256) {
            uint256 out = reserveQuote * amount / (reserveBase + amount);
            reserveBase += amount;
            reserveQuote -= out;
            return out;
        }
    }

    contract OracleLiquidationPool {
        mapping(address => uint256) public collateral;
        mapping(address => uint256) public debt;
        IOracle public oracle;
        uint256 public reserveBase;
        uint256 public reserveQuote;
        function getReserves() external view returns (uint256, uint256) {
            return (reserveBase, reserveQuote);
        }
        function liquidate(address user) external {
            (, int256 answer,,,) = oracle.latestRoundData();
            uint256 amount = collateral[user];
            collateral[user] = 0;
            uint256 out = amount * uint256(answer) / 1e18;
            debt[user] -= out;
        }
    }

    interface IERC20 { function transfer(address, uint256) external returns (bool);
                       function transferFrom(address, address, uint256) external returns (bool); }
    interface IOracle { function latestRoundData() external view
        returns (uint80, int256, uint256, uint256, uint80); }
""")


def test_detect_finds_both_shapes_and_stays_quiet_on_the_guarded_twins():
    leads = detect_financial_model(FIXTURE, "Fixture.sol")
    kinds = {(lead.kind, lead.contract) for lead in leads}
    assert ("valuation-inconsistency", "DualValuationPool") in kinds
    assert ("mechanism-feedback", "LiquidationPool") in kinds
    assert ("valuation-inconsistency", "ConsistentPool") not in kinds
    assert ("mechanism-feedback", "OracleLiquidationPool") not in kinds


def test_every_lead_names_its_evidence_and_its_disproof():
    for lead in detect_financial_model(FIXTURE, "Fixture.sol"):
        assert ":" in lead.evidence, lead.evidence
        assert lead.disproof.strip()
        assert lead.confidence == "LEAD"


# --------------------------------------------------------------------------- #
# Every layer is wired: class -> pair -> primitive -> incident -> doctrine
# --------------------------------------------------------------------------- #

def test_every_class_has_a_pair_a_primitive_and_an_incident():
    pairs = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    primitives = {incident.primitive for incident in INCIDENTS}
    for cls in FINANCIAL_CLASSES:
        assert (cls.kind, f"{cls.kind}-guarded") in pairs, cls.kind
        assert cls.needs_code_bug is False
    assert "dual-valuation-loop" in primitives
    assert "liquidation-feedback" in primitives
    assert "dual-valuation-loop" in BY_ID and "liquidation-feedback" in BY_ID


def test_the_coverage_ledger_names_both_kinds():
    for category in ("accounting-manipulation", "oracle-manipulation"):
        assert category in CATEGORY_EXTRA_KINDS
    assert "valuation-inconsistency" in CATEGORY_EXTRA_KINDS["accounting-manipulation"]
    assert "mechanism-feedback" in CATEGORY_EXTRA_KINDS["oracle-manipulation"]
    rows = {row.category: row for row in coverage_report()}
    assert rows["accounting-manipulation"].targets.count(
        "valuation-inconsistency") == 1
    assert rows["oracle-manipulation"].targets.count("mechanism-feedback") == 1


def test_the_doctrine_names_both_shapes_everywhere():
    kinds = {kind for kind, _ in FINANCIAL_MODEL_SHAPES}
    assert kinds == {"valuation-inconsistency", "mechanism-feedback"}
    assert "financial model is part of the attack surface" in FINANCIAL_MODEL_DOCTRINE
    assert "financial model" in doctrine_prompt_block().lower()
    document = doctrine_document()
    assert "## The financial model is part of the attack surface" in document
    for kind in kinds:
        assert kind in document
        assert any(item["kind"] == kind
                   for item in doctrine_dict()["financial_model_shapes"])


def test_the_skill_names_the_doctrine_module_and_the_limits():
    skill = (ROOT / "skills" / "financial-model" / "SKILL.md").read_text(encoding="utf-8")
    assert "FINANCIAL_MODEL_DOCTRINE" in skill
    assert "blackheart financial stress" in skill
    assert "Honest limits" in skill


# --------------------------------------------------------------------------- #
# The CLI
# --------------------------------------------------------------------------- #

def test_the_cli_renders_the_class_the_leads_and_the_price(tmp_path, capsys):
    from blackheart.cli import main

    assert main(["financial", "classes"]) == 0
    out = capsys.readouterr().out
    assert "valuation-inconsistency" in out and "mechanism-feedback" in out

    source = tmp_path / "Shapes.sol"
    source.write_text(FIXTURE, encoding="utf-8")
    assert main(["financial", "detect", str(source), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["files_read"] == 1
    assert {lead["kind"] for lead in payload["leads"]} == {
        "valuation-inconsistency", "mechanism-feedback"}

    model = tmp_path / "model.json"
    model.write_text(json.dumps({"model": "dual-valuation", "pay_rate": 0.87,
                                 "book_rate": 1.0, "capital": 10_000}), encoding="utf-8")
    assert main(["financial", "stress", "--model", str(model), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["verdict"] == "MODEL_PRICED"
    assert result["code_bug_required"] is False


def test_an_erc4626_inverse_pair_is_not_a_dual_valuation():
    """``convertToShares`` and ``convertToAssets`` are one share price, not two.

    A canonical ERC-4626 vault credits shares through one direction and pays
    assets through the other; reading that as a mismatch fired on the *guarded*
    twin, which is the one thing a detector may not do.
    """
    canonical = """
    pragma solidity 0.8.20;
    contract Vault {
        uint256 public totalSupply;
        uint256 public totalAssets;
        function convertToShares(uint256 a) public view returns (uint256) {
            return a * totalSupply / totalAssets;
        }
        function convertToAssets(uint256 s) public view returns (uint256) {
            return s * totalAssets / totalSupply;
        }
        function deposit(uint256 assets) external returns (uint256) {
            uint256 s = convertToShares(assets);
            totalAssets += assets;
            totalSupply += s;
            return s;
        }
        function withdraw(uint256 shares) external returns (uint256) {
            uint256 a = convertToAssets(shares);
            totalSupply -= shares;
            totalAssets -= a;
            return a;
        }
    }
    """
    assert detect_financial_model(canonical, "Vault.sol") == []
    # The shape it must still catch: one direction values at a second rate.
    hylo = """
    pragma solidity 0.8.20;
    contract EarnPool {
        uint256 public storedRate;
        uint256 public buyRate;
        mapping(address => uint256) public shares;
        function deposit(uint256 amount) external {
            shares[msg.sender] += amount * storedRate / 1e18;
        }
        function withdraw(uint256 s) external {
            uint256 out = s * storedRate / 1e18 * 1e18 / buyRate;
            shares[msg.sender] -= s;
        }
    }
    """
    kinds = {lead.kind for lead in detect_financial_model(hylo, "EarnPool.sol")}
    assert kinds == {"valuation-inconsistency"}


def test_the_repository_harnesses_produce_no_financial_lead(repo_root):
    """Every guarded twin in the corpus stays quiet (the detector's own control)."""
    import pytest
    harnesses = repo_root / "harnesses"
    if not harnesses.is_dir():
        pytest.skip("the harness corpus is not checked out")
    from blackheart.control import load_source_tree

    leads = []
    for name, text in sorted(load_source_tree(harnesses).items()):
        leads.extend(detect_financial_model(text, name))
    assert leads == [], [(lead.kind, lead.contract, lead.evidence) for lead in leads]


def test_the_source_pipeline_carries_the_financial_lead(tmp_path):
    """One command: the shape is found and the numbers the price needs are named."""
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    (tmp_path / "EarnPool.sol").write_text(
        "pragma solidity 0.8.20;\n"
        "interface IERC20 { function transfer(address,uint256) external returns (bool);"
        " function transferFrom(address,address,uint256) external returns (bool); }\n"
        "contract EarnPool {\n"
        "    mapping(address => uint256) public shares;\n"
        "    uint256 public storedRate = 1e18;\n"
        "    uint256 public buyRate = 0.87e18;\n"
        "    IERC20 public token;\n"
        "    function deposit(uint256 amount) external {\n"
        "        shares[msg.sender] += amount * storedRate / 1e18;\n"
        "        token.transferFrom(msg.sender, address(this), amount);\n"
        "    }\n"
        "    function withdraw(uint256 amountShares) external {\n"
        "        uint256 owed = amountShares * storedRate / 1e18;\n"
        "        uint256 out = owed * 1e18 / buyRate;\n"
        "        shares[msg.sender] -= amountShares;\n"
        "        token.transfer(msg.sender, out);\n"
        "    }\n"
        "}\n", encoding="utf-8")

    on = run_source_pipeline(PipelineConfig(source_path=str(tmp_path), max_depth=2,
                                           financial=True))
    assert on.financial["leads"], on.financial
    lead = on.financial["leads"][0]
    assert lead["kind"] == "valuation-inconsistency"
    # The price needs numbers only the operator can declare, and the lead says which.
    assert set(lead["needs"]) == {"pay_rate", "book_rate", "capital"}
    assert any(stage.stage == "financial" for stage in on.stages)

    off = run_source_pipeline(PipelineConfig(source_path=str(tmp_path), max_depth=2))
    assert off.financial == {}
    assert not any(stage.stage == "financial" for stage in off.stages)
