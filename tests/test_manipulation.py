"""Acceptance bar for the manipulation-ideation engine.

The engine is a lead source: a primitive matches only on a distinctive signal
(plus its context), a generic word never carries a match, chains only use
primitives that already matched, and a plan never claims a finding.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from blackheart.ingest.solidity import scan_source
from blackheart.manipulation import (
    BY_ID,
    CATALOG,
    build_plan,
    compose_chains,
    match_contract,
    validate_catalog,
)
from blackheart.mindset import ATTACKER_QUESTION, LEVERS, OUTCOMES

ROOT = Path(__file__).resolve().parent.parent


def _contract(src: str):
    return scan_source(src, "<test>")[0]


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "blackheart", *args],
                          capture_output=True, text=True, cwd=ROOT)


def test_catalog_is_sound():
    assert validate_catalog() == []
    assert len(CATALOG) >= 25
    assert len({p.id for p in CATALOG}) == len(CATALOG)


def test_every_primitive_answers_the_question():
    for primitive in CATALOG:
        assert primitive.outcome in OUTCOMES, primitive.id
        assert primitive.levers, primitive.id
        assert set(primitive.levers) <= set(LEVERS), primitive.id
        assert primitive.probe.strip(), primitive.id
        assert primitive.limitations.strip(), primitive.id


def test_catalog_covers_the_key_mechanisms():
    for pid in ("double-claim", "reentrancy", "signature-replay",
                "oracle-manipulation", "flash-loan", "storage-collision",
                "access-confusion", "donation-inflation"):
        assert pid in BY_ID, pid


def test_match_erc4626_inflation():
    contract = _contract("""
pragma solidity 0.8.20;
contract Vault {
    uint256 public totalAssets;
    uint256 public totalSupply;
    mapping(address => uint256) public shares;
    function deposit(uint256 a) external { totalAssets += a; totalSupply += a; shares[msg.sender] += a; }
    function previewDeposit(uint256 a) external view returns (uint256) { return a; }
    function convertToShares(uint256 a) external view returns (uint256) { return a; }
}
""")
    report = match_contract(contract)
    leads = {c.primitive.id for c in report.leads}
    assert "donation-inflation" in leads


def test_match_reentrancy_needs_a_value_path():
    with_call = _contract("""
contract A {
    mapping(address => uint256) public bal;
    function withdraw() external {
        (bool ok,) = msg.sender.call{value: bal[msg.sender]}("");
        require(ok);
        bal[msg.sender] = 0;
    }
}
""")
    leads = {c.primitive.id for c in match_contract(with_call).leads}
    assert "reentrancy" in leads

    no_call = _contract("""
contract B {
    mapping(address => uint256) public bal;
    function withdraw() external { bal[msg.sender] = 0; }
}
""")
    leads = {c.primitive.id for c in match_contract(no_call).leads}
    assert "reentrancy" not in leads


def test_match_signature_replay():
    contract = _contract("""
contract T {
    mapping(address => uint256) public nonces;
    function permit(address owner, uint256 value, uint8 v, bytes32 r, bytes32 s) external {
        address signer = ecrecover(keccak256("x"), v, r, s);
        require(signer == owner);
    }
}
""")
    leads = {c.primitive.id for c in match_contract(contract).leads}
    assert "signature-replay" in leads


def test_safe_erc20_defeats_fake_token_return():
    contract = _contract("""
contract S {
    address token;
    function pay(address to, uint256 amt) external {
        SafeERC20.safeTransfer(token, to, amt);
    }
}
""")
    ids = {c.primitive.id for c in match_contract(contract).candidates}
    assert "fake-token-return" not in ids


def test_generic_word_is_not_a_lead():
    contract = _contract("""
contract Quiet {
    uint256 x;
    function foo() external { x = 1; }
}
""")
    report = match_contract(contract)
    assert report.leads == ()


def test_chains_compose_flashloan_oracle():
    contract = _contract("""
contract M {
    function flashLoan(uint256 amount) external { }
    function getReserves() external view returns (uint256, uint256) { return (1, 1); }
    function borrow(uint256 amount) external { }
}
""")
    report = match_contract(contract)
    chains = compose_chains(report)
    assert chains
    assert any("flash-loan" in c.steps and "oracle-manipulation" in c.steps
               for c in chains)
    assert all(len(c.steps) >= 2 for c in chains)


def test_plan_is_leads_never_findings():
    contract = _contract("""
contract V {
    uint256 public totalAssets;
    uint256 public totalSupply;
    mapping(address => uint256) public shares;
    function deposit(uint256 a) external { totalAssets += a; totalSupply += a; shares[msg.sender] += a; }
    function convertToShares(uint256 a) external view returns (uint256) { return a; }
}
""")
    report = match_contract(contract)
    plan = build_plan(report, compose_chains(report))
    assert plan.question == ATTACKER_QUESTION
    assert "Leads only" in plan.honesty
    assert plan.leads
    assert all(lead["status"] == "LEAD" for lead in plan.leads)


def test_cli_catalog_json():
    result = _run("manipulation", "catalog", "--json")
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert len(payload["primitives"]) >= 25
    assert payload["doctrine"]


def test_cli_match_and_plan(tmp_path: Path):
    src = tmp_path / "V.sol"
    src.write_text("""
pragma solidity 0.8.20;
contract V {
    uint256 public totalAssets;
    uint256 public totalSupply;
    mapping(address => uint256) public shares;
    function deposit(uint256 a) external { totalAssets += a; totalSupply += a; shares[msg.sender] += a; }
    function convertToShares(uint256 a) external view returns (uint256) { return a; }
}
""", encoding="utf-8")
    result = _run("manipulation", "match", "--source", str(src), "--json")
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload and payload[0]["target"] == "V"
    assert any(lead["id"] == "donation-inflation" for lead in payload[0]["leads"])

    plan = _run("manipulation", "plan", "--source", str(src), "--json")
    assert plan.returncode == 0, plan.stderr
    plans = json.loads(plan.stdout)
    assert plans[0]["question"] == ATTACKER_QUESTION
    assert plans[0]["honesty"]


def test_cli_no_lead_exits_two(tmp_path: Path):
    src = tmp_path / "Q.sol"
    src.write_text("contract Q { uint256 x; function foo() external { x = 1; } }",
                   encoding="utf-8")
    result = _run("manipulation", "match", "--source", str(src), "--json")
    assert result.returncode == 2
