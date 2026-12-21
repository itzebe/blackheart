"""The chain matrix: each chain's own primitive, and the compound with value."""

from __future__ import annotations

from pathlib import Path

from blackheart.chains.matrix import RULES, scan_chains


def _write(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    return path


def test_a_chain_primitive_plus_a_value_flag_in_one_file_is_a_compound(tmp_path):
    _write(tmp_path, "Bank.sol", """
pragma solidity ^0.8.0;
contract Bank {
    function pay(address token, address spender) external {
        require(tx.origin != address(0));
        IERC20(token).approve(spender, type(uint256).max);
    }
}
""")
    report = scan_chains(tmp_path)
    assert "evm" in report.chains_detected
    assert any(lead.rule == "evm-tx-origin-authorization" for lead in report.chain_leads)
    compounds = [c for c in report.compound_leads
                 if c.chain_rule == "evm-tx-origin-authorization"]
    assert compounds, "tx.origin + unlimited approval must be a compound candidate"
    assert compounds[0].business_category == "asset-theft"
    assert report.verdict == "COMPOUND_LEADS"


def test_a_control_present_in_the_file_suppresses_the_primitive(tmp_path):
    _write(tmp_path, "Safe.sol", """
pragma solidity ^0.8.0;
contract Safe {
    address immutable target;
    function f() external onlyOwner { target.delegatecall(""); }
}
""")
    report = scan_chains(tmp_path)
    assert not any(lead.rule == "evm-delegatecall-untrusted"
                   for lead in report.chain_leads)


def test_solana_owner_and_signer_checks_are_required(tmp_path):
    _write(tmp_path, "lib.rs", """
use anchor_lang::prelude::*;
pub fn withdraw(ctx: Context<W>, amount: u64, authority: AccountInfo) -> Result<()> {
    Ok(())
}
""")
    keys = {lead.rule for lead in scan_chains(tmp_path).chain_leads}
    assert "solana-account-owner-unchecked" in keys
    assert "solana-signer-not-required" in keys


def test_stellar_storage_without_require_auth_is_a_chain_lead(tmp_path):
    _write(tmp_path, "lib.rs", """
use soroban_sdk::{contractimpl, Env};
#[contractimpl]
impl Token {
    pub fn set(env: Env, v: u64) { env.storage().instance().set(&"k", &v); }
}
""")
    keys = {lead.rule for lead in scan_chains(tmp_path).chain_leads}
    assert "stellar-missing-require-auth" in keys
    assert "stellar-storage-no-ttl" in keys


def test_an_unattributed_file_is_counted_not_guessed(tmp_path):
    _write(tmp_path, "notes.sol", "this is not solidity at all\n")
    report = scan_chains(tmp_path)
    assert report.files_seen == 1
    assert report.files_unattributed == 1
    assert report.chains_detected == []
    assert report.verdict == "NO_LEADS_IN_SCOPE"


def test_every_rule_names_a_chain_the_matrix_knows():
    from blackheart.chains.matrix import _CHAIN_SIGNALS

    for rule in RULES:
        assert rule.chain in _CHAIN_SIGNALS, rule.key
        assert rule.category in {
            "privilege-escalation", "signature-bypass", "auth-bypass",
            "cross-contract", "state-inconsistency", "denial-of-service",
        }


def test_a_vendored_dependency_tree_is_never_the_matrix_s_lead(tmp_path):
    """Foundry's `dependencies/` is vendored: OZ and forge-std are not the protocol."""
    _write(tmp_path, "dependencies/@openzeppelin-contracts-5.4.0/utils/Address.sol", """
pragma solidity ^0.8.0;
library Address {
    function functionDelegateCall(address t, bytes memory d) internal returns (bytes memory) {
        (bool ok, bytes memory r) = t.delegatecall(d);
        require(ok);
        return r;
    }
}
""")
    _write(tmp_path, "dependencies/forge-std-1.16.0/src/Vm.sol", """
pragma solidity ^0.8.0;
interface Vm { function startPrank(address msgSender) external; }
// tx.origin is read by a cheat helper
""")
    _write(tmp_path, "src/Market.sol", """
pragma solidity ^0.8.0;
contract Market {
    mapping(address => uint256) public balanceOf;
    function buy() external payable { balanceOf[msg.sender] += msg.value; }
}
""")
    report = scan_chains(tmp_path)
    assert report.chain_leads == [], report.chain_leads
    assert report.files_seen == 1, "a vendored dependency must not be read as the tree"
