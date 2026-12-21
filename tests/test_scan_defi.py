"""The DeFi source rules: each fires on its vulnerable twin, not on the guard."""

from __future__ import annotations

import pytest

from blackheart.objectives import _OBJECTIVE_CATALOG
from blackheart.scan.defi_packs import SOLIDITY_RULES
from blackheart.scan.engine import scan_text

CASES: tuple[tuple[str, str, str], ...] = (
    ("sol-div-before-mul",
     "uint256 fee = amount / 10000 * rate;",
     "uint256 fee = Math.mulDiv(amount, rate, 10000);"),
    ("sol-hardcoded-decimals",
     "uint256 scaled = amount * 1e18;",
     "uint256 scaled = amount * 10 ** token.decimals();"),
    ("sol-sstore-literal-slot",
     "assembly { sstore(0, value) }",
     "assembly { sstore(implementation.slot, value) }"),
    ("sol-governance-live-balance",
     "function castVote(uint256 id, bool support) external {\n"
     "    uint256 weight = token.balanceOf(msg.sender);\n}",
     "function castVote(uint256 id, bool support) external {\n"
     "    uint256 weight = token.getPastVotes(msg.sender, snapshots[id]);\n}"),
    ("sol-liquidation-no-health-check",
     "function liquidate(address user) external {\n"
     "    collateral[user].safeTransfer(msg.sender, 1 ether);\n}",
     "function liquidate(address user) external {\n"
     '    require(isLiquidatable(user), "healthy");\n'
     "    collateral[user].safeTransfer(msg.sender, 1 ether);\n}"),
    ("sol-slippage-zero-min",
     "router.swapExactTokensForTokens(amount, 0, path, to, deadline);",
     "router.swapExactTokensForTokens(amount, minOut, path, to, deadline);"),
    ("sol-totalassets-donation",
     "function totalAssets() public view returns (uint256) {\n"
     "    return asset.balanceOf(address(this));\n}",
     "function totalAssets() public view returns (uint256) {\n"
     "    return _totalAssets;\n}"),
    ("sol-ecrecover-no-domain",
     "address signer = ecrecover(hash, v, r, s);",
     "address signer = ecrecover(keccak256(abi.encode(DOMAIN_SEPARATOR, hash)), v, r, s);"),
    ("sol-ecrecover-zero-address",
     "address signer = ecrecover(hash, v, r, s);",
     "address signer = ecrecover(hash, v, r, s); require(signer != address(0));"),
    ("sol-unchecked-transfer",
     "token.transfer(to, amount);",
     "require(token.transfer(to, amount));"),
    ("sol-unbounded-loop",
     "for (uint i = 0; i < users.length; i++) {",
     "for (uint i = 0; i < users.length && i < MAX_BATCH; i++) {"),
    ("sol-encodepacked-collision",
     "bytes32 h = keccak256(abi.encodePacked(a, b));",
     "bytes32 h = keccak256(abi.encode(a, b));"),
    ("sol-inline-assembly",
     "assembly { let x := sload(0) }",
     'assembly ("memory-safe") { let x := sload(0) }'),
    ("sol-permit-no-deadline",
     "function permit(address owner, uint256 value, uint8 v, bytes32 r, bytes32 s) external {",
     "function permit(address owner, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {"),
    ("sol-arbitrary-call-target",
     "target.call(data);",
     'require(allowlist[target], "not allowed");\n    target.call(data);'),
    ("sol-default-visibility",
     "function settle() {",
     "function settle() internal {"),
    ("sol-narrowing-cast-limit",
     "require(uint128(amount) <= cap);",
     "require(amount <= type(uint128).max);\n    require(uint128(amount) <= cap);"),
)


@pytest.mark.parametrize("rule,vulnerable,guarded", CASES)
def test_the_rule_fires_on_the_vulnerable_twin_and_not_the_guard(rule, vulnerable, guarded):
    fired = {flag.rule for flag in scan_text(vulnerable, "Fixture.sol", "Solidity")}
    assert rule in fired, f"{rule} did not fire on {vulnerable!r}"
    clean = {flag.rule for flag in scan_text(guarded, "Fixture.sol", "Solidity")}
    assert rule not in clean, f"{rule} fired on the guarded twin {guarded!r}"


def test_every_rule_is_covered_by_a_case_and_maps_to_a_category():
    covered = {rule for rule, *_ in CASES}
    assert {rule.name for rule in SOLIDITY_RULES} == covered
    for rule in SOLIDITY_RULES:
        assert rule.category in _OBJECTIVE_CATALOG, rule.name
        assert rule.languages == ("Solidity",), rule.name


def test_every_objective_category_has_a_source_rule_except_the_mcp_boundary():
    """A class no scanner can name is invisible until a hand-written model covers it."""
    from blackheart.scan.packs import RULES

    named = {rule.category for rules in RULES.values() for rule in rules}
    missing = set(_OBJECTIVE_CATALOG) - named
    assert missing == {"mcp-consent-bypass", "mcp-cross-tenant-disclosure",
                       "mcp-scope-overreach"}


def test_a_propagated_transfer_result_is_not_an_unchecked_transfer():
    """`return token.transfer(...)` hands the bool to the caller, so nothing is ignored."""
    source = "function transfer(address to, uint256 a) public returns (bool) {\n" \
             "    return super.transfer(to, a);\n}"
    fired = {flag.rule for flag in scan_text(source, "Token.sol", "Solidity")}
    assert "sol-unchecked-transfer" not in fired
