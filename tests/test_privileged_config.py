"""A configuration scalar a guarded setter owns is a trust root.

``setFee`` behind ``onlyOwner`` beside an unguarded ``setFeeUnsafe`` is the
ordinary access-control omission, and no invariant covered it unless the slot
happened to be named like an owner. The model derives
``authorization:<slot>`` when every writer *sets* the slot and one of them is
gated, breaks it on the vulnerable twin, and leaves the guarded twin holding.

The negatives are load-bearing: a per-actor ledger (a mapping, moved by
``+=``) and a counter (a scalar moved by ``+=``) are accounting, and an
unguarded ``claim`` that updates them is not an authority question.
"""
from __future__ import annotations

from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

HERE = Path(__file__).parent / "fixtures" / "privileged_config"


def _model(name, source=None):
    if source is None:
        path = HERE / f"{name}.sol"
        source, name_hint = path.read_text(), str(path)
    else:
        name_hint = f"{name}.sol"
    contract = next(c for c in scan_source(source, name_hint) if c.kind == "contract")
    return synthesize(contract)


def _certify(target):
    return certify(target, CertifyConfig(max_depth=3, max_sequences=5000))


def test_the_invariant_is_derived_for_a_gated_config_scalar():
    _, report = _model("VulnerableConfig")
    assert "authorization:feeBps" in report.invariants
    _, guarded = _model("GuardedConfig")
    assert "authorization:feeBps" in guarded.invariants


def test_an_unguarded_sibling_breaks_it():
    target, _ = _model("VulnerableConfig")
    result = _certify(target)
    broken = {v["invariant_id"] for v in result.violations}
    assert "authorization:feeBps" in broken
    witness = next(v for v in result.violations
                   if v["invariant_id"] == "authorization:feeBps")
    assert [step["action"] for step in witness["minimal_sequence"]] == ["setFeeUnsafe"]
    assert witness["reachable_by_attacker"] is True


def test_the_guarded_twin_holds():
    target, _ = _model("GuardedConfig")
    result = _certify(target)
    assert [v for v in result.violations
            if v["invariant_id"] == "authorization:feeBps"] == []


def test_a_counter_is_not_a_configuration():
    # ``owed`` is moved by ``+=`` in both a guarded sync and an unguarded claim.
    source = """
pragma solidity ^0.8.19;
contract Counter {
    address public owner;
    uint256 public owed;
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    constructor() { owner = msg.sender; }
    function sync(uint256 a) external onlyOwner { owed += a; }
    function claim(uint256 a) external { owed += a; }
}
"""
    target, report = _model("Counter", source)
    assert "authorization:owed" not in report.invariants
    assert [v for v in _certify(target).violations if v["invariant_id"] == "authorization:owed"] == []


def test_a_public_config_with_no_gated_writer_is_not_a_trust_root():
    # Nobody claims the slot is privileged, so the model makes no claim either.
    source = """
pragma solidity ^0.8.19;
contract Open {
    uint256 public feeBps;
    function setFee(uint256 v) external { feeBps = v; }
}
"""
    _, report = _model("Open", source)
    assert "authorization:feeBps" not in report.invariants


def test_a_deployment_time_initialiser_neither_justifies_nor_breaks_it():
    source = """
pragma solidity ^0.8.19;
contract Initialised {
    address public owner;
    uint256 public feeBps;
    bool private _initialised;
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    modifier initializer() { require(!_initialised, "init"); _initialised = true; _; }
    constructor() { owner = msg.sender; }
    function initialize(uint256 v) external initializer { feeBps = v; }
    function setFee(uint256 v) external onlyOwner { feeBps = v; }
}
"""
    target, report = _model("Initialised", source)
    assert "authorization:feeBps" in report.invariants
    assert [v for v in _certify(target).violations
            if v["invariant_id"] == "authorization:feeBps"] == []


def test_a_constructor_set_config_constant_is_the_expected_value():
    """A config slot the constructor sets to a non-zero constant must hold at reset.

    ``slippage = 950000`` in the constructor is the deployed value, so
    ``authorization:slippage`` must compare against 950000, not the declaration
    default 0. Comparing against 0 made the invariant fail *before any operation*
    -- a false positive on every owner-set constant (CurveAMO_V2's
    ``add_liq_slippage_metapool`` was reported as an unprivileged write whose only
    "witness" was an unrelated ERC20 transfer).
    """
    source = """
pragma solidity ^0.8.19;
contract Config {
    uint256 public slippage;
    address public owner;
    constructor() { owner = msg.sender; slippage = 950000; }
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    function setSlippage(uint256 s) external onlyOwner { slippage = s; }
}
"""
    target, report = _model("Config", source)
    assert "authorization:slippage" in report.invariants
    inv = next(i for i in target.invariants() if i.inv_id.endswith("authorization:slippage"))
    assert inv.holds(target.reset())                       # 950000, not 0
    assert [v for v in _certify(target).violations
            if v["invariant_id"] == "authorization:slippage"] == []


def test_a_guard_whose_dependency_is_not_vendored_derives_nothing():
    # `onlyOwner` declared nowhere in the tree (an unvendored OpenZeppelin base)
    # is UNKNOWN, not absent: deriving ``authorization:feeBps`` here would certify
    # an access-control violation on a correctly guarded contract. Measured on
    # Twyne's `twyne-contracts-v1`, whose OZ submodule was not vendored.
    src = """
pragma solidity ^0.8.28;
contract UnvendoredGuard {
    address public owner;
    uint256 public feeBps;
    constructor() { owner = msg.sender; }
    function setFeeBps(uint256 f) external onlyOwner { feeBps = f; }
    function setFeeBpsUnsafe(uint256 f) external { feeBps = f; }
}
"""
    _, report = _model("UnvendoredGuard", src)
    assert "authorization:feeBps" not in report.invariants
