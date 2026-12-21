"""A claim ledger records an amount; a flag records nothing.

The outflow invariant is derived only for a contract that keeps no claim, so
anything wrongly read as a claim silences it. A substring match read
``mapping(address => bool) pricingAllowed`` as a ledger because "owed" sits
inside "allowed", and any ``mapping(address => bool) isLocked`` matched the
``locked`` hint: a boolean allowlist or freeze list made a contract that pays
its tokens to whoever asks look like one that keeps accounts.

The shape is read from the declarations instead: a flag is not a claim, a hint
must land on a whole word, and a mapping whose struct carries an amount
(``mapping(uint256 => MarketState)`` with ``poolBacking``) is a ledger even when
its own name says nothing.
"""

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.protocol import build_protocol, claim_ledger_names
from blackheart.ingest.solidity import scan_source
from blackheart.toolchain.enforce import self_test_authority

FLAGGED_RECEIVER = """
pragma solidity ^0.8.0;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract FlaggedReceiver {
    IERC20 public token;
    mapping(address => bool) public pricingAllowed;
    mapping(address => bool) public isLocked;

    constructor(IERC20 _token) { token = _token; }

    function setAllowed(address who) external { pricingAllowed[who] = true; }
    function lock(address who) external { isLocked[who] = true; }

    function payout(address to, uint256 amount) external {
        require(!isLocked[msg.sender], "locked");
        token.transfer(to, amount);
    }
}
"""

STRUCT_LEDGER_MARKET = """
pragma solidity ^0.8.0;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract Market {
    struct MarketState {
        uint256 trustSupply;
        uint256 poolBacking;
    }

    IERC20 public token;
    mapping(uint256 => MarketState) public markets;

    constructor(IERC20 _token) { token = _token; }

    function seed(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        markets[1].poolBacking += amount;
    }

    function sell(uint256 amount) external {
        markets[1].poolBacking -= amount;
        token.transfer(msg.sender, amount);
    }
}
"""


def _protocol(source: str, root: str):
    surfaces = {c.name: c for c in scan_source(source, "T.sol")}
    with self_test_authority("test"):
        return build_protocol(surfaces, infer_links=True, roots=(root,))


def test_a_hint_must_land_on_a_whole_word():
    names, _records = claim_ledger_names(
        {
            "pricingAllowed": "mapping(address => bool)",
            "allowed": "mapping(address => uint256)",
            "totalOwed": "mapping(address => uint256)",
            "owedAmount": "mapping(address => uint256)",
            "balances": "mapping(address => uint256)",
            "allowance": "mapping(address => mapping(address => uint256))",
        },
        {},
    )
    assert "pricingAllowed" not in names, names
    assert "allowance" not in names, names
    assert "allowed" not in names, names
    assert {"totalOwed", "owedAmount", "balances"} <= names, names


def test_a_flag_is_not_a_claim():
    names, _records = claim_ledger_names(
        {
            "isLocked": "mapping(address => bool)",
            "pricingAllowed": "mapping(address => bool)",
            "frozenAccounts": "mapping(address => bool)",
            "lockedBalances": "mapping(address => uint256)",
        },
        {},
    )
    assert names == frozenset({"lockedBalances"}), names


def test_a_struct_that_records_an_amount_is_a_ledger():
    amounts, records = claim_ledger_names(
        {
            "markets": "mapping(uint256 => MarketState)",
            "registry": "mapping(bytes32 => Entry)",
        },
        {
            "MarketState": (("trustSupply", "uint256"), ("poolBacking", "uint256")),
            "Entry": (("owner", "address"), ("active", "bool")),
        },
    )
    assert amounts == frozenset(), amounts
    assert records == frozenset({"markets"}), records


def test_a_bool_allowlist_does_not_silence_the_outflow_invariant():
    protocol, _ = _protocol(FLAGGED_RECEIVER, "FlaggedReceiver")
    ids = [i.inv_id for i in protocol.invariants()]
    assert "FlaggedReceiver:outflow:IERC20" in ids, ids


def test_the_drain_of_a_flagged_receiver_is_reproduced():
    protocol, _ = _protocol(FLAGGED_RECEIVER, "FlaggedReceiver")
    cert = certify(protocol, CertifyConfig(max_depth=2, max_sequences=50_000))
    assert cert.broke, "the receiver pays its tokens to whoever asks"
    violation = next(v for v in cert.violations
                     if v["invariant_id"] == "FlaggedReceiver:outflow:IERC20")
    assert violation["reachable_by_attacker"]


def test_a_market_with_a_pool_ledger_is_not_accused_of_a_gift():
    protocol, _ = _protocol(STRUCT_LEDGER_MARKET, "Market")
    ids = [i.inv_id for i in protocol.invariants()]
    assert "Market:outflow:IERC20" not in ids, ids
