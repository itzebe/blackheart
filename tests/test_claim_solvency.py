"""A ledger is recognised by what the contract does, not by a total scalar.

``_solvency_invariants`` used to require an asset-denominated ``total*`` scalar
beside the claim mapping. A registry-style ledger (``entries``, ``vouches``)
keeps the same claim and no such scalar, so the token balance that must cover it
was never asserted and the payout path was searched against nothing. The
mapping is now its own evidence when an operation credits it *while pulling the
linked token in* -- the write and the transfer in one operation.
"""

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.toolchain.enforce import self_test_authority

TOKEN = """
interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
}
"""

#: A ledger with no ``total*`` scalar: the claim is the only record of what is owed.
VULNERABLE = TOKEN + """
contract LooseLedger {
    IERC20 public token;
    mapping(address => uint256) public entries;

    constructor(IERC20 _token) { token = _token; }

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount), "transferFrom");
        entries[msg.sender] += amount;
    }

    function withdraw(uint256 amount) external {
        require(entries[msg.sender] >= amount, "balance");
        require(token.transfer(msg.sender, amount), "transfer");
    }
}
"""

GUARDED = TOKEN + """
contract TightLedger {
    IERC20 public token;
    mapping(address => uint256) public entries;

    constructor(IERC20 _token) { token = _token; }

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount), "transferFrom");
        entries[msg.sender] += amount;
    }

    function withdraw(uint256 amount) external {
        require(entries[msg.sender] >= amount, "balance");
        entries[msg.sender] -= amount;
        require(token.transfer(msg.sender, amount), "transfer");
    }
}
"""


#: A share ledger credits a *derived* amount, not the transferred one.
SHARES = TOKEN + """
contract ShareVault {
    IERC20 public token;
    mapping(address => uint256) public shares;
    uint256 public totalShares;
    uint256 public totalAssets;

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount), "transferFrom");
        uint256 minted = totalShares == 0 ? amount : amount * totalShares / totalAssets;
        shares[msg.sender] += minted;
        totalShares += minted;
        totalAssets += amount;
    }
}
"""


def _protocol(source: str, root: str):
    surfaces = {c.name: c for c in scan_source(source, "T.sol")}
    with self_test_authority("test"):
        return build_protocol(surfaces, infer_links=True, roots=(root,))


def test_an_inflow_credited_mapping_derives_solvency_without_a_total_scalar():
    protocol, _ = _protocol(VULNERABLE, "LooseLedger")
    ids = [inv.inv_id for inv in protocol.invariants()]
    assert "LooseLedger:solvency:entries-IERC20" in ids, ids
    assert not any(i.startswith("LooseLedger:conservation") for i in ids), ids


def test_the_ledger_that_pays_without_debiting_is_reproduced():
    protocol, _ = _protocol(VULNERABLE, "LooseLedger")
    cert = certify(protocol, CertifyConfig(max_depth=3, max_sequences=400_000))
    assert cert.broke, "a withdrawal that never debits the claim drains the token"
    violation = next(v for v in cert.violations
                     if v["invariant_id"] == "LooseLedger:solvency:entries-IERC20")
    assert violation["reachable_by_attacker"]


def test_the_guarded_ledger_holds_at_the_same_bound():
    protocol, _ = _protocol(GUARDED, "TightLedger")
    assert "TightLedger:solvency:entries-IERC20" in [i.inv_id for i in protocol.invariants()]
    cert = certify(protocol, CertifyConfig(max_depth=3, max_sequences=400_000))
    assert not cert.broke, cert.violations[:3]


def test_a_share_ledger_is_not_read_as_an_asset_claim():
    protocol, _ = _protocol(SHARES, "ShareVault")
    ids = [inv.inv_id for inv in protocol.invariants()]
    assert not any(i.startswith("ShareVault:solvency") for i in ids), ids
