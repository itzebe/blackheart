"""A scalar-ledger pool's available liquidity must be covered by its token balance.

Measured on SaabFi small-loans-v2: ``LendingPool`` keeps its liquidity in
*scalars* (``totalPrincipal`` / ``totalExternalLiquidity`` beside ``totalLent``),
not a per-account mapping, so it derived no property at all -- neither a claim
solvency (there is no mapping) nor a reserve-backing (the names are not
``reserve``), and ``funnel`` reported it (and its siblings) as a model backlog.

The ``ledger <= balance`` rule is what a scalar pool needs: the available-liquidity
scalars it records must be covered by the token balance it holds. A withdrawal
that pays out without decrementing the ledger drops the balance below it and is
caught; the guarded twin that decrements holds at the same bound. ``totalLent``
is deliberately not summed -- it is out on loan, so the balance does not cover it.
"""

from __future__ import annotations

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

#: Scalar-ledger pool whose withdrawal pays out without decrementing the ledger.
VULNERABLE = TOKEN + """
contract LoosePool {
    IERC20 public token;
    uint256 public totalExternalLiquidity;
    uint256 public totalLent;

    constructor(IERC20 _token) { token = _token; }

    function addLiquidity(uint256 amount) external {
        totalExternalLiquidity += amount;
        require(token.transferFrom(msg.sender, address(this), amount), "transferFrom");
    }

    function withdraw(uint256 amount) external {
        require(totalExternalLiquidity >= amount, "liquidity");
        // BUG: the ledger is not decremented, so the balance falls below it.
        require(token.transfer(msg.sender, amount), "transfer");
    }
}
"""

#: The same pool, with the ledger decremented before the payout.
GUARDED = TOKEN + """
contract TightPool {
    IERC20 public token;
    uint256 public totalExternalLiquidity;
    uint256 public totalLent;

    constructor(IERC20 _token) { token = _token; }

    function addLiquidity(uint256 amount) external {
        totalExternalLiquidity += amount;
        require(token.transferFrom(msg.sender, address(this), amount), "transferFrom");
    }

    function withdraw(uint256 amount) external {
        require(totalExternalLiquidity >= amount, "liquidity");
        totalExternalLiquidity -= amount;
        require(token.transfer(msg.sender, amount), "transfer");
    }
}
"""

#: A share claim with no available-liquidity scalar: the rule must not fire.
NO_SCALAR = TOKEN + """
contract PlainPool {
    IERC20 public token;
    mapping(address => uint256) public shares;
    uint256 public totalShares;

    constructor(IERC20 _token) { token = _token; }

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount), "transferFrom");
        shares[msg.sender] += amount;
        totalShares += amount;
    }
}
"""


def _protocol(source: str, root: str):
    surfaces = {c.name: c for c in scan_source(source, "T.sol")}
    with self_test_authority("test"):
        return build_protocol(surfaces, infer_links=True, roots=(root,))


def test_a_scalar_pool_derives_a_ledger_balance_invariant():
    protocol, _ = _protocol(VULNERABLE, "LoosePool")
    ids = [inv.inv_id for inv in protocol.invariants()]
    assert "LoosePool:ledger-balance:IERC20" in ids, ids


def test_the_pool_that_pays_without_debiting_breaks_the_ledger():
    protocol, _ = _protocol(VULNERABLE, "LoosePool")
    cert = certify(protocol, CertifyConfig(max_depth=3, max_sequences=400_000))
    assert cert.broke, "a withdrawal that never decrements the ledger drains the pool"
    assert any(v["invariant_id"] == "LoosePool:ledger-balance:IERC20" for v in cert.violations), \
        cert.violations[:3]


def test_the_guarded_pool_holds_at_the_same_bound():
    protocol, _ = _protocol(GUARDED, "TightPool")
    assert "TightPool:ledger-balance:IERC20" in [i.inv_id for i in protocol.invariants()]
    cert = certify(protocol, CertifyConfig(max_depth=3, max_sequences=400_000))
    assert not cert.broke, cert.violations[:3]


def test_a_share_claim_without_an_available_ledger_is_not_flagged():
    protocol, _ = _protocol(NO_SCALAR, "PlainPool")
    ids = [inv.inv_id for inv in protocol.invariants()]
    assert not any(i.startswith("PlainPool:ledger-balance") for i in ids), ids


def test_the_referenced_token_is_composed_so_the_rule_is_universal(tmp_path):
    # ``derive_model_target`` (hunt / drive / funnel) must derive the same rule the
    # source pipeline does, or a scalar-ledger pool's token link -- and this rule --
    # never exist off the pipeline path. (The referenced-but-unimplemented token case
    # -- SaabFi declaring `usdc` in a dependency -- is what ``assume_referenced_erc20``
    # covers, and is proven on the real tree.)
    from blackheart.ingest.source_model import derive_model_target

    (tmp_path / "LoosePool.sol").write_text(VULNERABLE)
    with self_test_authority("test"):
        derived = derive_model_target(str(tmp_path), contract="LoosePool")
    ids = [inv.inv_id for inv in derived.target.invariants()]
    assert "LoosePool:ledger-balance:IERC20" in ids, ids
