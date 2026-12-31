"""A declared-but-unimplemented ERC20 is composed as a standard ERC20.

Most contracts type their token as an interface and ship no implementation, so
``token.transfer`` was an unresolved external call: the composition was
``INCOMPLETE`` and the token movement -- what the contract's invariants are
about -- never entered the model. The assumption is explicit and narrow: only an
ERC20-shaped interface with no concrete implementation is replaced, and the
report names it.
"""

from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.token_interface import (
    SEED_BALANCE,
    assume_standard_erc20,
    implemented_by,
    is_erc20_interface,
)
from blackheart.toolchain.enforce import self_test_authority

SAFE_VAULT = """
pragma solidity ^0.8.0;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract Vault {
    IERC20 public token;
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    constructor(IERC20 _token) { token = _token; }

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount), "transferFrom");
        balances[msg.sender] += amount;
        totalSupply += amount;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "balance");
        balances[msg.sender] -= amount;
        totalSupply -= amount;
        require(token.transfer(msg.sender, amount), "transfer");
    }
}
"""

BUGGY_VAULT = SAFE_VAULT.replace("        balances[msg.sender] -= amount;\n", "")

ORACLE_INTERFACE = """
interface IOracle {
    function price() external view returns (uint256);
}

contract Consumer {
    IOracle public oracle;
    function read() external view returns (uint256) { return oracle.price(); }
}
"""

CONCRETE_TOKEN = """
interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract RealToken is IERC20 {
    mapping(address => uint256) public balanceOf;
    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        return false;
    }
}
"""


def _surfaces(source: str) -> dict:
    return {c.name: c for c in scan_source(source, "T.sol")}


def _protocol(source: str, root: str):
    with self_test_authority("test"):
        return build_protocol(_surfaces(source), infer_links=True, roots=(root,))


def test_an_erc20_interface_is_recognised_by_its_core():
    surfaces = _surfaces(SAFE_VAULT)
    assert is_erc20_interface(surfaces["IERC20"])
    assert not is_erc20_interface(_surfaces(ORACLE_INTERFACE)["IOracle"])


def test_only_an_unimplemented_interface_is_assumed():
    surfaces = _surfaces(CONCRETE_TOKEN)
    assert implemented_by(surfaces, "IERC20")
    augmented, notes, assumed = assume_standard_erc20(surfaces)
    assert augmented["IERC20"] is surfaces["IERC20"], "a real token must not be replaced"
    assert notes == [] and assumed == ()


def test_a_non_token_interface_stays_a_gap():
    surfaces = _surfaces(ORACLE_INTERFACE)
    augmented, notes, assumed = assume_standard_erc20(surfaces)
    assert "IOracle" in augmented and notes == [] and assumed == ()


def test_the_assumption_is_named_in_the_report():
    protocol, report = _protocol(SAFE_VAULT, "Vault")
    assert "IERC20" in protocol.targets
    assert any("assumed a standard ERC20" in note for note in report.notes), report.notes


def test_the_assumed_token_seeds_its_actors_and_has_no_mint():
    protocol, _ = _protocol(SAFE_VAULT, "Vault")
    assert "IERC20.mint" not in [op.name for op in protocol.ops()]
    state = protocol.reset()
    assert state["IERC20"]["balanceOf"] == {
        "attacker": SEED_BALANCE, "victim": SEED_BALANCE}
    assert state["IERC20"]["totalSupply"] == SEED_BALANCE * 2
    conservation = next(inv for inv in protocol.invariants()
                        if inv.inv_id == "IERC20:conservation:balanceOf-totalSupply")
    assert conservation.holds(state), "the seed must be a consistent supply"


def test_the_assumed_token_seeds_the_actors_own_allowance():
    protocol, _ = _protocol(SAFE_VAULT, "Vault")
    state = protocol.reset()
    assert state["IERC20"]["allowance"]["attacker"]["Vault"] == SEED_BALANCE
    # A holder grants its own allowance, so a pull needs no extra step -- and it
    # still spends only the actor's own balance.
    protocol.step(state, "Vault.deposit", "attacker", {"amount": 3})
    assert state["Vault"]["balances"] == {"attacker": 3}
    assert state["IERC20"]["balanceOf"]["attacker"] == SEED_BALANCE - 3


def test_a_deposit_moves_the_tokens_and_the_claim():
    protocol, _ = _protocol(SAFE_VAULT, "Vault")
    state = protocol.reset()
    protocol.step(state, "IERC20.approve", "attacker",
                  {"spender": "Vault", "amount": 5})
    protocol.step(state, "Vault.deposit", "attacker", {"amount": 3})

    assert state["IERC20"]["balanceOf"] == {
        "attacker": SEED_BALANCE - 3, "victim": SEED_BALANCE, "Vault": 3}
    assert state["Vault"]["balances"] == {"attacker": 3}
    assert state["Vault"]["totalSupply"] == 3

    protocol.step(state, "Vault.withdraw", "attacker", {"amount": 3})
    assert state["IERC20"]["balanceOf"] == {
        "attacker": SEED_BALANCE, "victim": SEED_BALANCE, "Vault": 0}
    assert state["Vault"]["balances"] == {"attacker": 0}


def test_a_withdraw_that_never_decrements_is_insolvent():
    protocol, _ = _protocol(BUGGY_VAULT, "Vault")
    state = protocol.reset()
    protocol.step(state, "IERC20.approve", "attacker",
                  {"spender": "Vault", "amount": 4})
    protocol.step(state, "Vault.deposit", "attacker", {"amount": 2})
    protocol.step(state, "Vault.deposit", "attacker", {"amount": 2})
    protocol.step(state, "Vault.withdraw", "attacker", {"amount": 2})
    protocol.step(state, "Vault.withdraw", "attacker", {"amount": 2})

    # Four tokens in, four out, and the claim still says 4 is owed.
    assert state["IERC20"]["balanceOf"].get("Vault", 0) == 0
    assert state["Vault"]["balances"] == {"attacker": 4}
    conservation = next(
        inv for inv in protocol.invariants()
        if inv.inv_id == "Vault:conservation:balances-totalSupply")
    assert not conservation.holds(state), "the buggy vault must break conservation"


def test_the_safe_vault_is_complete_and_clean():
    protocol, report = _protocol(SAFE_VAULT, "Vault")
    coverage = protocol.model_coverage
    assert coverage["complete"] is True, coverage.get("gaps")
    assert report.unmodelled["Vault"] == ()


def test_a_referenced_token_is_composed_and_its_actors_are_funded():
    """A pull-based operation needs a funded token, not only a composed one.

    ``assume_referenced_erc20`` composes the canonical ERC20 for an interface the
    tree references but does not carry. Without passing those names to
    ``build_protocol`` the token is composed but ``assumed`` is empty, so
    ``reset`` seeds no balances and the first ``transferFrom`` reverts -- a model
    that can never reach the operation it is supposed to search.
    """
    from blackheart.ingest.protocol import build_protocol
    from blackheart.ingest.solidity import scan_source
    from blackheart.ingest.token_interface import assume_referenced_erc20

    source = (
        "contract PullVault {"
        " IERC20 public token;"
        " mapping(address => uint256) public bal;"
        " function pull(uint256 a) external {"
        "  IERC20(address(token)).transferFrom(msg.sender, address(this), a);"
        "  bal[msg.sender] += a;"
        " }"
        "}"
    )
    surfaces = {s.name: s for s in scan_source(source, "PullVault.sol")}
    registry, _notes, assumed = assume_referenced_erc20(surfaces)
    assert assumed == ("IERC20",)

    target, _report = build_protocol(registry, infer_links=True,
                                     assumed_tokens=assumed)
    assert target.assumed == ("IERC20",)
    state = target.reset()
    assert state["IERC20"]["balanceOf"]["attacker"] > 0

    target.step(state, "IERC20.approve", "attacker",
                {"spender": "PullVault", "amount": 100})
    assert target.last_outcome == "COMPLETED"
    target.step(state, "PullVault.pull", "attacker", {"a": 100})
    assert target.last_outcome == "COMPLETED", target.last_outcome
    assert state["PullVault"]["bal"]["attacker"] == 100


def test_a_composed_revert_carries_the_guard_the_sub_target_refused():
    protocol, _ = _protocol(SAFE_VAULT, "Vault")
    state = protocol.reset()
    protocol.step(state, "Vault.withdraw", "attacker", {"amount": 1})
    assert protocol.last_outcome == "REVERTED", protocol.last_outcome
    assert "balances[msg.sender] >= amount" in protocol.last_failure
