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


# A tree that vendors its token implementation beside a declaration-only
# interface: the implementation exists, but a root-scoped composition may not
# carry it. The assumption must be judged against the composition, and a cast
# must be able to name an interface declared only in the vendored tree.
VENDORED_VAULT = """
pragma solidity ^0.8.0;

contract Bank {
    mapping(address => uint256) public balanceOf;
}

contract Vault {
    address public token;
    address public bank;
    uint256 public totalShares;
    mapping(address => uint256) public sharesOf;

    function deposit(uint256 amount) external {
        IERC20(token).transferFrom(msg.sender, bank, amount);
        sharesOf[msg.sender] += amount;
        totalShares += amount;
    }
}
"""

VENDORED_INTERFACE = """
pragma solidity ^0.8.0;
interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}
"""

VENDORED_IMPLEMENTATION = """
pragma solidity ^0.8.0;
contract ERC20 is IERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public totalSupply;

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}
"""


def _vendored_composition():
    surfaces = {}
    for name, text in (("Vault", VENDORED_VAULT), ("Bank", VENDORED_VAULT)):
        for surface in scan_source(text, f"{name}.sol"):
            surfaces.setdefault(surface.name, surface)
    declared = dict(surfaces)
    for surface in scan_source(VENDORED_INTERFACE, "lib/IERC20.sol"):
        declared.setdefault(surface.name, surface)
    for surface in scan_source(VENDORED_IMPLEMENTATION, "lib/ERC20.sol"):
        declared.setdefault(surface.name, surface)
    return surfaces, declared


def test_a_cast_to_a_vendored_interface_is_composed():
    surfaces, declared = _vendored_composition()
    target, _report = build_protocol(
        surfaces, roots=("Vault",), declared=declared)
    assert "IERC20" in target.targets


def test_the_token_assumption_is_judged_against_the_composition():
    """An implementation the closure does not carry does not implement it here."""
    surfaces, declared = _vendored_composition()
    assert implemented_by(declared, "IERC20")  # the tree ships one
    target, _report = build_protocol(
        surfaces, roots=("Vault",), declared=declared)
    assert target.assumed == ("IERC20",)
    assert "ERC20" not in target.targets
