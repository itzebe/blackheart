"""Choosing the contract that is actually deployed, from its dispatch table.

The deployment answers the question: its runtime carries the 4-byte selectors it
dispatches on, and the candidate that declares them is the deployed contract. A
tie is ambiguous, a proxy dispatches nothing, and a guess is never returned as a
match.
"""

from blackheart.ingest import ingest
from blackheart.ingest.equivalence import selector_from_signature
from blackheart.ingest.verified import best_contract
from blackheart.select_contract import (
    AMBIGUOUS,
    BLOCKED,
    MATCH,
    NO_DISPATCH,
    NO_MATCH,
    NO_SOURCE,
    contract_selectors,
    getter_selectors,
    select_contract,
    select_from_deployment,
    with_inherited,
)

_VAULT = """
pragma solidity ^0.8.0;
contract Vault {
    mapping(address => uint256) public balanceOf;
    uint256 public totalAssets;
    address public owner;
    function deposit(uint256 amount) external { balanceOf[msg.sender] += amount; }
    function withdraw(uint256 amount) external { balanceOf[msg.sender] -= amount; }
    function setOwner(address who) external { owner = who; }
}
"""

_TOKEN = """
pragma solidity ^0.8.0;
contract Token {
    mapping(address => uint256) public balanceOf;
    function transfer(address to, uint256 amount) external returns (bool) { return true; }
}
"""

_BASE = """
pragma solidity ^0.8.0;
contract VaultBase {
    function deposit(uint256 amount) external {}
}
"""


def _dispatch(selectors) -> str:
    """A runtime blob whose PUSH4 immediates are exactly these selectors."""
    body = b""
    for sig in selectors:
        body += b"\x63" + bytes.fromhex(selector_from_signature(sig))
    return body.hex()


def _tree(tmp_path, files: dict[str, str]):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def _vault_tree(tmp_path):
    return _tree(tmp_path, {"Vault.sol": _VAULT, "Token.sol": _TOKEN,
                            "VaultBase.sol": _BASE})


def test_the_contract_that_declares_the_dispatch_table_is_chosen(tmp_path):
    tree = _vault_tree(tmp_path)
    code = _dispatch(["deposit(uint256)", "withdraw(uint256)", "setOwner(address)"])
    selection = select_contract(tree, runtime_code=code, chain="mainnet",
                                address="0xabc")
    assert selection.status == MATCH
    assert selection.chosen == "Vault"
    assert selection.ok is True
    assert len(selection.deployed) == 3
    best = selection.candidates[0]
    assert best.contract == "Vault"
    assert best.coverage == 1.0
    # The token declares one selector, so it covers none of the three.
    token = next(c for c in selection.candidates if c.contract == "Token")
    assert token.coverage == 0.0


def test_a_partial_cover_is_no_match_and_names_what_is_missing(tmp_path):
    tree = _vault_tree(tmp_path)
    code = _dispatch(["deposit(uint256)", "sweep(address)"])
    selection = select_contract(tree, runtime_code=code)
    assert selection.status == NO_MATCH
    # The deployment dispatches a selector no contract declares; it is named by
    # its 4-byte id, which is the only fact available for code the tree lacks.
    assert selector_from_signature("sweep(address)") in selection.reason
    assert selection.candidates[0].missing


def test_two_identical_implementations_are_ambiguous_not_a_coin_flip(tmp_path):
    tree = _tree(tmp_path, {"a/Vault.sol": _VAULT, "b/VaultCopy.sol":
                            _VAULT.replace("contract Vault", "contract VaultCopy")})
    code = _dispatch(["deposit(uint256)", "withdraw(uint256)", "setOwner(address)"])
    selection = select_contract(tree, runtime_code=code)
    assert selection.status == AMBIGUOUS
    assert selection.chosen == ""
    assert "VaultCopy" in selection.reason


def test_a_proxy_dispatches_nothing_and_names_its_implementation(tmp_path):
    tree = _vault_tree(tmp_path)
    selection = select_contract(tree, runtime_code="60006000",
                                implementation="0xdead")
    assert selection.status == NO_DISPATCH
    assert selection.implementation == "0xdead"
    assert "proxy" in selection.reason


def test_no_runtime_code_is_blocked_rather_than_guessed(tmp_path):
    tree = _vault_tree(tmp_path)
    selection = select_contract(tree)
    assert selection.status == BLOCKED
    assert "--runtime" in selection.reason


def test_a_missing_tree_is_blocked(tmp_path):
    selection = select_contract(tmp_path / "nope", runtime_code="6000")
    assert selection.status == BLOCKED


def test_a_tree_with_no_contract_is_no_source(tmp_path):
    tree = _tree(tmp_path, {"README.md": "nothing here"})
    selection = select_contract(tree, runtime_code="6000")
    assert selection.status == NO_SOURCE


class _FakeContract:
    def __init__(self, code, proxy=False, implementation=""):
        self.code = code
        self.proxy = proxy
        self.implementation = implementation


class _FakeFetch:
    def __init__(self, code, proxy=False, implementation="", inner_code=""):
        self.code, self.proxy = code, proxy
        self.implementation, self.inner_code = implementation, inner_code
        self.calls: list[str] = []

    def __call__(self, address, **_kwargs):
        self.calls.append(address)

        class _Result:
            ok = True
            status = "OK"
            reason = ""

        result = _Result()
        if address == self.implementation:
            result.contract = _FakeContract(self.inner_code)
        else:
            result.contract = _FakeContract(self.code, self.proxy,
                                            self.implementation)
        return result


def test_a_proxy_is_resolved_through_its_implementation(tmp_path):
    tree = _vault_tree(tmp_path)
    inner = _dispatch(["deposit(uint256)", "withdraw(uint256)", "setOwner(address)"])
    fetch = _FakeFetch("6000", proxy=True, implementation="0ximpl",
                       inner_code=inner)
    selection = select_from_deployment(tree, "0xproxy", fetch=fetch)
    assert fetch.calls == ["0xproxy", "0ximpl"]
    assert selection.status == MATCH
    assert selection.chosen == "Vault"
    assert selection.implementation == "0ximpl"


def test_an_unreadable_deployment_is_blocked(tmp_path):
    tree = _vault_tree(tmp_path)

    def fetch(address, **_kwargs):
        class _Result:
            ok = False
            status = "RPC_UNAVAILABLE"
            reason = "no endpoint answered"
            contract = None

        return _Result()

    selection = select_from_deployment(tree, "0xabc", fetch=fetch)
    assert selection.status == BLOCKED
    assert "RPC_UNAVAILABLE" in selection.reason


def test_a_proxy_whose_implementation_cannot_be_read_is_no_dispatch(tmp_path):
    tree = _vault_tree(tmp_path)

    def fetch(address, **_kwargs):
        class _Result:
            ok = address != "0ximpl"
            status = "OK" if address != "0ximpl" else "NO_CODE"
            reason = "" if address != "0ximpl" else "no code"
            contract = (None if address == "0ximpl" else
                        _FakeContract("6000", True, "0ximpl"))

        return _Result()

    selection = select_from_deployment(tree, "0xproxy", fetch=fetch)
    assert selection.status == NO_DISPATCH
    assert "could not be read" in selection.reason


def test_the_selection_is_serialisable_and_never_claims_a_finding(tmp_path):
    tree = _vault_tree(tmp_path)
    code = _dispatch(["deposit(uint256)", "withdraw(uint256)", "setOwner(address)"])
    payload = select_contract(tree, runtime_code=code).to_dict()
    assert payload["status"] == MATCH
    assert payload["chosen"] == "Vault"
    assert payload["candidates"][0]["coverage"] == 1.0
    assert "finding" not in payload


INHERITED = """
contract Base {
    mapping(address => uint) internal balance;
    function deposit(uint amount) public { balance[msg.sender] += amount; }
    function total() public view returns (uint) { return balance[msg.sender]; }
}
contract Child is Base {
    address public owner;
    function sweep(address to) public { balance[to] = 0; }
}
"""


def test_a_child_dispatches_its_bases_selectors_too(tmp_path):
    """A deployed child's table holds every inherited selector, not only its own."""
    tree = _tree(tmp_path, {"Inherited.sol": INHERITED})
    surfaces = ingest(tree).contracts
    child = next(c for c in surfaces if c.name == "Child")
    own = set(contract_selectors(child))
    merged = set(contract_selectors(
        next(c for c in with_inherited(surfaces) if c.name == "Child")))
    assert len(merged) > len(own)
    assert own <= merged


def test_the_inherited_child_wins_over_its_base(tmp_path):
    """The base has the wider declared surface; the child is what is deployed."""
    tree = _tree(tmp_path, {"Inherited.sol": INHERITED})
    surfaces = ingest(tree).contracts
    child = next(c for c in surfaces if c.name == "Child")
    table = "".join("63" + s + "14" for s in contract_selectors(with_inherited((child,))[0]))
    runtime = bytes.fromhex(table)
    # ``_best_contract`` would take the base: more declared external functions.
    assert best_contract(surfaces).name == "Base"
    result = select_contract(tree, runtime_code=runtime, surfaces=surfaces)
    assert result.status == MATCH
    assert result.chosen == "Child"


def test_a_uint_parameter_hashes_as_the_abi_spells_it():
    """``deposit(uint)`` and ``deposit(uint256)`` are one selector."""
    from blackheart.select_contract import canonical_signature
    assert canonical_signature("deposit(uint)") == "deposit(uint256)"
    assert canonical_signature("f(uint8,int128,uint256,byte,bytes)") == \
        "f(uint8,int128,uint256,bytes1,bytes)"
    assert canonical_signature("g(uint[],int[2])") == "g(uint256[],int256[2])"


_PUBLIC_GETTERS = """
pragma solidity ^0.8.0;
contract Vault {
    mapping(address => uint256) public balanceOf;
    uint256 public total;
    address[] public holders;
    function deposit(uint amount) external { balanceOf[msg.sender] += amount; }
}
contract Other { function ping() external {} }
"""


def test_a_public_state_variable_is_in_the_dispatch_table(tmp_path):
    """``total`` and ``balanceOf`` are dispatched as surely as ``deposit``."""
    tree = _tree(tmp_path, {"Vault.sol": _PUBLIC_GETTERS})
    surfaces = ingest(tree).contracts
    vault = next(c for c in surfaces if c.name == "Vault")
    getters = getter_selectors(vault)
    assert set(getters.values()) == {"balanceOf", "total", "holders"}
    table = bytes.fromhex("".join(
        "63" + selector_from_signature(sig) + "14" for sig in
        ["deposit(uint256)", "total()", "balanceOf(address)", "holders(uint256)"]))
    result = select_contract(tree, runtime_code=table, surfaces=surfaces)
    assert result.status == MATCH
    assert result.chosen == "Vault"
    # The reason names what a function-only count would have missed.
    assert "public getter" in result.reason
