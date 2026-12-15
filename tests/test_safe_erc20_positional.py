"""SafeERC20's positional ``safeTransfer*`` is the token's ``transfer*``.

SafeERC20 is ``using SafeERC20 for IERC20``, so ``token.safeTransferFrom(a, b,
c)`` is the library wrapper over ``token.transferFrom(a, b, c)``. The lexer
modelled the wrapper as an unresolved external call, which made every router
that moves a token through SafeERC20 permanently ``INCOMPLETE``. The rewrite is
narrow: it is applied only when the receiver's declared type is a token, so an
ERC721's real ``safeTransferFrom(from, to, tokenId)`` -- the same three
arguments -- keeps its own method.
"""

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import (
    normalise_safe_erc20_positional,
    synthesize,
)
from blackheart.ingest.token_interface import assume_referenced_erc20

TOKEN_AND_VAULT = """
pragma solidity ^0.8.0;

contract Vault {
    address public underlying;

    function pull(uint256 amount) external {
        IERC20(underlying).safeTransferFrom(msg.sender, address(this), amount);
    }
}
"""


def _registry(*sources):
    out = {}
    for name, text in sources:
        for surface in scan_source(text, name):
            out[surface.name] = surface
    return out


def test_a_token_cast_rewrites_to_transfer_from():
    body = "IERC20(underlying).safeTransferFrom(msg.sender, address(this), amount);"
    out = normalise_safe_erc20_positional(body, None, {})
    assert out == "IERC20(underlying).transferFrom(msg.sender, address(this), amount);"


def test_a_token_safe_transfer_rewrites_to_transfer():
    body = "token.safeTransfer(msg.sender, remaining);"
    out = normalise_safe_erc20_positional(body, None, {}, {"token": "IERC20"})
    assert out == "token.transfer(msg.sender, remaining);"


def test_force_approve_rewrites_to_approve():
    body = "IERC20(underlying).forceApprove(spender, amount);"
    out = normalise_safe_erc20_positional(body, None, {})
    assert out == "IERC20(underlying).approve(spender, amount);"


def test_an_erc721_safe_transfer_from_is_never_rewritten():
    # IERC721 declares safeTransferFrom itself; the same three arguments must not
    # make it look like a token transfer.
    body = "IERC721(nft).safeTransferFrom(from, to, tokenId);"
    out = normalise_safe_erc20_positional(body, None, {})
    assert out == body


def test_a_named_argument_call_is_left_for_the_named_normaliser():
    body = "token.safeTransferFrom({from: a, to: b, amount: c});"
    out = normalise_safe_erc20_positional(body, None, {}, {"token": "IERC20"})
    assert out == body


def test_a_referenced_but_absent_erc20_is_composed():
    registry = _registry(("Vault.sol", TOKEN_AND_VAULT))
    assert "IERC20" not in registry
    registry, notes, assumed = assume_referenced_erc20(registry)
    assert "IERC20" in assumed
    assert "IERC20" in registry
    assert any("IERC20" in note for note in notes)


def test_an_nft_name_is_never_assumed_as_a_token():
    nft_vault = TOKEN_AND_VAULT.replace("IERC20", "IERC721")
    registry = _registry(("Vault.sol", nft_vault))
    registry, _notes, assumed = assume_referenced_erc20(registry)
    assert "IERC721" not in assumed
    assert "IERC721" not in registry


def test_the_model_sees_transfer_from_not_the_safe_wrapper():
    registry = _registry(("Vault.sol", TOKEN_AND_VAULT))
    registry, _notes, _assumed = assume_referenced_erc20(registry)
    target, _report = synthesize(registry["Vault"], registry=registry)
    model = target.op_model("pull")
    ops = [(call.receiver, call.op) for call in model.calls]
    assert ("underlying", "transferFrom") in ops
    assert not any(op == "safeTransferFrom" for _recv, op in ops)


TOKEN_ROUTER = """
pragma solidity ^0.8.0;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract Token is IERC20 {
    mapping(address => uint256) public balanceOf;
    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[to] += amount;
        return true;
    }
    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract Router {
    function pull(address token, uint256 amount) external {
        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
    }
}
"""


def test_the_composition_links_a_cast_token_transfer():
    from blackheart.ingest.callgraph import infer_calls

    registry = _registry(("x.sol", TOKEN_ROUTER))
    graph = infer_calls(registry)
    edges = {(e.caller, e.caller_op, e.callee, e.callee_op) for e in graph.edges}
    # The composition can model the cast token transfer only if the link names
    # the token's transferFrom, not the SafeERC20 wrapper it does not have.
    assert ("Router", "pull", "Token", "transferFrom") in edges


CAST_TO_INTERFACE = """
pragma solidity ^0.8.0;

interface IVaultV2 {
    function deposit(uint256 amount, address receiver) external returns (uint256);
}

contract Other {
    function deposit(uint256 amount, address receiver) external returns (uint256) {
        return amount;
    }
}

contract Router {
    function go(address vault) external {
        IVaultV2(vault).deposit(1, address(this));
    }
}
"""


def test_a_cast_to_an_unimplemented_interface_is_not_guessed():
    from blackheart.ingest.callgraph import infer_calls

    registry = _registry(("x.sol", CAST_TO_INTERFACE))
    graph = infer_calls(registry)
    edges = {(e.caller, e.caller_op, e.callee, e.callee_op) for e in graph.edges}
    # ``IVaultV2`` has no implementation; the only ``deposit`` in the tree is
    # ``Other``'s. Guessing it would model a vault call as an unrelated contract.
    assert ("Router", "go", "Other", "deposit") not in edges
    unresolved = {(u.get("receiver"), u.get("callee_op")) for u in graph.unresolved}
    assert ("IVaultV2(vault)", "deposit") in unresolved


