"""The standard ERC20 a tree declares but never implements.

Most DeFi contracts type their token as an interface and ship no implementation,
so ``token.transfer(...)`` was an unresolved external call: the composition was
reported ``INCOMPLETE`` and the token movement -- the thing most of these
contracts' invariants are about -- never entered the model.

The assumption is explicit, quoted, and narrow:

* only an interface that declares the ERC20 core (``transfer``, ``transferFrom``,
  ``balanceOf``) is assumed;
* only when the tree ships no concrete implementation of it, so a real token is
  never overridden;
* the assumed token is the canonical, minimal source below -- no fee, no hooks,
  no rebase -- and every report that uses it names the assumption;
* the token is mintable, which is how the model lets an actor hold tokens at all;
  a tree that ships its own token keeps that token's own guards instead.
"""

from __future__ import annotations

from dataclasses import replace

from .solidity import ContractSurface, scan_source

#: The canonical standard ERC20 the model assumes. ``balanceOf`` and ``allowance``
#: are mappings under those exact names, because the solvency invariant and the
#: structural token fallback both read them.
ASSUMED_ERC20_SOURCE = """
pragma solidity ^0.8.0;

contract StandardERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public totalSupply;

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "balance");
        require(allowance[from][msg.sender] >= amount, "allowance");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
    }
}
"""

#: What an interface must declare to be assumed to be an ERC20.
ERC20_CORE = frozenset({"transfer", "transferFrom", "balanceOf"})


def is_erc20_interface(surface: ContractSurface) -> bool:
    """True for a declaration-only surface that declares the ERC20 core."""
    if getattr(surface, "kind", "") != "interface":
        return False
    return ERC20_CORE <= {func.name for func in surface.functions}


def implemented_by(contracts: dict[str, ContractSurface], interface: str) -> bool:
    """True when the tree ships a concrete implementation of ``interface``."""
    for name, surface in contracts.items():
        if name == interface:
            continue
        if interface not in surface.bases:
            continue
        if any(not func.declaration_only for func in surface.functions):
            return True
    return False


def _used_as_type(contracts: dict[str, ContractSurface], interface: str) -> bool:
    return any(
        interface in {typ for _name, typ in dict(surface.state_types).items()}
        for name, surface in contracts.items()
        if name != interface
    )


def assume_standard_erc20(
    contracts: dict[str, ContractSurface],
) -> tuple[dict[str, ContractSurface], list[str]]:
    """Replace each unimplemented token interface with the canonical ERC20.

    The replacement keeps the interface's name, so an interface-typed receiver
    resolves to it exactly as it would resolve to a real implementation. Returns
    the augmented contract map and the notes that must travel with the report.
    """
    out = dict(contracts)
    notes: list[str] = []
    for interface in sorted(contracts):
        surface = contracts[interface]
        if not is_erc20_interface(surface):
            continue
        if implemented_by(contracts, interface):
            continue
        if not _used_as_type(contracts, interface):
            continue
        token = scan_source(ASSUMED_ERC20_SOURCE, f"<assumed-ERC20:{interface}>")[0]
        out[interface] = replace(token, name=interface)
        notes.append(
            f"assumed a standard ERC20 implementation for interface {interface} "
            f"(declared in the tree, never implemented): fee-free, hook-free, "
            f"mintable, so an actor can hold and move tokens; the source is "
            f"ingest/token_interface.ASSUMED_ERC20_SOURCE"
        )
    return out, notes
