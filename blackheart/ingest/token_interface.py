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
* the actors hold a seeded balance from the first state, because a real holder
  arrives with tokens and a ``mint`` the token may not have would let a witness
  reach a violation through a function that does not exist;
* a tree that ships its own token keeps that token's own functions instead.
"""

from __future__ import annotations

import re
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

}
"""

#: What every actor holds in an assumed token from the first state. A real
#: holder arrives with tokens; minting them into existence would let a witness
#: reach a violation through a function the real token may not have.
SEED_BALANCE = 10 ** 18

#: What an interface must declare to be assumed to be an ERC20.
ERC20_CORE = frozenset({"transfer", "transferFrom", "balanceOf"})


def is_erc20_interface(surface: ContractSurface) -> bool:
    """True for a declaration-only surface that declares the ERC20 core."""
    if getattr(surface, "kind", "") != "interface":
        return False
    return ERC20_CORE <= {func.name for func in surface.functions}


def implemented_by(contracts: dict[str, ContractSurface], interface: str) -> bool:
    """True when the tree ships exactly one concrete implementation.

    Two implementers (``ERC20`` and ``ERC777`` both name ``IERC20``) leave a
    receiver typed ``IERC20`` with no single code to run, and the interface is
    then the only promise the source makes -- so it is modelled by the canonical
    ERC20, the same narrow assumption used when nothing implements it. Treating
    two candidates as "implemented" left every ``IERC20(pool.token).balanceOf``
    unresolved: 47 receivers on one real protocol.
    """
    found = 0
    for name, surface in contracts.items():
        if name == interface:
            continue
        if interface not in surface.bases:
            continue
        if any(not func.declaration_only for func in surface.functions):
            found += 1
            if found > 1:
                return False
    return found == 1


def _used_as_type(contracts: dict[str, ContractSurface], interface: str) -> bool:
    """Whether the tree names the interface as a type anywhere.

    A state declaration is the common shape; a parameter and a cast
    (``IERC20(pool.token).balanceOf(...)``) are the same use, and ignoring them
    left every interface-typed *cast* unresolved -- 47 unresolved receivers on
    one real protocol, all of them the canonical token.
    """
    cast = re.compile(rf"(?<![A-Za-z0-9_.]){re.escape(interface)}\s*\(")
    for name, surface in contracts.items():
        if name == interface:
            continue
        if interface in {typ for _name, typ in dict(surface.state_types).items()}:
            return True
        for func in surface.functions:
            if any(interface in decl for decl in func.params):
                return True
            if func.body and cast.search(func.body):
                return True
    return False


def assume_standard_erc20(
    contracts: dict[str, ContractSurface],
) -> tuple[dict[str, ContractSurface], list[str], tuple[str, ...]]:
    """Replace each unimplemented token interface with the canonical ERC20.

    The replacement keeps the interface's name, so an interface-typed receiver
    resolves to it exactly as it would resolve to a real implementation. Returns
    the augmented contract map, the notes that must travel with the report, and
    the names that were assumed (their actors hold a seeded balance).
    """
    out = dict(contracts)
    notes: list[str] = []
    assumed: list[str] = []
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
        assumed.append(interface)
        notes.append(
            f"assumed a standard ERC20 implementation for interface {interface} "
            f"(declared in the tree without one implementation a receiver can be "
            f"resolved to): fee-free and hook-free, with the actors holding a "
            f"seeded balance rather than a mint; the source is "
            f"ingest/token_interface.ASSUMED_ERC20_SOURCE"
        )
    return out, notes, tuple(assumed)


#: The canonical ERC20 interface names SafeERC20 is used with. A token interface
#: declared only in a vendored dependency (``lib/``) is never scanned, so a
#: ``IERC20(underlying).safeTransferFrom`` receiver resolved to nothing. These
#: standard names are assumed; an NFT-named type never is.
_CANONICAL_TOKEN_NAMES = frozenset({
    "IERC20", "ERC20", "IERC20Metadata", "ERC20Metadata", "IERC20Permit"})
_NFT_NAME_HINT = re.compile(r"(?i)(721|1155|nft|erc721|erc1155)")


def is_canonical_token_name(name: str) -> bool:
    """Whether a declared type names a standard ERC20 this can be assumed for."""
    return name in _CANONICAL_TOKEN_NAMES and not _NFT_NAME_HINT.search(name)


def assume_referenced_erc20(
    contracts: dict[str, ContractSurface],
) -> tuple[dict[str, ContractSurface], list[str], tuple[str, ...]]:
    """Compose the standard ERC20 for a canonical token interface named in code.

    The same narrow assumption :func:`assume_standard_erc20` makes, extended to a
    token whose interface the tree only *references* (a cast ``IERC20(x)`` or a
    typed parameter) but does not carry, because ``IERC20.sol`` lives in a
    vendored dependency the hygiene loader skips. A type the tree carries is
    never overridden, and an NFT-named type is never injected.
    """
    out = dict(contracts)
    notes: list[str] = []
    assumed: list[str] = []
    referenced: set[str] = set()
    for surface in contracts.values():
        for func in getattr(surface, "functions", ()):
            body = getattr(func, "body", "") or ""
            for name in _CANONICAL_TOKEN_NAMES:
                if re.search(rf"\b{re.escape(name)}\b", body):
                    referenced.add(name)
    for name in sorted(referenced):
        if name in out or _NFT_NAME_HINT.search(name):
            continue
        token = scan_source(ASSUMED_ERC20_SOURCE, f"<assumed-ERC20:{name}>")[0]
        out[name] = replace(token, name=name)
        assumed.append(name)
        notes.append(
            f"assumed a standard ERC20 implementation for {name} (referenced in "
            f"code, declared only in a skipped dependency): fee-free and "
            f"hook-free; the source is ingest/token_interface.ASSUMED_ERC20_SOURCE"
        )
    return out, notes, tuple(assumed)
