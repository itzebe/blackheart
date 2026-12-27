"""Selector-to-signature resolution, from a table this repository can verify.

A recovered selector is an opaque 4-byte number until something names it. Naming
it matters: ``upgradeTo(address)`` on a proxy is a different lead from
``transfer(address,uint256)`` on a token, and the difference decides what an
operator investigates first.

The table is a list of *signatures*, not of hashes, and the selector is computed
from the signature with the same ``keccak256`` the rest of the repository uses.
That ordering is deliberate: a hand-typed selector table can be wrong in a way
nobody notices, while a signature that hashes to the wrong selector is a test
failure.

``cast 4byte`` (Foundry) can resolve a selector the table does not know. It needs
the network, so it is opt-in and its absence is ``UNAVAILABLE``, never a guessed
name.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..deployed import keccak256
from ..engines.solidity.base import resolve_tool

KNOWN = "KNOWN"
UNRESOLVED = "UNRESOLVED"
UNAVAILABLE = "UNAVAILABLE"

#: Standard signatures worth naming offline. Ordered by family, so a reviewer can
#: see what the table claims to cover.
_SIGNATURE_LIST: tuple[str, ...] = (
    # ERC-20 / ERC-721 / ERC-1155
    "transfer(address,uint256)",
    "transferFrom(address,address,uint256)",
    "approve(address,uint256)",
    "allowance(address,address)",
    "balanceOf(address)",
    "totalSupply()",
    "decimals()",
    "symbol()",
    "name()",
    "setApprovalForAll(address,bool)",
    "isApprovedForAll(address,address)",
    "safeTransferFrom(address,address,uint256)",
    "safeTransferFrom(address,address,uint256,uint256,bytes)",
    "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
    "balanceOfBatch(address[],uint256[])",
    "ownerOf(uint256)",
    "tokenURI(uint256)",
    # Ownable / AccessControl / upgradeability
    "owner()",
    "transferOwnership(address)",
    "renounceOwnership()",
    "hasRole(bytes32,address)",
    "grantRole(bytes32,address)",
    "revokeRole(bytes32,address)",
    "getRoleAdmin(bytes32)",
    "initialize()",
    "initialize(address)",
    "initialize(address,address)",
    "initialize(address,address,address)",
    "upgradeTo(address)",
    "upgradeToAndCall(address,bytes)",
    "implementation()",
    "admin()",
    "proxiableUUID()",
    "changeAdmin(address)",
    # ERC-4626
    "deposit(uint256,address)",
    "withdraw(uint256,address,address)",
    "redeem(uint256,address,address)",
    "mint(uint256,address)",
    "previewRedeem(uint256)",
    "previewDeposit(uint256)",
    "convertToAssets(uint256)",
    "convertToShares(uint256)",
    "totalAssets()",
    "asset()",
    "maxDeposit(address)",
    "maxWithdraw(address)",
    # AMM / router / pool
    "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)",
    "swapExactETHForTokens(uint256,address[],address,uint256)",
    "swap(address,bool,int256,uint160,bytes)",
    "getReserves()",
    "token0()",
    "token1()",
    "slot0()",
    "fee()",
    "tickSpacing()",
    "flashLoan(address,address[],uint256[],uint256[],address,bytes,uint16)",
    "flashLoanSimple(address,uint256,bytes,uint16)",
    # lending
    "borrow(uint256)",
    "repay(uint256)",
    "repayBorrow(uint256)",
    "liquidate(address,uint256)",
    "liquidateBorrow(address,uint256,address)",
    "liquidationCall(address,address,address,uint256,bool)",
    "accrueInterest()",
    "exchangeRateStored()",
    "exchangeRateCurrent()",
    # rewards / claims / multicall
    "claim()",
    "claimRewards()",
    "harvest()",
    "getReward()",
    "multicall(bytes[])",
    "multicall(uint256,bytes[])",
    "execute(address,uint256,bytes)",
    "execute(bytes32,bytes)",
    "aggregate((address,bytes)[])",
    # signatures / permits
    "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
    "nonces(address)",
    "DOMAIN_SEPARATOR()",
    "isValidSignature(bytes32,bytes)",
    # WETH
    "deposit()",
    "withdraw(uint256)",
    # common auto-generated getters and price/state readers
    "balances(address)",
    "total()",
    "totalShares()",
    "totalStaked()",
    "price()",
    "getPrice()",
    "lastPrice()",
    "storedPrice()",
    "livePrice()",
    "paused()",
    "initialized()",
    "paused(address)",
    "nonce()",
    "threshold()",
    "getReserves()",
    "getPool()",
    "token()",
    "underlying()",
    "collateral()",
    "debt()",
    "deposit(uint256)",
    "sweep()",
    "sweep(address)",
    "skim(address)",
    "sync()",
)

#: Selector hex (no ``0x``) -> canonical signature. Computed, never typed.
SIGNATURES: dict[str, str] = {
    keccak256(signature.encode())[:4].hex(): signature for signature in _SIGNATURE_LIST
}


@dataclass(frozen=True)
class SignatureResolution:
    selector: str
    signature: str
    status: str
    source: str

    def to_dict(self) -> dict:
        return {
            "selector": self.selector,
            "signature": self.signature,
            "status": self.status,
            "source": self.source,
        }


def resolve_signature(selector: str) -> SignatureResolution:
    """Name a selector from the built-in table, or say it is unresolved."""
    key = selector[2:] if selector.startswith("0x") else selector
    key = key.lower()
    signature = SIGNATURES.get(key)
    if signature:
        return SignatureResolution(selector=f"0x{key}", signature=signature,
                                   status=KNOWN, source="built-in standard table")
    return SignatureResolution(selector=f"0x{key}", signature="", status=UNRESOLVED,
                               source="not in the built-in table")


def lookup_signature_online(selector: str, *, timeout: int = 15) -> SignatureResolution:
    """Ask ``cast 4byte`` for a selector the table does not know.

    Read-only, opt-in, and honest: no Foundry is ``UNAVAILABLE``, an empty answer
    is ``UNRESOLVED``, and a resolved name says so. Never fabricates a signature.
    """
    local = resolve_signature(selector)
    if local.status == KNOWN:
        return local
    resolved = resolve_tool("cast")
    cast = str(resolved) if resolved else None
    if not cast:
        return SignatureResolution(selector=local.selector, signature="",
                                   status=UNAVAILABLE, source="cast is not installed")
    import subprocess

    try:
        proc = subprocess.run([cast, "4byte", local.selector, "--no-color"],
                              capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return SignatureResolution(selector=local.selector, signature="",
                                   status=UNAVAILABLE, source=f"cast failed: {exc}")
    line = (proc.stdout or "").strip().splitlines()
    if proc.returncode != 0 or not line:
        return SignatureResolution(selector=local.selector, signature="",
                                   status=UNRESOLVED, source="4byte had no match")
    return SignatureResolution(selector=local.selector, signature=line[0].strip(),
                               status=KNOWN, source="cast 4byte")
