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

``cast 4byte`` (Foundry) and the keyless OpenChain signature database can
resolve a selector the table does not know. Both need the network, so they are
opt-in and their absence is ``UNAVAILABLE``, never a guessed name. A selector can
collide with several signatures, and that is reported as ``AMBIGUOUS``.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from ..deployed import keccak256
from ..engines.solidity.base import resolve_tool

KNOWN = "KNOWN"
UNRESOLVED = "UNRESOLVED"
UNAVAILABLE = "UNAVAILABLE"
AMBIGUOUS = "AMBIGUOUS"

_OPENCHAIN_URL = "https://api.openchain.xyz/signature-database/v1/lookup"
_USER_AGENT = "blackheart-reverse/1.0 (+https://github.com/itzebe/blackheart)"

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


def _openchain_payload(selector: str, *, timeout: int) -> object:
    """One read-only OpenChain lookup; separated so tests never need a socket."""
    params = urllib.parse.urlencode({"function": selector, "filter": "true"})
    request = urllib.request.Request(
        f"{_OPENCHAIN_URL}?{params}", headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace"))


def lookup_signature_openchain(selector: str, *, timeout: int = 15) -> SignatureResolution:
    """Ask the keyless OpenChain signature database for a selector's name.

    Read-only and opt-in like :func:`lookup_signature_online`. A name is chosen
    only when it is unique; two verified names for one selector are
    ``AMBIGUOUS`` and the selector stays unresolved, because picking one would
    invent a function that may not be the one deployed.
    """
    local = resolve_signature(selector)
    if local.status == KNOWN:
        return local
    key = local.selector
    if not re.fullmatch(r"0x[0-9a-f]{8}", key):
        return SignatureResolution(selector=key, signature="",
                                   status=UNRESOLVED,
                                   source="not a 4-byte selector")
    try:
        payload = _openchain_payload(key, timeout=timeout)
    except urllib.error.HTTPError as exc:
        return SignatureResolution(selector=key, signature="",
                                   status=UNAVAILABLE,
                                   source=f"OpenChain HTTP {exc.code}")
    except (urllib.error.URLError, TimeoutError, OSError,
            json.JSONDecodeError) as exc:
        return SignatureResolution(selector=key, signature="",
                                   status=UNAVAILABLE,
                                   source=f"OpenChain failed: {exc}")
    if not isinstance(payload, dict) or payload.get("ok") is False:
        return SignatureResolution(selector=key, signature="",
                                   status=UNRESOLVED,
                                   source="OpenChain returned no usable answer")
    table = payload.get("result") or {}
    functions = table.get("function") if isinstance(table, dict) else {}
    entries = functions.get(key) if isinstance(functions, dict) else None
    if not isinstance(entries, list):
        entries = []

    names: list[str] = []
    verified: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip()
        if not name:
            continue
        if name not in names:
            names.append(name)
        if entry.get("hasVerifiedContract") and name not in verified:
            verified.append(name)
    if len(verified) == 1:
        return SignatureResolution(selector=key, signature=verified[0],
                                   status=KNOWN,
                                   source="OpenChain (verified contract)")
    if len(names) == 1:
        return SignatureResolution(selector=key, signature=names[0],
                                   status=KNOWN, source="OpenChain")
    if not names:
        return SignatureResolution(selector=key, signature="",
                                   status=UNRESOLVED,
                                   source="OpenChain has no signature")
    return SignatureResolution(
        selector=key, signature="", status=AMBIGUOUS,
        source="OpenChain: " + ", ".join(names[:5]))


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
