"""Find the financial-model shape in real source -- a lead, never a finding.

Two shapes are looked for, each with the guard that keeps the correct form quiet:

  * ``valuation-inconsistency`` -- a contract that credits a claim through one
    rate expression and pays it out through a *different* one. The guard is that
    the two are the same expression: a protocol that uses one valuation
    everywhere is the guarded twin, not a lead.
  * ``mechanism-feedback`` -- a liquidation path that sells into a pool whose
    reserves also price the collateral, with no external venue, oracle or
    slippage bound in the same function. Any of those is the guard.

This is a *shape* detector over the scanner's surface, not a proof. It names the
file and line so an operator can read the settlement, and it says what would
disprove it. ``blackheart financial detect`` renders the leads; the executable
models in :mod:`blackheart.financial.targets` are what prove the class.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..ingest.solidity import ContractSurface, scan_source

#: A rate-like expression: a name or a call that converts units of value.
_RATE_NAME = re.compile(r"\b(\w*(?:rate|price)\w*)\b", re.IGNORECASE)
_RATE_CALL = re.compile(
    r"\b(\w*(?:getRate|getPrice|previewRedeem|previewDeposit|convertToShares|"
    r"convertToAssets|exchangeRate|pricePerShare|latestAnswer|latestRoundData)\w*)\s*\(",
    re.IGNORECASE)
#: The canonical ERC-4626 conversion pair: ``convertToShares(assets)`` and
#: ``convertToAssets(shares)`` are two directions of *one* share price, and so
#: are the previews and ``pricePerShare``. A vault that credits through one and
#: pays through the other is the correct implementation, not a dual valuation.
_SHARE_PRICE_FAMILY = frozenset({
    "convertToShares", "convertToAssets", "previewDeposit", "previewRedeem",
    "sharesOf", "assetsOf", "pricePerShare", "getPricePerFullShare",
})
_SHARE_PRICE = "<share-price>"
#: A function that credits a claim, and one that pays it out.
_CREDIT = re.compile(r"\b(deposit|mint|credit|issue|stake|enter|supply)\w*\b", re.IGNORECASE)
_PAYOUT = re.compile(r"\b(withdraw|redeem|claim|payout|exit|unstake|burn|collect)\w*\b",
                     re.IGNORECASE)
#: A liquidation path, a swap into a pool, and the defences that break the feedback.
_LIQUIDATION = re.compile(r"\b(liquidat\w*|seize\w*|auction\w*|absorb\w*)\b", re.IGNORECASE)
_SWAP = re.compile(
    r"\b(swap\w*|sell\w*|_swap\w*|router\w*\.\w+\(|pool\w*\.\w+\(|amm\w*\.\w+\()",
    re.IGNORECASE)
_POOL_PRICE = re.compile(
    r"\b(getReserves|slot0|sqrtPriceX96|reserve\w*|totalAssets|"
    r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\))\b", re.IGNORECASE)
_DEFENCE = re.compile(
    r"\b(oracle\w*|chainlink\w*|latestRoundData|twap\w*|minOut|minAmountOut|"
    r"slippage\w*|maxSlippage\w*|auction\w*|keeper\w*)\b", re.IGNORECASE)


@dataclass(frozen=True)
class FinancialPattern:
    """One detected shape, with the evidence that would disprove it."""

    kind: str
    title: str
    contract: str
    evidence: str
    signal: str
    confidence: str = "LEAD"
    disproof: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "title": self.title, "contract": self.contract,
            "evidence": self.evidence, "signal": self.signal,
            "confidence": self.confidence, "disproof": self.disproof,
        }

    def render(self) -> str:
        return (f"[{self.confidence}] {self.kind}: {self.title}\n"
                f"  at {self.evidence} ({self.contract})\n"
                f"  signal: {self.signal}\n"
                f"  disproof: {self.disproof}")


def _rate_key(name: str) -> str:
    """One key per *valuation*, so an inverse pair is not read as a mismatch."""
    return _SHARE_PRICE if name.rstrip("()") in _SHARE_PRICE_FAMILY else name


def _rates(text: str) -> set[str]:
    return {_rate_key(m.group(1)) for m in _RATE_NAME.finditer(text)} | \
           {_rate_key(m.group(1) + "()") for m in _RATE_CALL.finditer(text)}


def _functions(contract: ContractSurface):
    for func in getattr(contract, "functions", ()) or ():
        if getattr(func, "body", "") and not getattr(func, "declaration_only", False):
            yield func


def _detect_dual_valuation(contract: ContractSurface) -> list[FinancialPattern]:
    credit: dict[str, tuple[str, int]] = {}
    payout: dict[str, tuple[str, int]] = {}
    for func in _functions(contract):
        body = func.body or ""
        found = _rates(body)
        if not found:
            continue
        if _CREDIT.search(func.name):
            for rate in found:
                credit.setdefault(rate, (func.name, func.line))
        if _PAYOUT.search(func.name):
            for rate in found:
                payout.setdefault(rate, (func.name, func.line))
    if not credit or not payout:
        return []
    # A lead is a valuation one direction uses and the other does not. A pool
    # that reads the same expressions in both directions is the guarded twin,
    # even when one function happens to mention a second rate for something else.
    only_credit = sorted(set(credit) - set(payout))
    only_payout = sorted(set(payout) - set(credit))
    if not only_credit and not only_payout:
        return []
    if only_payout:
        unmatched, fn, line = only_payout[0], *payout[only_payout[0]]
        where = "the payout path reads it and the credit path never does"
        other = ", ".join(sorted(set(credit))) or "no rate"
    else:
        unmatched, fn, line = only_credit[0], *credit[only_credit[0]]
        where = "the credit path reads it and the payout path never does"
        other = ", ".join(sorted(set(payout))) or "no rate"
    return [FinancialPattern(
        kind="valuation-inconsistency",
        title="a claim is credited through one valuation and paid out through another",
        contract=contract.name,
        evidence=f"{getattr(contract, 'path', '<source>')}:{line}",
        signal=(f"{contract.name}.{fn} reads {unmatched} ({where}); the other "
                f"direction reads {other}: two valuations of the same asset"),
        disproof=("if both paths read the same expression the model is consistent; "
                  "read the settlement and check which one values the pool itself"),
    )]


def _detect_mechanism_feedback(contract: ContractSurface) -> list[FinancialPattern]:
    pool_price_seen = any(_POOL_PRICE.search(f.body or "") for f in _functions(contract))
    if not pool_price_seen:
        return []
    for func in _functions(contract):
        body = func.body or ""
        if not _LIQUIDATION.search(func.name):
            continue
        if not _SWAP.search(body):
            continue
        if _DEFENCE.search(body):
            # An oracle, a slippage bound or an external auction is the guard.
            continue
        return [FinancialPattern(
            kind="mechanism-feedback",
            title="a liquidation sells into the pool whose reserves price the collateral",
            contract=contract.name,
            evidence=f"{getattr(contract, 'path', '<source>')}:{func.line}",
            signal=(f"{contract.name}.{func.name} swaps the seized collateral with no "
                    f"external venue, oracle price or slippage bound in the same function, "
                    f"while the contract prices through pool reserves"),
            disproof=("if the settlement uses an oracle price, an external venue or a "
                      "slippage bound, the mechanism cannot move the price it settles at"),
        )]
    return []


def detect_surface(contract: ContractSurface) -> list[FinancialPattern]:
    """Detect the financial-model shapes in an already-scanned contract."""
    return (_detect_dual_valuation(contract)
            + _detect_mechanism_feedback(contract))


def detect_financial_model(source: str, path: str = "<source>") -> list[FinancialPattern]:
    """Detect the financial-model shapes in one source file. Leads only."""
    patterns: list[FinancialPattern] = []
    for contract in scan_source(source, path):
        patterns.extend(detect_surface(contract))
    return patterns


#: The kinds ``detect`` reports, in the order the class registry lists them.
FINANCIAL_PATTERNS: tuple[str, ...] = ("valuation-inconsistency", "mechanism-feedback")
