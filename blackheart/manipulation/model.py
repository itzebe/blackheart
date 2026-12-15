"""Source-derived manipulation models.

``manipulation plan`` names mechanisms from a contract's text; ``market simulate``
prices a scenario an operator wrote by hand. This module joins them: it
classifies a real contract into a venue, reads the parameters the source actually
declares (a virtual-share offset, a minimum-shares guard, a live-balance asset
total), builds the venue's canonical manipulation as a priced scenario, and runs
it. When a guarded twin is supplied the same primitive runs against it and the
control decides.

A priced model verdict is a lead, never a finding: ``PROFITABLE`` on the target
with ``UNPROFITABLE`` on the control means the model discriminates; it does not
prove the deployed protocol pays. A parameter the source does not declare is
``INCOMPLETE``, never guessed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from ..ingest.solidity import ContractSurface, FunctionSurface, scan_source
from .sandbox import (
    INCOMPLETE,
    PROFITABLE,
    UNPROFITABLE,
    Scenario,
    ScenarioResult,
    Step,
    run_scenario,
)

#: The model discriminated: the target pays and the guarded twin does not.
LEAD = "LEAD"
#: The target pays and no control was supplied, so the discrimination is unproven.
LEAD_UNCONTROLLED = "LEAD_UNCONTROLLED"
#: The target and the control both pay, so the model proves nothing about the target.
CONTROL_ALSO_VULNERABLE = "CONTROL_ALSO_VULNERABLE"
#: The target does not pay under this model. Not "safe" -- a bounded model miss.
NO_LEAD = "NO_LEAD"
#: The primitive does not apply to this source (e.g. a stored asset total).
NOT_APPLICABLE = "NOT_APPLICABLE"
#: The source is not a venue class this layer can model.
UNMODELLED = "UNMODELLED"

HONESTY = (
    "A priced model verdict is a lead, never a finding. PROFITABLE on the target "
    "with UNPROFITABLE on the control means the model discriminates; it does not "
    "prove the deployed protocol pays. A parameter the source does not declare is "
    "INCOMPLETE, never guessed."
)

ERC4626 = "erc4626"
CONSTANT_PRODUCT = "constant_product"
LENDING = "lending"
ORDERBOOK = "orderbook"
STAKING = "staking"
BRIDGE = "bridge"
PERP = "perp"
GOVERNANCE = "governance"
UNKNOWN = "unknown"


@dataclass(frozen=True)
class Parameter:
    name: str
    value: Any
    source: str

    def to_dict(self) -> dict:
        return {"name": self.name, "value": self.value, "source": self.source}


@dataclass(frozen=True)
class ModelTarget:
    contract: str
    path: str
    protocol_class: str
    parameters: tuple[Parameter, ...] = ()
    defenses: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    detail: str = ""

    @property
    def modelled(self) -> bool:
        return self.protocol_class != UNKNOWN and not self.missing

    def to_dict(self) -> dict:
        return {
            "contract": self.contract,
            "path": self.path,
            "protocol_class": self.protocol_class,
            "parameters": [p.to_dict() for p in self.parameters],
            "defenses": list(self.defenses),
            "missing": list(self.missing),
            "modelled": self.modelled,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ModelRun:
    target: ModelTarget
    primitive: str
    status: str
    detail: str
    scenario: Scenario | None = None
    result: ScenarioResult | None = None

    def to_dict(self) -> dict:
        return {
            "target": self.target.to_dict(),
            "primitive": self.primitive,
            "status": self.status,
            "detail": self.detail,
            "scenario": self.scenario.to_dict() if self.scenario else None,
            "result": self.result.to_dict() if self.result else None,
        }


@dataclass(frozen=True)
class ModelResult:
    target: ModelRun
    control: ModelRun | None
    verdict: str
    honesty: str = HONESTY

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "target": self.target.to_dict(),
            "control": self.control.to_dict() if self.control else None,
            "honesty": self.honesty,
        }


def _norm(text: str) -> str:
    return re.sub(r"\s+", "", text or "")


def _parse_int(text: str) -> int | None:
    token = (text or "").strip().replace("_", "")
    if not token:
        return None
    try:
        if "**" in token:
            base, exponent = token.split("**", 1)
            return int(base) ** int(exponent)
        if token.lower().startswith("0x"):
            return int(token, 16)
        return int(Decimal(token))
    except (InvalidOperation, ValueError, ZeroDivisionError):
        return None


def _function(surface: ContractSurface, name: str) -> FunctionSurface | None:
    for function in surface.functions:
        if function.name == name:
            return function
    return None


def _declared(surface: ContractSurface, name: str) -> str | None:
    for declared_name, value in surface.state_inits:
        if declared_name == name:
            return value
    for declared_name, value in surface.file_constants:
        if declared_name == name:
            return value
    return None


def _is_erc4626(surface: ContractSurface) -> bool:
    names = {f.name for f in surface.functions}
    has_total = "totalSupply" in names or "totalShares" in names or \
        "totalSupply" in surface.state_vars or "totalShares" in surface.state_vars
    return (
        "deposit" in names
        and "totalAssets" in names
        and ("convertToShares" in names or "convertToAssets" in names)
        and ("withdraw" in names or "redeem" in names)
        and has_total
    )


def _is_constant_product(surface: ContractSurface) -> bool:
    names = {f.name for f in surface.functions}
    return "swap" in names and (
        "getReserves" in names or "reserve0" in surface.state_vars
        or "reserve1" in surface.state_vars
    )


def _is_lending(surface: ContractSurface) -> bool:
    names = {f.name for f in surface.functions}
    has_collateral = any(n in names for n in (
        "liquidate", "repay", "depositCollateral", "supplyCollateral", "supply"))
    return "borrow" in names and has_collateral


def _is_orderbook(surface: ContractSurface) -> bool:
    names = {f.name for f in surface.functions}
    state = set(surface.state_vars)
    has_book = (
        "placeOrder" in names
        or any(key in state for key in ("asks", "bids", "askPrices", "bidPrices"))
        or "asks" in names or "bids" in names
    )
    has_trade = any(name in names for name in (
        "market_buy", "market_sell", "buy", "sell", "placeOrder"))
    return has_book and has_trade


def _is_staking(surface: ContractSurface) -> bool:
    names = {f.name for f in surface.functions}
    state = set(surface.state_vars)
    return ("stake" in names and "withdraw" in names
            and any(key in state for key in (
                "rewardRate", "reward_rate", "rewardPerTokenStored")))


def _is_bridge(surface: ContractSurface) -> bool:
    names = {f.name for f in surface.functions}
    state = set(surface.state_vars)
    has_lock = any(name in names for name in ("lock", "deposit", "sendMessage"))
    has_relay = any(name in names for name in (
        "relay", "execute", "receive", "mint", "release", "processMessage"))
    has_nonce = any(key in state for key in (
        "processed", "nonce", "consumed", "used", "processedMessages"))
    return has_lock and has_relay and has_nonce


def _is_mapper_bridge(surface: ContractSurface) -> bool:
    """A deposit/withdraw bridge that routes a message through a mapper.

    The whitechain shape: ``bridgeTokens``/``receiveTokens`` over a mapper and
    an ECDSA/daily-limit guard, rather than the ``lock``/``relay`` lock-and-mint
    names the primary detector expects.
    """
    names = {f.name for f in surface.functions}
    state = set(surface.state_vars)
    has_bridge = any(name in names for name in (
        "bridgeTokens", "bridge", "sendTokens", "transferTokens"))
    has_receive = any(name in names for name in (
        "receiveTokens", "receive", "releaseTokens", "mintTokens"))
    has_guard = (
        any(key in state for key in (
            "dailyLimit", "totalLocked", "processed", "nonce", "mapper",
            "Mapper", "mapId"))
        or any(name in names for name in (
            "setDailyLimit", "_checkAndUpdateDailyLimit", "_validateECDSA"))
    )
    return has_bridge and has_receive and has_guard


def _is_perp(surface: ContractSurface) -> bool:
    names = {f.name for f in surface.functions}
    state = set(surface.state_vars)
    has_open = any(name in names for name in (
        "openPosition", "open", "increasePosition"))
    has_close = any(name in names for name in (
        "closePosition", "close", "decreasePosition"))
    has_price = any(key in state for key in (
        "markPrice", "indexPrice", "fundingRate", "priceFeed", "oracle"))
    if not has_price:
        has_price = any(name in names for name in (
            "getMinPrice", "getMaxPrice", "getPrice", "getPrimaryPrice"))
    return has_open and has_close and has_price


def _is_governance(surface: ContractSurface) -> bool:
    names = {f.name for f in surface.functions}
    state = set(surface.state_vars)
    has_propose = "propose" in names
    has_vote = any(name in names for name in ("castVote", "vote"))
    has_execute = "execute" in names
    has_power = any(key in state for key in (
        "quorum", "quorumVotes", "votingPower", "totalSupply"))
    return has_propose and has_vote and has_execute and has_power


def classify(
    contracts: tuple[ContractSurface, ...], contract: str | None = None
) -> tuple[str, ContractSurface | None, str]:
    """Detect the venue class structurally, and fail closed on ambiguity."""
    candidates = [c for c in contracts if contract is None or c.name == contract]
    if not candidates:
        return UNKNOWN, None, f"no contract matched {contract!r}"
    matches_by_class: dict[str, list[ContractSurface]] = {}
    for protocol_class, detector in (
        (ERC4626, _is_erc4626),
        (CONSTANT_PRODUCT, _is_constant_product),
        (LENDING, _is_lending),
        (ORDERBOOK, _is_orderbook),
        (STAKING, _is_staking),
        (BRIDGE, _is_bridge),
        (BRIDGE, _is_mapper_bridge),
        (PERP, _is_perp),
        (GOVERNANCE, _is_governance),
    ):
        matches = [c for c in candidates if detector(c)]
        if matches:
            matches_by_class[protocol_class] = matches
    if len(matches_by_class) > 1:
        classes = ", ".join(sorted(matches_by_class))
        return UNKNOWN, None, f"ambiguous venue classes ({classes}); pass --contract"
    if matches_by_class:
        (protocol_class, matches), = matches_by_class.items()
        if len(matches) > 1:
            names = ", ".join(sorted(c.name for c in matches))
            return UNKNOWN, None, (
                f"ambiguous {protocol_class} candidates ({names}); pass --contract"
            )
        return protocol_class, matches[0], ""
    names = ", ".join(sorted(c.name for c in candidates))
    return UNKNOWN, candidates[0], f"no venue class matched ({names})"


def extract_erc4626(
    surface: ContractSurface,
) -> tuple[tuple[Parameter, ...], tuple[str, ...], tuple[str, ...]]:
    """Read the ERC-4626 model's parameters from the source; refuse to guess."""
    parameters: list[Parameter] = []
    defenses: list[str] = []
    missing: list[str] = []

    total_assets = _function(surface, "totalAssets")
    live_balance = False
    if total_assets is None:
        missing.append("totalAssets")
    else:
        live_balance = "balanceOf(address(this))" in _norm(total_assets.body)
        parameters.append(Parameter(
            "donation_inflatable", 1 if live_balance else 0, "totalAssets() body"))
        if not live_balance:
            defenses.append("stored-total-assets")

    virtual_shares = _parse_int(_declared(surface, "VIRTUAL_SHARES") or "")
    if virtual_shares:
        parameters.append(Parameter("virtual_shares", virtual_shares,
                                    "state_inits:VIRTUAL_SHARES"))
        defenses.append("virtual-shares")
    virtual_assets = _parse_int(_declared(surface, "VIRTUAL_ASSETS") or "")
    if virtual_assets:
        parameters.append(Parameter("virtual_assets", virtual_assets,
                                    "state_inits:VIRTUAL_ASSETS"))
        defenses.append("virtual-assets")

    deposit = _function(surface, "deposit")
    min_shares = 0
    if deposit is None:
        missing.append("deposit")
    else:
        body = _norm(deposit.body)
        if ("require(shares>0" in body or "require(shares!=0" in body
                or "require(shares>=1" in body):
            min_shares = 1
    if min_shares:
        parameters.append(Parameter("min_shares", min_shares, "deposit() guard"))
        defenses.append("min-shares")

    if _function(surface, "convertToShares") is None and \
            _function(surface, "convertToAssets") is None:
        missing.append("convertToShares|convertToAssets")

    return tuple(parameters), tuple(defenses), tuple(missing)


def extract_constant_product(
    surface: ContractSurface,
) -> tuple[tuple[Parameter, ...], tuple[str, ...], tuple[str, ...]]:
    """Read a constant-product pool's reserves and fee from declared literals."""
    parameters: list[Parameter] = []
    missing: list[str] = []
    reserve_x = _parse_int(_declared(surface, "reserve0") or _declared(surface, "reserveX") or "")
    reserve_y = _parse_int(_declared(surface, "reserve1") or _declared(surface, "reserveY") or "")
    fee_bps = _parse_int(
        _declared(surface, "FEE_BPS") or _declared(surface, "feeBps")
        or _declared(surface, "fee") or "")
    if reserve_x is None:
        missing.append("reserve0")
    else:
        parameters.append(Parameter("reserve_x", reserve_x, "state_inits:reserve0"))
    if reserve_y is None:
        missing.append("reserve1")
    else:
        parameters.append(Parameter("reserve_y", reserve_y, "state_inits:reserve1"))
    if fee_bps is None:
        missing.append("fee_bps")
    else:
        parameters.append(Parameter("fee_bps", fee_bps, "state_inits:FEE_BPS"))
    return tuple(parameters), (), tuple(missing)


def _resolve_oracle(
    contracts: tuple[ContractSurface, ...], market: ContractSurface
) -> tuple[ContractSurface | None, str]:
    """Find the one oracle contract in the tree; refuse zero or several."""
    oracles = []
    for candidate in contracts:
        if candidate is market:
            continue
        price = _function(candidate, "price")
        if price is None or price.declaration_only or len(price.params) != 1:
            continue
        oracles.append(candidate)
    if not oracles:
        return None, "no oracle contract with price(address) in the tree"
    if len(oracles) > 1:
        names = ", ".join(sorted(c.name for c in oracles))
        return None, f"ambiguous oracle contracts ({names})"
    return oracles[0], ""


def extract_lending(
    surface: ContractSurface, contracts: tuple[ContractSurface, ...]
) -> tuple[tuple[Parameter, ...], tuple[str, ...], tuple[str, ...]]:
    """Read the market's LTV and the oracle's type/parameters from source."""
    parameters: list[Parameter] = []
    defenses: list[str] = []
    missing: list[str] = []

    ltv_bps = _parse_int(
        _declared(surface, "LTV_BPS") or _declared(surface, "ltvBps")
        or _declared(surface, "LTV") or "")
    if ltv_bps is None:
        missing.append("ltv_bps")
    else:
        parameters.append(Parameter("ltv_bps", ltv_bps, "state_inits:LTV_BPS"))

    oracle, reason = _resolve_oracle(contracts, surface)
    if oracle is None:
        missing.append(f"oracle ({reason})" if reason else "oracle")
        return tuple(parameters), tuple(defenses), tuple(missing)

    price_fn = _function(oracle, "price")
    body = _norm(price_fn.body) if price_fn else ""
    spot = any(token in body for token in
               ("reserve0", "reserve1", "getReserves", "balanceOf"))
    if spot:
        defenses.append("spot-oracle")
        reserve_x = _parse_int(_declared(oracle, "reserve0") or "")
        reserve_y = _parse_int(_declared(oracle, "reserve1") or "")
        if reserve_x is None:
            missing.append("reserve0")
        else:
            parameters.append(Parameter("reserve_x", reserve_x,
                                        f"state_inits:{oracle.name}.reserve0"))
        if reserve_y is None:
            missing.append("reserve1")
        else:
            parameters.append(Parameter("reserve_y", reserve_y,
                                        f"state_inits:{oracle.name}.reserve1"))
        parameters.append(Parameter("oracle_spot", 1, f"{oracle.name}.price() body"))
    else:
        defenses.append("fixed-oracle")
        price = _parse_int(_declared(oracle, "twap") or _declared(oracle, "price") or "")
        if price is None:
            missing.append("price")
        else:
            parameters.append(Parameter("price", price, f"state_inits:{oracle.name}"))
        parameters.append(Parameter("oracle_spot", 0, f"{oracle.name}.price() body"))
    return tuple(parameters), tuple(defenses), tuple(missing)


def _declared_array(surface: ContractSurface, name: str) -> tuple[int, ...] | None:
    for state_name, value in surface.state_inits:
        if state_name != name:
            continue
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return None
        if not isinstance(parsed, list) or not parsed:
            return None
        try:
            return tuple(int(item) for item in parsed)
        except (TypeError, ValueError):
            return None
    return None


def extract_orderbook(
    surface: ContractSurface,
) -> tuple[tuple[Parameter, ...], tuple[str, ...], tuple[str, ...]]:
    """Read the book's levels from a declared array; runtime levels are missing."""
    parameters: list[Parameter] = []
    missing: list[str] = []
    for key, name in (("ask_prices", "askPrices"), ("ask_sizes", "askSizes"),
                      ("bid_prices", "bidPrices"), ("bid_sizes", "bidSizes")):
        values = _declared_array(surface, name)
        if values is None:
            missing.append(key)
        else:
            parameters.append(Parameter(key, values, f"state_inits:{name}"))
    return tuple(parameters), (), tuple(missing)


def build_orderbook_scenario(target: ModelTarget) -> Scenario:
    parameters = {p.name: p.value for p in target.parameters}
    asks = [
        {"price": int(price), "size": int(size)}
        for price, size in zip(parameters["ask_prices"], parameters["ask_sizes"])
    ]
    bids = [
        {"price": int(price), "size": int(size)}
        for price, size in zip(parameters["bid_prices"], parameters["bid_sizes"])
    ]
    first_price = asks[0]["price"]
    first_size = asks[0]["size"]
    return Scenario(
        venue=ORDERBOOK,
        state={"asks": asks, "bids": bids, "base": "base", "quote": "quote"},
        holdings={"quote": first_price * first_size, "base": 0},
        prices={"base": first_price, "quote": 1},
        steps=(
            Step("market_buy", {"amount": first_size}),
            Step("place_ask", {"price": first_price * 11 // 10, "size": first_size}),
            Step("victim_buy", {"amount": first_size * 3}),
        ),
    )


def _declared_int(surface: ContractSurface, name: str) -> int | None:
    for state_name, value in surface.state_inits:
        if state_name == name:
            try:
                return int(value)
            except (TypeError, ValueError):
                return None
    return None


def extract_staking(
    surface: ContractSurface,
) -> tuple[tuple[Parameter, ...], tuple[str, ...], tuple[str, ...]]:
    parameters: list[Parameter] = []
    missing: list[str] = []
    for key, name in (("reward_rate", "rewardRate"), ("total_staked", "totalStaked")):
        value = _declared_int(surface, name)
        if value is None:
            missing.append(key)
        else:
            parameters.append(Parameter(key, value, f"state_inits:{name}"))
    stake = next((f for f in surface.functions if f.name == "stake"), None)
    guarded = stake is not None and any(
        token in stake.body for token in ("updateReward", "_updateReward"))
    parameters.append(Parameter("guarded", 1 if guarded else 0, "stake body"))
    total = next((p.value for p in parameters if p.name == "total_staked"), None)
    if total is not None:
        parameters.append(Parameter("stake_amount", max(int(total) * 1000, 1),
                                    "attacker capital"))
    return tuple(parameters), (), tuple(missing)


def build_staking_scenario(target: ModelTarget) -> Scenario:
    parameters = {p.name: p.value for p in target.parameters}
    total = int(parameters["total_staked"])
    return Scenario(
        venue=STAKING,
        state={
            "reward_rate": int(parameters["reward_rate"]),
            "total_staked": total,
            "period_finish": 1000,
            "last_update_time": 0,
            "reward_per_token_stored": 0,
            "balances": {"victim": total},
            "user_reward_per_token_paid": {"victim": 0},
            "rewards": {},
            "now": 0,
            "guarded": bool(parameters["guarded"]),
            "base": "base",
            "quote": "quote",
        },
        holdings={"base": int(parameters["stake_amount"]), "quote": 0},
        prices={"base": 1, "quote": 1},
        steps=(
            Step("advance_time", {"seconds": 100}),
            Step("stake", {"amount": int(parameters["stake_amount"])}),
            Step("get_reward", {}),
            Step("withdraw", {"amount": int(parameters["stake_amount"])}),
        ),
    )


def extract_bridge(
    surface: ContractSurface,
) -> tuple[tuple[Parameter, ...], tuple[str, ...], tuple[str, ...]]:
    parameters: list[Parameter] = []
    missing: list[str] = []
    locked = _declared_int(surface, "totalLocked")
    if locked is None:
        missing.append("total_locked")
    else:
        parameters.append(Parameter("total_locked", locked, "state_inits:totalLocked"))
    relay = None
    for preferred in (
        ("bridgeTokens", "bridge", "sendTokens", "transferTokens"),
        ("relay", "execute", "processMessage"),
        ("receive", "mint", "release"),
    ):
        relay = next((f for f in surface.functions if f.name in preferred), None)
        if relay is not None:
            break
    body = _reachable_body(surface, relay) if relay is not None else ""
    guarded = any(token in body for token in (
        "processed", "nonce", "consumed", "used",
        "_validateECDSA", "_checkAndUpdateDailyLimit", "dailyLimit", "mapId"))
    parameters.append(Parameter("guarded", 1 if guarded else 0, "relay body"))
    if locked is not None:
        parameters.append(Parameter("amount", max(int(locked) // 10, 1),
                                    "attacker lock"))
    return tuple(parameters), (), tuple(missing)


def build_bridge_scenario(target: ModelTarget) -> Scenario:
    parameters = {p.name: p.value for p in target.parameters}
    amount = int(parameters["amount"])
    return Scenario(
        venue=BRIDGE,
        state={"source_locked": int(parameters["total_locked"]),
               "dest_supply": 0, "processed": [],
               "guarded": bool(parameters["guarded"]),
               "base": "base", "quote": "quote"},
        holdings={"base": amount, "quote": 0},
        prices={"base": 1, "quote": 1},
        steps=(Step("lock", {"amount": amount}),
               Step("relay", {"message": "m1", "amount": amount}),
               Step("relay", {"message": "m1", "amount": amount})),
    )


def _reachable_body(
    surface: ContractSurface, start: FunctionSurface, depth: int = 3
) -> str:
    """The bodies of ``start`` and the internal functions it reaches, to ``depth``.

    A guard is often one call away (``castVote -> castVoteInternal ->
    getPriorVotes``); reading only the entry function's body misses it and reads
    a guarded contract as vulnerable. The walk is bounded so a deep call chain
    is not followed forever.
    """
    seen = {start.name}
    frontier = [start]
    text = start.body
    for _ in range(depth):
        next_frontier: list[FunctionSurface] = []
        for fn in frontier:
            for callee in surface.functions:
                if callee.name in seen:
                    continue
                if re.search(rf"\b{re.escape(callee.name)}\b", fn.body):
                    seen.add(callee.name)
                    next_frontier.append(callee)
                    text += "\n" + callee.body
        if not next_frontier:
            break
        frontier = next_frontier
    return text


def extract_perp(
    surface: ContractSurface,
) -> tuple[tuple[Parameter, ...], tuple[str, ...], tuple[str, ...]]:
    parameters: list[Parameter] = []
    missing: list[str] = []
    for key, name in (("index_price", "indexPrice"), ("funding_rate", "fundingRate")):
        value = _declared_int(surface, name)
        if value is None:
            missing.append(key)
        else:
            parameters.append(Parameter(key, value, f"state_inits:{name}"))
    mark = _declared_int(surface, "markPrice")
    if mark is not None:
        parameters.append(Parameter("mark_price", mark, "state_inits:markPrice"))
    open_fn = next((f for f in surface.functions if f.name in (
        "openPosition", "open", "increasePosition")), None)
    body = _reachable_body(surface, open_fn) if open_fn is not None else ""
    index_tokens = ("indexPrice", "priceFeed", "oracle",
                    "getMinPrice", "getMaxPrice", "getPrice")
    guarded = any(token in body for token in index_tokens)
    parameters.append(Parameter("guarded", 1 if guarded else 0, "open body"))
    return tuple(parameters), (), tuple(missing)


def build_perp_scenario(target: ModelTarget) -> Scenario:
    parameters = {p.name: p.value for p in target.parameters}
    index = int(parameters["index_price"])
    delta = max(index // 10, 1)
    return Scenario(
        venue=PERP,
        state={"mark_price": int(parameters.get("mark_price", index)),
               "index_price": index,
               "funding_rate": int(parameters.get("funding_rate", 0)),
               "guarded": bool(parameters["guarded"]),
               "quote": "quote"},
        holdings={"quote": delta},
        prices={"quote": 1},
        steps=(Step("push", {"delta": delta}),
               Step("open", {"size": -10}),
               Step("revert", {}),
               Step("close", {})),
    )


def extract_governance(
    surface: ContractSurface,
) -> tuple[tuple[Parameter, ...], tuple[str, ...], tuple[str, ...]]:
    parameters: list[Parameter] = []
    missing: list[str] = []
    for key, name in (("quorum", "quorum"), ("proposal_value", "proposalValue")):
        value = _declared_int(surface, name)
        if value is None:
            missing.append(key)
        else:
            parameters.append(Parameter(key, value, f"state_inits:{name}"))
    vote_fn = next((f for f in surface.functions if f.name in ("castVote", "vote")), None)
    body = _reachable_body(surface, vote_fn) if vote_fn is not None else ""
    guarded = any(
        token in body for token in (
            "getPriorVotes", "snapshot", "checkpoints", "getPastVotes"))
    parameters.append(Parameter("guarded", 1 if guarded else 0, "vote body"))
    return tuple(parameters), (), tuple(missing)


def build_governance_scenario(target: ModelTarget) -> Scenario:
    parameters = {p.name: p.value for p in target.parameters}
    quorum = int(parameters["quorum"])
    return Scenario(
        venue=GOVERNANCE,
        state={"balances": {}, "quorum": quorum,
               "proposal_value": int(parameters["proposal_value"]),
               "guarded": bool(parameters["guarded"]),
               "quote": "quote"},
        holdings={"quote": 0},
        prices={"quote": 1},
        steps=(Step("propose", {}),
               Step("flash_loan", {"amount": quorum}),
               Step("vote", {}),
               Step("execute", {}),
               Step("repay", {"amount": quorum})),
    )


def build_lending_scenario(target: ModelTarget) -> Scenario:
    parameters = {p.name: p.value for p in target.parameters}
    spot = bool(parameters.get("oracle_spot", 0))
    ltv_bps = parameters["ltv_bps"]
    if spot:
        reserve_x = parameters["reserve_x"]
        reserve_y = parameters["reserve_y"]
        collateral = reserve_x * 10
        flashloan = reserve_y
        state = {
            "oracle": "spot", "price": 10**18, "ltv_bps": ltv_bps,
            "pool": {"reserve_x": reserve_x, "reserve_y": reserve_y, "fee_bps": 30},
            "collateral_asset": "x", "debt_asset": "y",
        }
    else:
        collateral = 10**21
        flashloan = 10**20
        state = {
            "oracle": "fixed", "price": parameters.get("price", 10**18),
            "ltv_bps": ltv_bps, "collateral_asset": "x", "debt_asset": "y",
        }
    steps = [
        Step("supply_collateral", {"amount": collateral}),
        Step("flashloan", {"asset": "y", "amount": flashloan}),
    ]
    if spot:
        steps.append(Step("swap", {"direction": "y->x", "amount": "all"}))
    steps.append(Step("borrow", {"amount": collateral * 3 // 2}))
    return Scenario(
        venue=LENDING,
        state=state,
        holdings={"x": collateral},
        prices={"x": 1, "y": 1, "collateral": 1},
        steps=tuple(steps),
    )


def build_constant_product_scenario(target: ModelTarget) -> Scenario:
    parameters = {p.name: p.value for p in target.parameters}
    reserve_x = parameters["reserve_x"]
    reserve_y = parameters["reserve_y"]
    fee_bps = parameters["fee_bps"]
    size = max(reserve_x // 10, 1)
    return Scenario(
        venue=CONSTANT_PRODUCT,
        state={"reserve_x": reserve_x, "reserve_y": reserve_y, "fee_bps": fee_bps},
        holdings={"x": size},
        prices={"x": 1, "y": 1},
        steps=(
            Step("swap", {"direction": "x->y", "amount": "all"}),
            Step("victim_swap", {"direction": "x->y", "amount": size}),
            Step("swap", {"direction": "y->x", "amount": "all"}),
        ),
    )


def model_contracts(
    contracts: tuple[ContractSurface, ...],
    contract: str | None = None,
    path: str = "",
) -> ModelTarget:
    protocol_class, surface, reason = classify(contracts, contract)
    if surface is None:
        return ModelTarget(contract or "", path, UNKNOWN, detail=reason)
    if protocol_class == ERC4626:
        parameters, defenses, missing = extract_erc4626(surface)
        return ModelTarget(surface.name, surface.path, protocol_class,
                           parameters, defenses, missing)
    if protocol_class == CONSTANT_PRODUCT:
        parameters, defenses, missing = extract_constant_product(surface)
        return ModelTarget(surface.name, surface.path, protocol_class,
                           parameters, defenses, missing)
    if protocol_class == LENDING:
        parameters, defenses, missing = extract_lending(surface, contracts)
        return ModelTarget(surface.name, surface.path, protocol_class,
                           parameters, defenses, missing)
    if protocol_class == ORDERBOOK:
        parameters, defenses, missing = extract_orderbook(surface)
        return ModelTarget(surface.name, surface.path, protocol_class,
                           parameters, defenses, missing)
    if protocol_class == STAKING:
        parameters, defenses, missing = extract_staking(surface)
        return ModelTarget(surface.name, surface.path, protocol_class,
                           parameters, defenses, missing)
    if protocol_class == BRIDGE:
        parameters, defenses, missing = extract_bridge(surface)
        return ModelTarget(surface.name, surface.path, protocol_class,
                           parameters, defenses, missing)
    if protocol_class == PERP:
        parameters, defenses, missing = extract_perp(surface)
        return ModelTarget(surface.name, surface.path, protocol_class,
                           parameters, defenses, missing)
    if protocol_class == GOVERNANCE:
        parameters, defenses, missing = extract_governance(surface)
        return ModelTarget(surface.name, surface.path, protocol_class,
                           parameters, defenses, missing)
    detail = reason or f"{protocol_class} is recognised but not modelled yet"
    return ModelTarget(surface.name, surface.path, protocol_class, detail=detail)


def contracts_from_source(path: str) -> tuple[ContractSurface, ...]:
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(path)
    files = sorted(root.rglob("*.sol")) if root.is_dir() else [root]
    contracts: list[ContractSurface] = []
    for file in files:
        contracts.extend(scan_source(file.read_text(encoding="utf-8", errors="replace"),
                                     str(file)))
    return tuple(contracts)


def model_source(path: str, contract: str | None = None) -> ModelTarget:
    return model_contracts(contracts_from_source(path), contract, str(path))


def build_erc4626_scenario(target: ModelTarget) -> Scenario:
    parameters = {p.name: p.value for p in target.parameters}
    return Scenario(
        venue=ERC4626,
        state={
            "asset": "asset",
            "total_assets": 0,
            "total_shares": 0,
            "virtual_shares": parameters.get("virtual_shares", 0),
            "virtual_assets": parameters.get("virtual_assets", 0),
            "min_shares": parameters.get("min_shares", 0),
        },
        holdings={"asset": 10**19 + 1},
        prices={"asset": 1},
        steps=(
            Step("deposit", {"amount": 1}),
            Step("donate", {"amount": 10**19}),
            Step("victim_deposit", {"amount": 10**19}),
            Step("redeem", {}),
        ),
    )


def _run_erc4626(target: ModelTarget) -> ModelRun:
    primitive = "erc4626:first-depositor-donation"
    if target.missing:
        return ModelRun(target, primitive, INCOMPLETE,
                        "missing " + ", ".join(target.missing))
    parameters = {p.name: p.value for p in target.parameters}
    if not parameters.get("donation_inflatable", 0):
        return ModelRun(target, primitive, NOT_APPLICABLE,
                        "totalAssets() is a stored scalar, so a direct donation does "
                        "not move the share price")
    scenario = build_erc4626_scenario(target)
    result = run_scenario(scenario)
    return ModelRun(target, primitive, result.verdict,
                    f"net {result.net} {result.unit}", scenario, result)


def _run_constant_product(target: ModelTarget) -> ModelRun:
    primitive = "constant_product:sandwich"
    if target.missing:
        return ModelRun(target, primitive, INCOMPLETE,
                        "missing " + ", ".join(target.missing))
    scenario = build_constant_product_scenario(target)
    result = run_scenario(scenario)
    return ModelRun(target, primitive, result.verdict,
                    f"net {result.net} {result.unit}", scenario, result)


def _run_lending(target: ModelTarget) -> ModelRun:
    primitive = "lending:spot-oracle-pump"
    if target.missing:
        return ModelRun(target, primitive, INCOMPLETE,
                        "missing " + ", ".join(target.missing))
    scenario = build_lending_scenario(target)
    result = run_scenario(scenario)
    return ModelRun(target, primitive, result.verdict,
                    f"net {result.net} {result.unit}", scenario, result)


def _run_orderbook(target: ModelTarget) -> ModelRun:
    primitive = "orderbook:front-run"
    if target.missing:
        return ModelRun(
            target, primitive, INCOMPLETE,
            "missing " + ", ".join(target.missing)
            + " (order-book levels are runtime data unless declared)")
    scenario = build_orderbook_scenario(target)
    result = run_scenario(scenario)
    return ModelRun(target, primitive, result.verdict,
                    f"net {result.net} {result.unit}", scenario, result)


def _run_staking(target: ModelTarget) -> ModelRun:
    primitive = "staking:flash-stake"
    if target.missing:
        return ModelRun(
            target, primitive, INCOMPLETE,
            "missing " + ", ".join(target.missing)
            + " (the reward rate and total staked are runtime data unless declared)")
    scenario = build_staking_scenario(target)
    result = run_scenario(scenario)
    return ModelRun(target, primitive, result.verdict,
                    f"net {result.net} {result.unit}", scenario, result)


def _run_bridge(target: ModelTarget) -> ModelRun:
    primitive = "bridge:message-replay"
    if target.missing:
        return ModelRun(
            target, primitive, INCOMPLETE,
            "missing " + ", ".join(target.missing)
            + " (the locked backing is runtime data unless declared)")
    scenario = build_bridge_scenario(target)
    result = run_scenario(scenario)
    return ModelRun(target, primitive, result.verdict,
                    f"net {result.net} {result.unit}", scenario, result)


def _run_perp(target: ModelTarget) -> ModelRun:
    primitive = "perp:mark-price-push"
    if target.missing:
        return ModelRun(
            target, primitive, INCOMPLETE,
            "missing " + ", ".join(target.missing)
            + " (the index price and funding rate are runtime data unless declared)")
    scenario = build_perp_scenario(target)
    result = run_scenario(scenario)
    return ModelRun(target, primitive, result.verdict,
                    f"net {result.net} {result.unit}", scenario, result)


def _run_governance(target: ModelTarget) -> ModelRun:
    primitive = "governance:flash-loan-vote"
    if target.missing:
        return ModelRun(
            target, primitive, INCOMPLETE,
            "missing " + ", ".join(target.missing)
            + " (the quorum and proposal value are runtime data unless declared)")
    scenario = build_governance_scenario(target)
    result = run_scenario(scenario)
    return ModelRun(target, primitive, result.verdict,
                    f"net {result.net} {result.unit}", scenario, result)


def run_target(target: ModelTarget) -> ModelRun:
    if target.protocol_class == ERC4626:
        return _run_erc4626(target)
    if target.protocol_class == CONSTANT_PRODUCT:
        return _run_constant_product(target)
    if target.protocol_class == LENDING:
        return _run_lending(target)
    if target.protocol_class == ORDERBOOK:
        return _run_orderbook(target)
    if target.protocol_class == STAKING:
        return _run_staking(target)
    if target.protocol_class == BRIDGE:
        return _run_bridge(target)
    if target.protocol_class == PERP:
        return _run_perp(target)
    if target.protocol_class == GOVERNANCE:
        return _run_governance(target)
    if target.protocol_class == UNKNOWN:
        return ModelRun(target, "venue", UNMODELLED,
                        target.detail or "no venue class matched")
    return ModelRun(target, "venue", UNMODELLED,
                    target.detail or f"{target.protocol_class} is not modelled yet")


def run_model_targets(
    target: ModelTarget, control: ModelTarget | None = None
) -> ModelResult:
    target_run = run_target(target)
    control_run = run_target(control) if control is not None else None
    if target_run.status == PROFITABLE:
        if control_run is None:
            verdict = LEAD_UNCONTROLLED
        elif control_run.status == UNPROFITABLE:
            verdict = LEAD
        elif control_run.status == PROFITABLE:
            verdict = CONTROL_ALSO_VULNERABLE
        else:
            verdict = LEAD_UNCONTROLLED
    elif target_run.status == UNPROFITABLE:
        verdict = NO_LEAD
    elif target_run.status == NOT_APPLICABLE:
        verdict = NOT_APPLICABLE
    elif target_run.status == INCOMPLETE:
        verdict = INCOMPLETE
    else:
        verdict = UNMODELLED
    return ModelResult(target_run, control_run, verdict)


def run_model(
    source: str,
    contract: str | None = None,
    control_source: str | None = None,
    control_contract: str | None = None,
) -> ModelResult:
    target = model_source(source, contract)
    control = None
    if control_source:
        control = model_source(control_source, control_contract or contract)
    return run_model_targets(target, control)
