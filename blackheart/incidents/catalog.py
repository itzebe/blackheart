"""Historical exploit styles, mapped to the executable model that replays them.

The registry holds the *pairs*; this catalogue holds the *history*. Each entry
names a real incident or a documented style, the shape it exploited, and the
registered vulnerable/guarded target that replays that shape. ``blackheart
incidents coverage`` reports any objective category with no entry, and
``tests/test_incidents.py`` fails if an entry names a target, primitive or scan
rule that does not exist -- so the catalogue cannot claim a replay it cannot run.

A catalogue entry is a **representative of the class**, never a claim that a
given deployment is vulnerable. The ``limit`` field states what the model does
not cover, because a replay that hides its limit is a lie about its reach.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Incident:
    """One historical incident or documented style, and its replayable model."""

    id: str
    name: str
    year: int
    category: str
    #: ``historical`` for a named incident, ``class`` for a documented style with
    #: no single incident behind it.
    kind: str
    shape: str
    #: The registered vulnerable target that replays the shape.
    target: str
    #: Its guarded control.
    guarded: str
    #: A manipulation primitive id, when one names the mechanism ("" if none).
    primitive: str
    #: A source scan rule id, when one flags the shape ("" if none).
    rule: str
    #: What the model does *not* prove.
    limit: str


INCIDENTS: tuple[Incident, ...] = (
    # -- reentrancy --------------------------------------------------------- #
    Incident(
        "dao-2016", "The DAO", 2016, "callback-reentrancy", "historical",
        "withdraw pays the caller before it debits, and the callback re-enters "
        "to withdraw again",
        "callback-reentrancy", "callback-guarded", "reentrancy", "",
        "one contract and one callback; a cross-contract re-entry needs the "
        "protocol composition",
    ),
    Incident(
        "curve-2023-vyper", "Curve pools (Vyper lock)", 2023,
        "callback-reentrancy", "historical",
        "a reentrancy lock shared across functions by a compiler bug lets a "
        "second entry point run while the first is mid-call",
        "cross-function-reentrancy", "cross-function-reentrancy-guarded",
        "reentrancy", "",
        "the lock is modelled as shared state; the compiler defect itself is not",
    ),
    Incident(
        "readonly-reentrancy-2023", "Read-only reentrancy", 2023,
        "callback-reentrancy", "historical",
        "a view is read while the pool is inconsistent, so a consumer prices an "
        "asset that does not exist yet",
        "readonly-reentrancy", "readonly-reentrancy-guarded", "reentrancy", "",
        "the consumer is modelled as a state read; a real deployment's read path "
        "is not",
    ),
    Incident(
        "transient-guard-2024", "Transient-storage guards (EIP-1153)", 2024,
        "callback-reentrancy", "class",
        "a reentrancy guard in transient storage released before the external "
        "call returns, so the callback re-enters",
        "transient-guard-reentry", "transient-guard-reentry-guarded",
        "transient-guard-bypass", "sol-transient-guard",
        "the callback is a declared input on the call, not a second actor",
    ),

    # -- oracle and price manipulation -------------------------------------- #
    Incident(
        "bzx-2020", "bZx", 2020, "oracle-manipulation", "historical",
        "a flash loan moves the spot price a lending market reads as collateral "
        "value",
        "lending-oracle", "lending-oracle-guarded", "oracle-manipulation", "",
        "the oracle is modelled as a manipulable read; the real feed is not",
    ),
    Incident(
        "harvest-2020", "Harvest Finance", 2020, "oracle-manipulation",
        "historical",
        "a Curve pool's virtual price is moved and the protocol prices shares "
        "from it",
        "cross-contract-oracle", "cross-contract-oracle-guarded",
        "oracle-manipulation", "",
        "one consumer and one pool; a multi-hop route is not modelled",
    ),
    Incident(
        "mango-2022", "Mango Markets", 2022, "oracle-manipulation", "historical",
        "the attacker moves the price of its own collateral on a thin market and "
        "borrows against it",
        "lending-oracle", "lending-oracle-guarded", "oracle-manipulation", "",
        "liquidity depth is a declared value, not a market model",
    ),
    Incident(
        "bonq-2023", "BonqDAO", 2023, "oracle-manipulation", "historical",
        "an oracle is written with an attacker-chosen price and the protocol "
        "mints against it",
        "oracle-staleness", "oracle-staleness-guarded", "oracle-manipulation", "",
        "the write path is modelled; the oracle's own access control is not",
    ),
    Incident(
        "kyberswap-2023", "KyberSwap Elastic", 2023, "oracle-manipulation",
        "historical",
        "a swap across tick ranges moves the spot a consumer prices collateral "
        "from",
        "tick-range-manipulation", "tick-range-manipulation-guarded",
        "tick-price-read", "sol-tick-oracle",
        "a two-asset constant-product stand-in for concentrated liquidity; the "
        "tick bitmap itself is not modelled",
    ),
    Incident(
        "sequencer-2023", "L2 sequencer downtime", 2023, "oracle-manipulation",
        "class",
        "a price is read with no sequencer uptime feed, so a liquidation runs on "
        "a value from before the downtime",
        "sequencer-stale-price", "sequencer-stale-price-guarded",
        "stale-sequencer-price", "sol-sequencer-uptime",
        "uptime and heartbeat are declared values, not a live feed",
    ),
    Incident(
        "hyusd-2025", "hyUSD / Hylo", 2025, "oracle-manipulation", "historical",
        "a share claim is credited at the rate the protocol last stored while a "
        "flash loan moves the live rate; the existing holders absorb the gap",
        "stake-rate-gap", "stake-rate-gap-guarded", "flash-loan-rate-gap",
        "sol-stored-rate-settlement",
        "the stake pool's own accounting is fixed; a rate from an external "
        "oracle needs its own reading",
    ),
    Incident(
        "hylo-valuation-2025", "Hylo (the financial model, not the code)", 2025,
        "accounting-manipulation", "historical",
        "the protocol paid for hyloSOL at one exchange rate and valued it on its "
        "books at another; neither rate was stale and no external price had to "
        "move, so the difference came out of the Earn Pool depositors on every "
        "round trip",
        "valuation-inconsistency", "valuation-inconsistency-guarded",
        "dual-valuation-loop", "",
        "the model fixes the pool's own accounting; a protocol that values "
        "through an external oracle needs its own reading of that oracle",
    ),
    Incident(
        "omnipair-feedback-2026", "Omnipair", 2026, "oracle-manipulation",
        "historical",
        "liquidations execute into the pool whose reserves price swaps, so the "
        "mechanism moves the price it settles at and can liquidate a position the "
        "external price never made unsafe",
        "mechanism-feedback", "mechanism-feedback-guarded",
        "liquidation-feedback", "",
        "one pool and one borrower; a venue with several pools, a TWAP or an "
        "external auction needs its own reading",
    ),

    # -- accounting and share pricing --------------------------------------- #
    Incident(
        "euler-2023", "Euler Finance", 2023, "accounting-manipulation",
        "historical",
        "a donation makes a leveraged position liquidatable, and the attacker is "
        "the liquidator",
        "self-liquidation", "self-liquidation-guarded", "donation-inflation", "",
        "the liquidation bonus is a declared value",
    ),
    Incident(
        "pickle-2020", "Pickle Finance", 2020, "accounting-manipulation",
        "historical",
        "a swap path inside the withdrawal lets the attacker move the share "
        "price against the vault",
        "amm-first-depositor-donation", "amm-first-depositor-donation-guarded",
        "first-depositor", "",
        "the jar and the swap are modelled as one target",
    ),
    Incident(
        "hundred-2023", "Hundred Finance", 2023, "rounding-precision",
        "historical",
        "an empty market's exchange rate is inflated by a donation and the first "
        "borrower takes the difference",
        "amm-first-depositor-donation", "amm-first-depositor-donation-guarded",
        "first-depositor", "",
        "one market; a cross-market loop is not modelled",
    ),
    Incident(
        "radiant-2024", "Radiant Capital", 2024, "rounding-precision",
        "historical",
        "rounding in a liquidity index lets repeated small withdrawals take more "
        "than was deposited",
        "rounding-precision", "rounding-guarded", "rounding-direction", "",
        "the index is modelled as integer arithmetic; a real index's scale is not",
    ),
    Incident(
        "sonne-2024", "Sonne Finance", 2024, "rounding-precision", "historical",
        "a rounding error in the borrow index is compounded across markets",
        "rounding-fee-ceil", "rounding-fee-ceil-guarded", "interest-rounding", "",
        "the compounding path is bounded to the modelled operations",
    ),
    Incident(
        "platypus-2023", "Platypus Finance", 2023, "accounting-manipulation",
        "historical",
        "a flash deposit and withdraw breaks the stableswap invariant the "
        "protocol trusts",
        "amm-slippage", "amm-guarded", "oracle-manipulation", "",
        "the invariant is a constant-product stand-in",
    ),
    Incident(
        "apechain-2025", "ApeChain", 2025, "unbacked-debt", "historical",
        "a native-yield module mints supply no reserve backs, then the bridge "
        "credits the destination for it",
        "native-yield-mint", "native-yield-mint-guarded",
        "unbacked-native-mint", "sol-native-yield-mint",
        "the source side only; the destination leg is a separate model",
    ),
    Incident(
        "apechain-2025-bridge", "ApeChain (far side)", 2025,
        "cross-chain-replay", "historical",
        "the source mints unbacked supply, the bridge moves real reserve out with "
        "the unbacked burn, and the destination pays its own reserve for it",
        "bridge-remote-credit", "bridge-remote-credit-guarded",
        "unverified-bridge-message", "sol-bridge-proof",
        "two chains in one model; a real bridge's message layer is not",
    ),

    # -- access control and proxies ----------------------------------------- #
    Incident(
        "parity-2017-wallet", "Parity multisig wallet", 2017, "access-control",
        "historical",
        "an unprotected initializer makes any caller the owner of the wallet",
        "proxy-initializer", "proxy-guarded", "one-shot-init", "",
        "the proxy and the implementation are modelled as one target",
    ),
    Incident(
        "parity-2017-library", "Parity library freeze", 2017, "access-control",
        "historical",
        "anyone can call a selfdestruct on a shared library and freeze every "
        "proxy that delegates to it",
        "proxy-selfdestruct", "proxy-selfdestruct-guarded",
        "delegatecall-confusion", "",
        "the freeze is modelled as a state write; the follow-on outage is not",
    ),
    Incident(
        "socket-2024", "Socket", 2024, "auth-bypass", "historical",
        "a route is approved without validating the calldata it will execute",
        "arbitrary-call", "arbitrary-call-guarded", "delegatecall-confusion", "",
        "the arbitrary call is a declared target, not a live calldata payload",
    ),
    Incident(
        "lifi-2024", "LI.FI", 2024, "auth-bypass", "historical",
        "an arbitrary call in a swap target spends the user's standing approval",
        "arbitrary-call", "arbitrary-call-guarded", "allowance-reuse", "",
        "the approval is a declared value",
    ),
    Incident(
        "eip7702-2025", "EIP-7702 delegation drains", 2025, "access-control",
        "class",
        "a delegation gives a contract code execution in the EOA's context, so "
        "the delegate spends the balance with no per-transaction consent",
        "eip7702-delegation-drain", "eip7702-delegation-drain-guarded",
        "delegation-drain", "sol-7702-delegate-execute",
        "the consent model is one grant; a real wallet's signing UI is not",
    ),

    # -- replay and signatures ---------------------------------------------- #
    Incident(
        "aa-paymaster-2024", "ERC-4337 paymaster drains", 2024,
        "replay-forgery", "class",
        "a paymaster validates a user operation and pays it again because the "
        "nonce is never consumed",
        "aa-paymaster-replay", "aa-paymaster-replay-guarded",
        "paymaster-replay", "sol-paymaster-nonce",
        "one paymaster and one bundler; the EntryPoint's own nonce is not modelled",
    ),
    Incident(
        "permit-replay-2021", "Permit replay", 2021, "replay-forgery", "class",
        "a signed permit is submitted twice because the nonce is not consumed",
        "permit-replay", "permit-guarded", "signature-replay", "",
        "one token; a cross-chain domain is a separate pair",
    ),
    Incident(
        "cross-chain-replay-2022", "Cross-chain signature replay", 2022,
        "cross-chain-replay", "class",
        "a signature valid on one chain is replayed on another because the "
        "domain does not bind the chain id",
        "cross-chain-signature-replay", "cross-chain-signature-replay-guarded",
        "signature-domain", "",
        "two chain ids as declared values",
    ),

    Incident(
        "proxy-upgrade-2022", "Unguarded proxy upgrade", 2022,
        "privilege-escalation", "class",
        "the upgrade entry point has no owner check, so any caller replaces the "
        "implementation",
        "proxy-unguarded-upgrade", "proxy-unguarded-upgrade-guarded",
        "delegatecall-confusion", "",
        "the implementation swap is modelled as a state write; the payload is not",
    ),
    Incident(
        "signature-malleability-2022", "Signature malleability", 2022,
        "signature-bypass", "class",
        "the same signature is accepted in a second encoding, so a one-time "
        "authorisation is used twice",
        "signature-malleability", "signature-malleability-guarded",
        "signature-domain", "",
        "the encodings are declared values; a real ECDSA library is not modelled",
    ),
    Incident(
        "self-transfer-2021", "Self-transfer state inconsistency", 2021,
        "state-inconsistency", "class",
        "a transfer to oneself debits and credits in an order that leaves the "
        "ledger inconsistent",
        "erc20-self-transfer", "erc20-self-transfer-guarded", "", "",
        "one token ledger; an event consumer's view is not modelled",
    ),
    Incident(
        "cross-contract-callback-2022", "Cross-contract callback", 2022,
        "cross-contract", "class",
        "a protocol trusts a callback from a contract it does not check, so a "
        "third party drives the flow",
        "cross-contract-oracle", "cross-contract-oracle-guarded",
        "oracle-manipulation", "",
        "one consumer and one provider; a three-protocol route is not modelled",
    ),

    # -- bridges ------------------------------------------------------------- #
    Incident(
        "poly-2021", "Poly Network", 2021, "cross-chain-replay", "historical",
        "the verifier accepts a crafted cross-chain message and releases the "
        "reserve",
        "cross-chain-replay", "cross-chain-guarded", "signature-domain", "",
        "the verifier is a declared predicate; the relay is not",
    ),
    Incident(
        "wormhole-2022", "Wormhole", 2022, "cross-chain-replay", "historical",
        "a signature-verification bypass credits wrapped tokens that no reserve "
        "backs",
        "bridge-message-spoof", "bridge-message-spoof-guarded",
        "unverified-bridge-message", "sol-bridge-proof",
        "the proof is a declared tuple (chain, root, value); a real guardian set "
        "is not modelled",
    ),
    Incident(
        "nomad-2022", "Nomad", 2022, "cross-chain-replay", "historical",
        "a zero root is treated as already proven, so any message is credited",
        "bridge-message-spoof", "bridge-message-spoof-guarded",
        "unverified-bridge-message", "sol-bridge-proof",
        "same model as Wormhole; the two differ in the proof defect, which the "
        "guarded control covers together",
    ),

    # -- governance ---------------------------------------------------------- #
    Incident(
        "beanstalk-2022", "Beanstalk Farms", 2022, "governance-manipulation",
        "historical",
        "a flash loan buys the votes to pass an emergency proposal in one "
        "transaction",
        "flashloan-governance", "flashloan-governance-guarded",
        "governance-flashloan", "",
        "voting power is modelled as a balance snapshot; the proposal lifecycle "
        "is bounded",
    ),
    Incident(
        "governance-timelock-2022", "Governance without a timelock", 2022,
        "governance-manipulation", "class",
        "a passed proposal executes in the same transaction, so no one can exit",
        "governance-no-timelock", "governance-no-timelock-guarded", "", "",
        "the timelock is a declared delay",
    ),

    # -- DoS, information, storage, tokens ----------------------------------- #
    Incident(
        "dos-griefing-2022", "Griefing DoS", 2022, "denial-of-service", "class",
        "a state write an attacker can trigger blocks every other user's path",
        "griefing-dos", "griefing-guarded", "", "",
        "gas is not modelled; the block is a state predicate",
    ),
    Incident(
        "info-disclosure-2023", "On-chain information disclosure", 2023,
        "info-disclosure", "class",
        "a getter or an event exposes a value the caller should not read",
        "info-disclosure", "info-guarded", "", "",
        "what a third party can learn off-chain is not modelled",
    ),
    Incident(
        "storage-collision-2022", "Storage collision", 2022, "storage-collision",
        "class",
        "an implementation or a second facet writes a slot the proxy relies on",
        "storage-collision", "storage-guarded", "storage-collision", "",
        "slot layout is declared, not compiled",
    ),
    Incident(
        "decimals-mismatch-2021", "Decimals mismatch", 2021, "decimals-mismatch",
        "class",
        "a feed or a token is assumed to have 18 decimals and has fewer",
        "decimals-mismatch", "decimals-guarded", "decimals-mismatch", "",
        "the decimals are declared values",
    ),
    Incident(
        "fee-on-transfer-2022", "Fee-on-transfer token", 2022,
        "silent-transfer-failure", "class",
        "a transfer delivers less than it was credited with, so the ledger and "
        "the balance diverge",
        "silent-transfer-failure", "silent-transfer-guarded", "fee-on-transfer",
        "",
        "the fee is a declared deduction",
    ),
    Incident(
        "sandwich-2020", "Sandwich / slippage extraction", 2020,
        "slippage-manipulation", "class",
        "an ordering around a user's swap extracts the slippage they allowed",
        "sandwich-slippage", "sandwich-guarded", "sandwich", "",
        "ordering is modelled as a sequence; real block building is not",
    ),
    Incident(
        "reward-double-2021", "Reward double claim", 2021, "reward-manipulation",
        "class",
        "a claim pays twice because the accrual is not zeroed",
        "reward-double-claim", "reward-double-claim-guarded", "double-claim", "",
        "one reward token; a multi-pool loop is not modelled",
    ),
    Incident(
        "cross-protocol-2022", "Cross-protocol trust", 2022,
        "cross-protocol-trust", "class",
        "a protocol trusts a rate a second protocol lets an outsider move",
        "cross-protocol-strategy", "cross-protocol-strategy-guarded",
        "oracle-manipulation", "",
        "two protocols in one model; a third party's access control is not",
    ),
    Incident(
        "liquidation-overpay-2022", "Liquidation overpay", 2022,
        "liquidation-bypass", "class",
        "a liquidation seizes more collateral than the debt it repays",
        "liquidation-overpay", "liquidation-overpay-guarded", "", "",
        "the bonus is a declared value",
    ),
    Incident(
        "timing-window-2022", "Timing window", 2022, "ordering-timing", "class",
        "a deadline or a window is checked on one side only, so an action lands "
        "outside it",
        "timing-expiry", "timing-guarded", "timestamp-dependence", "",
        "time is a declared input",
    ),
    Incident(
        "erc4626-inflation-2022", "ERC-4626 share inflation", 2022,
        "asset-theft", "class",
        "the first depositor donates to inflate the share price and later "
        "depositors lose their deposit to rounding",
        "vulnerable", "safe", "first-depositor", "",
        "one vault; a real asset's transfer semantics are declared",
    ),

    # -- MCP (authorization logic) ------------------------------------------- #
    Incident(
        "mcp-cors-2025", "MCP CORS credential leak", 2025,
        "cors-credential-leak", "class",
        "a protected resource reflects an Origin with credentials allowed",
        "mcp-cors", "mcp-cors-guarded", "", "",
        "the header exchange is modelled; a live server is not (live-validation "
        "caveat recorded in `blackheart coverage`)",
    ),
    Incident(
        "mcp-audience-2025", "MCP token audience confusion", 2025,
        "token-audience-confusion", "class",
        "a verifier checks the signature but not the audience or tenant",
        "mcp-audience", "mcp-audience-guarded", "", "",
        "authorization logic only; live-validation caveat",
    ),
    Incident(
        "mcp-consent-2025", "MCP consent bypass", 2025, "mcp-consent-bypass",
        "class",
        "an OAuth code is exchanged by a client the user never consented to",
        "mcp-consent", "mcp-consent-guarded", "", "",
        "authorization logic only; live-validation caveat",
    ),
    Incident(
        "mcp-tenant-2025", "MCP cross-tenant disclosure", 2025,
        "mcp-cross-tenant-disclosure", "class",
        "a tool trusts the requested tenant instead of the token claim",
        "mcp-tenant", "mcp-tenant-guarded", "", "",
        "authorization logic only; live-validation caveat",
    ),
    Incident(
        "mcp-scope-2025", "MCP scope overreach", 2025, "mcp-scope-overreach",
        "class",
        "a tool honours the OAuth scope but not the source permission",
        "mcp-scope", "mcp-scope-guarded", "", "",
        "authorization logic only; live-validation caveat",
    ),
    # -- 2026 ---------------------------------------------------------------- #
    Incident(
        "evaa-2026-ledger-desync", "EVAA Main Pool", 2026,
        "accounting-manipulation", "historical",
        "a failed deposit is rolled back on the sub-account but not on the pool, a "
        "rejected aggregate update is swallowed instead of reverting, and repeated "
        "withdrawals collapse the recorded deposit total to zero while the tokens "
        "never leave; the uncapped utilisation rate then values 100 tsTON as ~2.2M "
        "tsTON of collateral and ~$1.21M is borrowed out",
        "ledger-desync", "ledger-desync-guarded", "",
        "sol-silent-aggregate-update",
        "one pool, one aggregate/ledger pair and a bounded sequence; the real "
        "deployment's exit-code failure path, its sub-account fan-out and the "
        "~390-round collapse are replayed as a bounded model, not the exact chain",
    ),
    # -- 2027 ---------------------------------------------------------------- #
    Incident(
        "relay-2027-credit-loop", "Relay", 2027,
        "accounting-manipulation", "historical",
        "the attacker made the protocol send value to itself and the "
        "deposit-recognition path counted every round trip as a fresh deposit, so "
        "the protocol's own solvers paid each one out: no money moved, ~40 round "
        "trips, ~1,253 ETH paid against deposits nothing backed, and the "
        "protocol's own float drained across every chain it ran",
        "credit-loop", "credit-loop-guarded", "self-funded-credit-loop",
        "sol-self-balance-credit",
        "the recognition path is an off-chain indexer/solver, so this replays the "
        "accounting shape it trusted, not its code; the cross-chain fan-out and "
        "the per-chain solver inventory are bounded model parameters, not the "
        "exact deployment",
    ),
    Incident(
        "drift-2026-fabricated-collateral",
        "Drift Protocol (fabricated collateral)", 2026, "unbacked-debt",
        "historical",
        "collateral is credited to an account without the asset actually arriving, "
        "so the account borrows real cash against a position the market never held "
        "and the market lends out more than it holds",
        "fabricated-collateral", "fabricated-collateral-guarded",
        "fabricated-collateral", "sol-fabricated-collateral",
        "models the collateral-credit and the borrow; the off-chain attestation or "
        "compromised-admin path that fed the phantom collateral is not modelled",
    ),
    Incident(
        "drift-2026-wash-trade", "Drift Protocol (artificial trading)", 2026,
        "reward-manipulation", "historical",
        "a reward is paid on gross trading volume with no cost, so a wash trade "
        "farms a reward that no real economic activity backs",
        "wash-trade-reward", "wash-trade-reward-guarded",
        "wash-trade-reward", "sol-wash-trade-reward",
        "models the reward-vs-cost gate; a specific deployment's volume formula is "
        "not modelled",
    ),
    Incident(
        "moonwell-2026", "Moonwell (inflated collateral)", 2026,
        "oracle-manipulation", "historical",
        "collateral is priced off a manipulable spot source, so an attacker "
        "inflates the value, borrows beyond the real collateral, and leaves the "
        "market with bad debt",
        "lending-oracle", "lending-oracle-guarded", "", "",
        "models a borrow priced by a manipulable oracle; the exact feed wiring of a "
        "deployment is not modelled",
    ),
    Incident(
        "butter-router-2026", "Butter Network router", 2026, "state-inconsistency",
        "historical",
        "swapAndCall writes the swap amount at a caller-chosen memory offset that is "
        "only lower-bounded, so a wrapping offset rewrites the free memory pointer at "
        "0x40; the next allocation lands on the already-whitelisted call and the "
        "router executes transferFrom on real tokens",
        "memory-offset-overwrite", "memory-offset-overwrite-guarded",
        "memory-offset-overwrite", "sol-memory-offset-lower-bound-only",
        "the model proves the write and the executed call diverge; it does not "
        "reconstruct that router's storage layout, and the date and loss figures are "
        "as reported by the advisory, not independently verified",
    ),
)

_BY_ID = {incident.id: incident for incident in INCIDENTS}


def get(incident_id: str) -> Incident:
    """One entry by id, or ``KeyError`` naming the ids that exist."""
    try:
        return _BY_ID[incident_id]
    except KeyError:
        known = ", ".join(sorted(_BY_ID))
        raise KeyError(f"unknown incident {incident_id!r}; known: {known}") from None


def by_category() -> dict[str, tuple[Incident, ...]]:
    out: dict[str, list[Incident]] = {}
    for incident in INCIDENTS:
        out.setdefault(incident.category, []).append(incident)
    return {category: tuple(items) for category, items in sorted(out.items())}


def render_list() -> str:
    grouped = by_category()
    lines = [f"{len(INCIDENTS)} incident(s) / style(s) across "
             f"{len(grouped)} categor{'y' if len(grouped) == 1 else 'ies'}"]
    for category, items in grouped.items():
        lines.append("")
        lines.append(category)
        for incident in items:
            year = incident.year if incident.year else "—"
            lines.append(f"  {incident.id:28s} {year!s:5s} {incident.name}")
            lines.append(f"  {'':28s}       replay: {incident.target} "
                         f"(control {incident.guarded})")
    return "\n".join(lines)


def render_show(incident_id: str) -> str:
    incident = get(incident_id)
    rows = [
        f"{incident.name} ({incident.year or 'class'}) — {incident.id}",
        f"  category   {incident.category}",
        f"  kind       {incident.kind}",
        f"  shape      {incident.shape}",
        f"  replay     blackheart differential --target {incident.target}",
        f"  control    {incident.guarded}",
        f"  primitive  {incident.primitive or '—'}",
        f"  scan rule  {incident.rule or '—'}",
        f"  limit      {incident.limit}",
    ]
    return "\n".join(rows)


def render_coverage() -> str:
    from ..objectives import _OBJECTIVE_CATALOG

    categories = list(_OBJECTIVE_CATALOG)
    grouped = by_category()
    historical = sum(1 for i in INCIDENTS if i.kind == "historical")
    lines = [
        f"{len(INCIDENTS)} entries: {historical} historical, "
        f"{len(INCIDENTS) - historical} documented class(es)",
        f"{len(grouped)}/{len(categories)} objective categories carry a "
        "replayable entry",
    ]
    missing = [c for c in categories if c not in grouped]
    if missing:
        lines.append("categories with no catalogue entry: " + ", ".join(missing))
    for category in categories:
        items = grouped.get(category, ())
        names = ", ".join(i.id for i in items) or "—"
        lines.append(f"  {category:32s} {len(items)}  {names}")
    return "\n".join(lines)


__all__ = [
    "INCIDENTS",
    "Incident",
    "by_category",
    "get",
    "render_coverage",
    "render_list",
    "render_show",
]
