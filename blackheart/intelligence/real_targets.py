"""Real, in-scope targets for the Mission 10 fork engagement.

Each entry binds a *real project's* contracts -- deployed addresses on a real
chain, an independently verifiable paid bounty program, and a local checkout of
the project's own source -- into the Mission 10 front-end. This is data, not
logic: the front-end (:mod:`blackheart.intelligence.intake`) and the fork runner
(:mod:`blackheart.intelligence.fork_run`) consume it.

The first target is **Frax Finance's frxETH system**. Why it qualifies:

  * the bounty is **self-hosted** on the project's own documentation
    (``docs.frax.finance/smart-contracts/bug-bounty``) and explicitly covers "all
    smart contracts deployed by the Frax Deployer addresses including Fraxswap AMM,
    Fraxlend, and frxETH" -- so the program is verifiable without a third-party
    platform;
  * it is a **real, unfamiliar** protocol (a liquid-staking derivative) with real
    value at risk, not an educational suite;
  * the deployed bytecode is reachable and the source is public.

The eligibility facts that BLACKHEART cannot establish from a public brief --
``safe_harbor``, ``nigerian_eligible``, ``payout_feasible`` -- are left ``unknown``
on purpose and **block** the gate. The target is therefore taken in for *local
model building and local-fork research* (which the program's local-fork testing
permission allows), and the report says so; it is not claimed as an authorized
submission.

Address provenance (recorded so a reviewer can re-check it):
  * frxETH ``0x5E8422345238F34275888049021821E8E08CAa1f`` -- Frax docs
    (frxETH and sfrxETH Token Addresses), confirmed by ``eth_getCode``.
  * sfrxETH ``0xac3E018457B222d93114458476f3E3416Abbe38F`` -- Frax docs, confirmed.
  * frxETHMinter (V1) ``0xbAFA44EFe7901E04E39DAd13167d089C559c1138`` -- read from the
    deployed frxETH's own ``minters_array(0)`` on-chain, confirmed by ``eth_getCode``
    and by matching every function selector of the master source.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from ..statespace.runtime.evm import SnapshotRead
from .fork_case import (
    ATTACKER,
    E18,
    VICTIM,
    ForkCaseSpec,
    ForkContractBinding,
)
from .model_builder import BuiltModel


# --------------------------------------------------------------------------- #
# Frax frxETH -- real addresses on Ethereum mainnet
# --------------------------------------------------------------------------- #

FRAX_RPC = "https://ethereum-rpc.publicnode.com"
FRXETH = "0x5E8422345238F34275888049021821E8E08CAa1f"
SFRXETH = "0xac3E018457B222d93114458476f3E3416Abbe38F"
FRXETH_MINTER = "0xbAFA44EFe7901E04E39DAd13167d089C559c1138"
FRAX_SOURCE_REPO = "https://github.com/FraxFinance/frxETH-public"
FRAX_SOURCE_REVISION = "018eaf4"          # master HEAD at engagement time

# --------------------------------------------------------------------------- #
# Frax frxETH V2 (the newer lending-pool system) -- real mainnet addresses
# --------------------------------------------------------------------------- #
#: The V2 frxETH minter (``FraxEtherMinter``). Read on-chain from the deployed
#: frxETH's own ``minters_array(2)`` (``minters_array(1)`` is a burned zero
#: address); confirmed by ``eth_getCode`` and by matching its full selector table.
FRXETH_MINTER_V2 = "0x7Bc6bad540453360F744666D625fec0ee1320cA3"
#: Read from the deployed minter's ``etherRouter()`` getter.
FRAX_ETHER_ROUTER = "0x5acAf61d339dd123e60ba450Ea38fbC49445007C"
#: Read from the Ether Router's ``lendingPool()`` getter.
FRAX_LENDING_POOL = "0x24A1d1671a3Bd1C3cABb9B10724a4127d84e1Da0"
#: Read from the Ether Router's ``redemptionQueue()`` getter.
FRAX_REDEMPTION_QUEUE_V2 = "0xfDC69e6BE352BD5644C438302DE4E311AAD5565b"
#: Read from the Ether Router's ``depositToAmoAddr()`` / ``primaryWithdrawFromAmoAddr()``.
FRAX_CURVE_LSD_AMO = "0xEcb9bBb97BD3C23e8f176075EDB3c68B9a1869Ae"
#: The V2 source tree was reconstructed from the *verified* Sourcify sources of
#: each deployed address (``sourcify.dev/server/v2/contract/1/<address>``); the
#: revision is the deployed bytecode identity, not a git tag.
FRAX_V2_SOURCE_ROOT = "/tmp/frax-frxeth-v2"

#: The real, self-hosted Frax bounty page and its verbatim scope sentence.
FRAX_BOUNTY_URL = "https://docs.frax.finance/smart-contracts/bug-bounty"
FRAX_SCOPE_SENTENCE = (
    "This bounty applies to all smart contracts deployed by the Frax Deployer "
    "addresses including Fraxswap AMM, Fraxlend, and frxETH."
)


def _as_int(v: Any) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _minter_invariants() -> tuple[tuple[str, str, Callable[[dict], bool]], ...]:
    """Candidate invariants of the frxETH minter, over the snapshot dict.

    A violation of these is a runtime fact about the real contract, not a model
    prediction. Each predicate is total (a value it cannot interpret makes it
    hold, so a decode problem can never masquerade as a finding).
    """
    def withheld_le_balance(s: dict) -> bool:
        w, b = _as_int(s.get("withheld")), _as_int(s.get("balance"))
        return True if w is None or b is None else w <= b

    def withheld_nonneg(s: dict) -> bool:
        w = _as_int(s.get("withheld"))
        return True if w is None else w >= 0

    return (
        ("INV-WITHHELD-TRACKED",
         "currentWithheldETH must never exceed the contract's own ETH balance",
         withheld_le_balance),
        ("INV-WITHHELD-NONNEG",
         "currentWithheldETH is a tracked subset of balance and never negative",
         withheld_nonneg),
    )


def _minter_snapshot() -> tuple[SnapshotRead, ...]:
    return (
        SnapshotRead("withheld", "minter", "currentWithheldETH()", (), "uint256"),
        SnapshotRead("withhold_ratio", "minter", "withholdRatio()", (), "uint256"),
        SnapshotRead("balance", "minter", "eth_balance", (), "eth_balance"),
    )


def _vault_invariants() -> tuple[tuple[str, str, Callable[[dict], bool]], ...]:
    """Candidate invariants of the sfrxETH vault (the system's central property).

    sfrxETH is an ERC-4626-style vault over frxETH. Its safety property is
    solvency: the frxETH the vault actually holds must always cover what its
    shares are redeemable for at the reported price-per-share. If an operation
    can leave the vault short, later redeemers are diluted -- a real loss.
    """
    def vault_solvent(s: dict) -> bool:
        supply = _as_int(s.get("sfrx_supply"))
        pps = _as_int(s.get("price_per_share"))
        held = _as_int(s.get("vault_frxeth"))
        if supply is None or pps is None or held is None:
            return True
        # owed = supply * pps / 1e18, rounded *up* by one share-worth so integer
        # rounding in the vault can never be read as an undercollateralisation.
        owed = (supply * pps) // E18
        return owed <= held + (pps // E18) + 1

    return (
        ("INV-VAULT-SOLVENT",
         "sfrxETH shares must never be redeemable for more frxETH than the vault holds",
         vault_solvent),
    )


def _vault_snapshot() -> tuple[SnapshotRead, ...]:
    return (
        SnapshotRead("sfrx_supply", "sfrxeth", "totalSupply()", (), "uint256"),
        SnapshotRead("price_per_share", "sfrxeth", "pricePerShare()", (), "uint256"),
        SnapshotRead("vault_frxeth", "frxeth", "balanceOf(address)",
                     (SFRXETH,), "uint256"),
    )


def system_invariants() -> tuple:
    """All candidate invariants of the frxETH system (minter + vault)."""
    return _minter_invariants() + _vault_invariants()


def system_snapshot() -> tuple:
    """The observed-state reads that back the invariants above."""
    return _minter_snapshot() + _vault_snapshot()


@dataclass
class RealTarget:
    """A real project's target: identity, addresses, source, and program facts."""

    key: str
    project: str
    chain: str
    rpc_url: str
    source_repo: str
    source_revision: str
    bounty_url: str
    scope_sentence: str
    source_root: str
    model_contract: str
    contracts: list[ForkContractBinding] = field(default_factory=list)
    description: str = ""
    max_reward: str = ""
    notes: str = ""

    def contract_addresses(self) -> dict[str, str]:
        return {c.key: c.address for c in self.contracts}

    def local_source_available(self) -> bool:
        return bool(self.source_root) and Path(self.source_root).is_dir()

    def spec(self, built: BuiltModel, *, fork_url: Optional[str] = None,
             fork_block: Optional[int] = None,
             invariants: Optional[tuple] = None,
             snapshot: Optional[tuple] = None,
             sensitive: Optional[tuple[str, ...]] = None,
             address_bindings: Optional[dict] = None) -> ForkCaseSpec:
        """Build the drivable fork spec for this target from its built model.

        ``built`` is the :class:`BuiltModel` produced by
        :func:`blackheart.intelligence.intake.take_in`; the ABI source for each
        contract is this target's model contract.
        """
        abi_source = {c.key: self.model_contract for c in self.contracts}
        return ForkCaseSpec(
            name=f"{self.key}-fork",
            description=self.description,
            built=built,
            fork_url=fork_url or self.rpc_url,
            fork_block=fork_block,
            contracts=list(self.contracts),
            abi_source=abi_source,
            address_bindings=address_bindings or {
                # Both the attacker and the victim are candidates for a
                # counterparty parameter: the attacker-as-recipient case is the
                # economic one (borrow/enter the queue for yourself), while
                # victim-as-recipient probes object-level authorization. The
                # lookup tolerates the Solidity ``_recipient`` naming.
                "recipient": (ATTACKER, VICTIM), "to": (VICTIM,),
                "m_address": (VICTIM,), "b_address": (VICTIM,),
                "receiver": (ATTACKER, VICTIM), "owner": (ATTACKER,),
                "spender": (ATTACKER,),
            },
            invariants=invariants if invariants is not None else (),
            snapshot=snapshot if snapshot is not None else (),
            sensitive=sensitive if sensitive is not None else (),
            reference=f"{self.source_repo}@{self.source_revision}",
            notes=[f"bounty: {self.bounty_url}"],
        )


# --------------------------------------------------------------------------- #
# The registry
# --------------------------------------------------------------------------- #

def frax_frxeth(*, source_root: str = "/tmp/frxeth-public") -> RealTarget:
    """The Frax frxETH target: minter (core), frxETH token, sfrxETH vault."""
    out = Path(source_root) / "out"
    return RealTarget(
        key="frax-frxeth",
        project="Frax Finance frxETH",
        chain="ethereum",
        rpc_url=FRAX_RPC,
        source_repo=FRAX_SOURCE_REPO,
        source_revision=FRAX_SOURCE_REVISION,
        bounty_url=FRAX_BOUNTY_URL,
        scope_sentence=FRAX_SCOPE_SENTENCE,
        source_root=source_root,
        model_contract="frxETHMinter",
        description=("Frax frxETH liquid-staking system: the frxETHMinter accepts ETH, "
                     "mints frxETH and stakes it; real deployed contracts on a local fork"),
        max_reward=">$100k",
        contracts=[
            ForkContractBinding(
                key="minter", address=FRXETH_MINTER,
                artifact=str(out / "frxETHMinter.sol" / "frxETHMinter.json"),
                label="frxETHMinter (V1)", role="core",
            ),
            ForkContractBinding(
                key="frxeth", address=FRXETH,
                artifact=str(out / "frxETH.sol" / "frxETH.json"),
                label="frxETH token", role="token",
            ),
            ForkContractBinding(
                key="sfrxeth", address=SFRXETH,
                artifact=str(out / "sfrxETH.sol" / "sfrxETH.json"),
                label="sfrxETH vault", role="vault",
            ),
        ],
        notes="self-hosted bounty; local-fork testing permitted by the program",
    )


# --------------------------------------------------------------------------- #
# frxETH V2 -- candidate invariants and snapshot
# --------------------------------------------------------------------------- #

def _v2_invariants() -> tuple[tuple[str, str, Callable[[dict], bool]], ...]:
    """Candidate invariants of the frxETH V2 system, over the snapshot dict.

    Each is a *runtime* property of the deployed contracts, not a model
    prediction, and each predicate is total (an unreadable value makes it hold, so
    a decode problem can never masquerade as a finding).

    The core value-conservation property of the V2 redemption queue is that the
    frxETH it holds must always cover the frxETH it still owes redeemers: a
    redemption NFT's claim is 1:1 on frxETH, and every NFT that has entered the
    queue is backed by exactly the frxETH the queue pulled in at entry. If the
    queue's frxETH balance ever falls below the sum of the outstanding NFT
    amounts (``ttlEthRequested - ttlEthServed``), a later redeemer's claim is
    unbacked -- a real loss to a real user, which is exactly what the bounty
    scope covers.
    """
    def queue_frxeth_backs_claims(s: dict) -> bool:
        requested = _as_int(s.get("rq_ttl_requested"))
        served = _as_int(s.get("rq_ttl_served"))
        bal = _as_int(s.get("rq_frxeth_balance"))
        if requested is None or served is None or bal is None:
            return True
        outstanding = requested - served
        return bal >= outstanding

    def queue_liabilities_tracked(s: dict) -> bool:
        liab = _as_int(s.get("rq_eth_liabilities"))
        requested = _as_int(s.get("rq_ttl_requested"))
        served = _as_int(s.get("rq_ttl_served"))
        if liab is None or requested is None or served is None:
            return True
        return liab == requested - served

    def router_frxeth_not_stuck(s: dict) -> bool:
        # The router is documented to hold no frxETH ("frxETH/sfrxETH should never
        # be here"). frxETH stranded in the router is frxETH not backing the
        # queue or the AMO, i.e. value that has left the accounting.
        bal = _as_int(s.get("er_frxeth_balance"))
        return True if bal is None else bal == 0

    return (
        ("INV-V2-QUEUE-FRXETH-BACKS-CLAIMS",
         "the V2 redemption queue must hold at least the frxETH it still owes "
         "outstanding redemption NFTs (1:1 claim)",
         queue_frxeth_backs_claims),
        ("INV-V2-QUEUE-LIABILITIES-TRACKED",
         "redemptionQueueAccounting.etherLiabilities must equal outstanding "
         "(ttlEthRequested - ttlEthServed)",
         queue_liabilities_tracked),
        ("INV-V2-ROUTER-NO-FRXETH",
         "the Ether Router must never accumulate frxETH",
         router_frxeth_not_stuck),
    )


def _v2_snapshot() -> tuple[SnapshotRead, ...]:
    return (
        SnapshotRead("rq_frxeth_balance", "frxeth", "balanceOf(address)",
                     (FRAX_REDEMPTION_QUEUE_V2,), "uint256"),
        SnapshotRead("rq_eth_liabilities", "redemptionqueue",
                     "redemptionQueueAccounting()", (), "uint256[0]"),
        SnapshotRead("rq_ttl_requested", "redemptionqueue",
                     "redemptionQueueState()", (), "uint256[3]"),
        SnapshotRead("rq_ttl_served", "redemptionqueue",
                     "redemptionQueueState()", (), "uint256[4]"),
        SnapshotRead("er_frxeth_balance", "frxeth", "balanceOf(address)",
                     (FRAX_ETHER_ROUTER,), "uint256"),
    )


def v2_invariants() -> tuple:
    return _v2_invariants()


def v2_snapshot() -> tuple:
    return _v2_snapshot()


def minter_invariants() -> tuple:
    return _minter_invariants()


def minter_snapshot() -> tuple:
    return _minter_snapshot()


def frax_frxeth_v2(*, source_root: str = FRAX_V2_SOURCE_ROOT) -> RealTarget:
    """The Frax frxETH **V2** system: minter, Ether Router, Lending Pool, queue.

    This is the newer, in-scope frxETH deployment (the same bounty scope sentence
    covers it: it is a contract deployed by the Frax Deployer addresses). It is a
    different system from the V1 minter/vault target above: a lending pool where
    validator pools borrow ETH, an Ether Router that consolidates ETH across the
    pool and Curve AMOs, and a V2 redemption queue that turns frxETH into an ETH
    claim NFT.

    The model contract is the **Ether Router** because it is the hub every other
    contract's value flows through (minting deposits ETH into it, redemptions pull
    ETH from it, borrows request ETH through it). Its ABI is the union of the
    system's unprivileged entry points.
    """
    out = Path(source_root) / "out"
    return RealTarget(
        key="frax-frxeth-v2",
        project="Frax Finance frxETH V2",
        chain="ethereum",
        rpc_url=FRAX_RPC,
        source_repo="sourcify.dev (verified deployed sources)",
        source_revision="deployed-bytecode",
        bounty_url=FRAX_BOUNTY_URL,
        scope_sentence=FRAX_SCOPE_SENTENCE,
        source_root=source_root,
        model_contract="EtherRouter",
        description=(
            "Frax frxETH V2 lending system: FraxEtherMinter mints frxETH against "
            "ETH, the Ether Router consolidates ETH across the Lending Pool and "
            "Curve AMOs, and the V2 redemption queue exchanges frxETH for a "
            "maturity-bearing ETH claim NFT. Real deployed contracts on a fork."
        ),
        max_reward=">$100k",
        contracts=[
            ForkContractBinding(
                key="minter", address=FRXETH_MINTER_V2,
                artifact=str(out / "FraxEtherMinter.sol" / "FraxEtherMinter.json"),
                label="FraxEtherMinter (V2)", role="core",
            ),
            ForkContractBinding(
                key="etherrouter", address=FRAX_ETHER_ROUTER,
                artifact=str(out / "EtherRouter.sol" / "EtherRouter.json"),
                label="EtherRouter", role="core",
            ),
            ForkContractBinding(
                key="lendingpool", address=FRAX_LENDING_POOL,
                artifact=str(out / "LendingPool.sol" / "LendingPool.json"),
                label="LendingPool", role="core",
            ),
            ForkContractBinding(
                key="redemptionqueue", address=FRAX_REDEMPTION_QUEUE_V2,
                artifact=str(out / "FraxEtherRedemptionQueueV2.sol"
                              / "FraxEtherRedemptionQueueV2.json"),
                label="FraxEtherRedemptionQueueV2", role="core",
            ),
            ForkContractBinding(
                key="amo", address=FRAX_CURVE_LSD_AMO,
                artifact=str(out / "CurveLsdAmo.sol" / "CurveLsdAmo.json"),
                label="CurveLsdAmo", role="amo",
            ),
            ForkContractBinding(
                key="frxeth", address=FRXETH,
                artifact=str(out / "frxETH.sol" / "frxETH.json"),
                label="frxETH token", role="token",
            ),
        ],
        notes="self-hosted bounty; local-fork testing permitted by the program",
    )


REAL_TARGETS: dict[str, Callable[..., RealTarget]] = {
    "frax-frxeth": frax_frxeth,
    "frax-frxeth-v2": frax_frxeth_v2,
}


def program_for(target: RealTarget, *,
                scope_file: Optional[str] = None,
                checked_at: Optional[str] = None) -> "ProgramEligibility":
    """Build the honest eligibility record for a real target's bounty program.

    Facts are recorded as *read*, never upgraded. From the public brief we can
    establish that the program is active (the page is published and the payout is
    described) and that participation needs no spend; the page publishes no
    supported-countries list and no safe-harbour clause, so ``safe_harbor``,
    ``nigerian_eligible`` and ``payout_feasible`` stay ``"unknown"`` and **block**
    the gate. A funded, privately-notified, safe-harbour-confirmed operator could
    supply dated evidence and flip these; the record makes that requirement
    explicit instead of assuming it.
    """
    from ..eligibility import ProgramEligibility

    if scope_file is None:
        default = Path("engagements") / target.key / "bounty-scope.md"
        scope_file = str(default) if default.is_file() else ""
    text = Path(scope_file).read_text(encoding="utf-8") if scope_file else ""
    import hashlib
    sha = hashlib.sha256(text.encode("utf-8")).hexdigest() if text else ""

    return ProgramEligibility(
        program=f"{target.project} (self-hosted)",
        platform="self-hosted",
        brief_url=target.bounty_url,
        scope_url=target.bounty_url,
        brief_retrieved_at=checked_at or "",
        brief_sha256=sha,
        scope_sha256=sha,
        scope_text=text,
        program_active=True if text else "unknown",
        safe_harbor="unknown",
        zero_cost=True,
        nigerian_eligible="unknown",
        payout_feasible="unknown",
        poc_required=True,
        max_reward=target.max_reward,
        assets={f"{c.label} ({c.address})": "AUTHORIZED" for c in target.contracts},
        evidence=[sha] if sha else [],
        notes=("scope sentence: " + target.scope_sentence),
    )


def get_real_target(key: str, **kwargs) -> RealTarget:
    if key not in REAL_TARGETS:
        raise KeyError(f"unknown real target {key!r}; known: {sorted(REAL_TARGETS)}")
    return REAL_TARGETS[key](**kwargs)
