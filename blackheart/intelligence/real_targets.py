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
                "recipient": (VICTIM,), "to": (VICTIM,),
                "m_address": (VICTIM,), "b_address": (VICTIM,),
                "receiver": (VICTIM,), "owner": (ATTACKER,),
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


def minter_invariants() -> tuple:
    return _minter_invariants()


def minter_snapshot() -> tuple:
    return _minter_snapshot()


REAL_TARGETS: dict[str, Callable[..., RealTarget]] = {
    "frax-frxeth": frax_frxeth,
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
