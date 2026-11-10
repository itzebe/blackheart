"""ERC-4626-style wrapper vault over a yield-bearing (aToken-like) asset.

This is the accounting shape behind the Aave aToken/wrapper-share question:

    underlying  ->  aToken (yield-bearing, rebasing)  ->  wrapper shares

All arithmetic is integer (EVM-like), so rounding is exact and any counterexample
reproduces byte-for-byte. Three operations are modelled: ``deposit``, ``withdraw`` and
``donate`` (an unsolicited underlying transfer / rebase standing in for Aave yield).

Two implementations share one interface so the engine can run the *same* invariants
against each:

* :class:`VaultVulnerable` — converts between assets and shares using the vault's
  **raw token balance**. A direct donation therefore inflates the share price, and a
  subsequent depositor is rounded down to zero shares (the classic donation /
  first-depositor inflation defect).
* :class:`VaultFixed` — converts using the vault's **accounted assets** (deposits
  minus withdrawals). A donation does not move the share price, so every depositor
  receives shares worth their deposit.

``contrib[actor]`` tracks everything the actor put in (deposits + donations) minus
everything they took out (assets returned by withdrawals). It is the basis for the
"no actor may end with more redeemable value than they contributed" invariant.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

PUBLIC_OPS = ["deposit", "withdraw", "donate"]


@dataclass
class VaultState:
    balance: int
    accounted: int
    total_shares: int
    shares: dict[str, int]
    contrib: dict[str, int]
    donated: int = 0
    label: str = ""

    def price_base(self) -> int:
        """Assets used as the denominator of the share price, per implementation."""
        return self.balance if self.label == "vulnerable" else self.accounted

    def redeemable(self, actor: str) -> int:
        if self.total_shares == 0:
            return 0
        return self.shares.get(actor, 0) * self.price_base() // self.total_shares


class _VaultBase:
    def __init__(self, actors: list[str] | None = None, vulnerable: bool = True):
        self.vulnerable = vulnerable
        self.balance = 0
        self.accounted = 0
        self.total_shares = 0
        self.shares: dict[str, int] = {}
        self.contrib: dict[str, int] = {}
        self.donated = 0
        self.actors = actors or ["attacker", "victim"]

    def clone(self) -> "_VaultBase":
        other = type(self)(actors=list(self.actors), vulnerable=self.vulnerable)
        other.balance = self.balance
        other.accounted = self.accounted
        other.total_shares = self.total_shares
        other.shares = dict(self.shares)
        other.contrib = dict(self.contrib)
        other.donated = self.donated
        return other

    def operations(self) -> list[str]:
        return list(PUBLIC_OPS)

    def _price_base(self) -> int:
        return self.balance if self.vulnerable else self.accounted

    def convert_to_shares(self, assets: int) -> int:
        if self.total_shares == 0:
            return assets
        base = self._price_base()
        if base == 0:
            return 0
        return assets * self.total_shares // base

    def convert_to_assets(self, shares: int) -> int:
        if self.total_shares == 0:
            return 0
        return shares * self._price_base() // self.total_shares

    def deposit(self, actor: str, amount: int) -> dict[str, Any]:
        if amount < 0:
            raise ValueError("negative deposit")
        shares = self.convert_to_shares(amount)
        self.balance += amount
        self.accounted += amount
        self.shares[actor] = self.shares.get(actor, 0) + shares
        self.total_shares += shares
        self.contrib[actor] = self.contrib.get(actor, 0) + amount
        return {"shares_minted": shares}

    def withdraw(self, actor: str, amount: int) -> dict[str, Any]:
        held = self.shares.get(actor, 0)
        if amount < 0:
            raise ValueError("negative withdraw")
        if amount > held:
            raise ValueError("insufficient shares")
        assets = self.convert_to_assets(amount)
        self.shares[actor] = held - amount
        self.total_shares -= amount
        self.balance -= assets
        self.accounted -= assets
        self.contrib[actor] = self.contrib.get(actor, 0) - assets
        return {"assets_returned": assets}

    def donate(self, actor: str, amount: int) -> dict[str, Any]:
        """Unsolicited transfer of underlying into the vault (a gift, not a claim).

        A donation raises the vault's token balance but creates no share claim for the
        donor, so it does not change ``contrib``. In the vulnerable implementation the
        balance is the share-price denominator, so a donation inflates the price and
        can round a later depositor down to zero shares.
        """
        if amount < 0:
            raise ValueError("negative donation")
        self.balance += amount
        self.donated += amount
        return {"donated": amount}

    def apply(self, op: str, actor: str, args: dict[str, Any]) -> Any:
        amount = int(args.get("amount", 0))
        if op == "deposit":
            return self.deposit(actor, amount)
        if op == "withdraw":
            return self.withdraw(actor, amount)
        if op == "donate":
            return self.donate(actor, amount)
        raise ValueError(f"unknown op {op!r}")

    def state(self) -> VaultState:
        return VaultState(
            balance=self.balance,
            accounted=self.accounted,
            total_shares=self.total_shares,
            shares=dict(self.shares),
            contrib=dict(self.contrib),
            donated=self.donated,
            label="vulnerable" if self.vulnerable else "fixed",
        )


class VaultVulnerable(_VaultBase):
    def __init__(self, actors: list[str] | None = None):
        super().__init__(actors=actors, vulnerable=True)


class VaultFixed(_VaultBase):
    def __init__(self, actors: list[str] | None = None):
        super().__init__(actors=actors, vulnerable=False)
