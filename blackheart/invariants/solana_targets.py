"""Executable models for four Solana / Token-2022 account classes.

Each pair differs in exactly one method, so the guarded twin is the control:

* ``solana-pda-unchecked`` -- the program writes and pays against an account the
  caller names instead of the PDA it derives, so the pool settles an obligation
  the program never recorded.
* ``solana-account-confusion`` -- an account is read as a vault because the
  program checks ownership but not the type tag, so a user account's
  caller-chosen score is paid out of the pool.
* ``solana-cpi-accounts`` -- a CPI is built from a caller-supplied account list,
  so the callee debits an account the signer does not own.
* ``token2022-confidential`` -- a confidential transfer writes the plaintext
  amount beside the commitment, so the "confidential" amount is readable.

The honest limit is stated on each row: these model the *check* (the PDA
comparison, the type tag, the account binding, the plaintext write), not the
runtime's account serialisation, the seed hashing or the zero-knowledge proof.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target

PDA = "vault_pda"
ATTACKER_KEY = "attacker_account"
POOL = 100


# --------------------------------------------------------------------------- #
# 1. PDA: the program writes and pays only against its derived address
# --------------------------------------------------------------------------- #

@dataclass
class PdaState:
    balances: dict[str, int] = field(default_factory=dict)
    written: set[str] = field(default_factory=set)
    obligation: int = 0
    paid: int = 0
    payouts: dict[str, int] = field(default_factory=dict)


class SolanaPdaUnchecked(PureState, Target):
    """``write`` accepts any account, so ``claim`` pays an unrecorded obligation."""

    name = "solana-pda-unchecked"
    ACTORS = ["attacker", "user"]

    def reset(self) -> PdaState:
        return PdaState(balances={PDA: 0, ATTACKER_KEY: 0},
                        payouts={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("write", ["attacker", "user"],
                   {"account": [PDA, ATTACKER_KEY], "amount": [10, 50]}, weight=6,
                   description="record a balance on an account"),
            OpSpec("claim", ["attacker", "user"],
                   {"account": [PDA, ATTACKER_KEY]}, weight=8,
                   description="pay out the account's recorded balance"),
        ]

    def _accepts(self, st: PdaState, account: str) -> bool:
        """Vulnerable: the account is not compared to the derived PDA."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "pda:account-bound",
                "the pool pays only against an obligation the program recorded on "
                "its own derived address",
                lambda st: st.paid <= st.obligation,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: PdaState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        account = str(params.get("account", PDA))
        if not self._accepts(st, account):
            return
        if op == "write":
            amount = int(params.get("amount", 0))
            st.balances[account] = st.balances.get(account, 0) + amount
            st.written.add(account)
            if account == PDA:
                st.obligation += amount
        elif op == "claim":
            amount = min(st.balances.get(account, 0), POOL)
            st.balances[account] -= amount
            st.paid += amount
            st.payouts[actor] = st.payouts.get(actor, 0) + amount

    def snapshot(self, st: PdaState) -> dict[str, Any]:
        return {"balances": dict(st.balances), "written": sorted(st.written),
                "obligation": st.obligation, "paid": st.paid,
                "payouts": dict(st.payouts)}


class GuardedSolanaPdaUnchecked(SolanaPdaUnchecked):
    """The control: only the derived address is accepted."""

    name = "solana-pda-unchecked-guarded"

    def _accepts(self, st: PdaState, account: str) -> bool:
        return account == PDA


# --------------------------------------------------------------------------- #
# 2. Account type confusion: the type tag is part of the check
# --------------------------------------------------------------------------- #

VAULT_SCORE = 10


@dataclass
class AccountState:
    tags: dict[str, str] = field(default_factory=dict)
    scores: dict[str, int] = field(default_factory=dict)
    paid: int = 0
    payouts: dict[str, int] = field(default_factory=dict)


class SolanaAccountConfusion(PureState, Target):
    """``claim`` reads any program-owned account, so a user score is paid."""

    name = "solana-account-confusion"
    ACTORS = ["attacker", "user"]

    def reset(self) -> AccountState:
        return AccountState(tags={PDA: "vault"}, scores={PDA: VAULT_SCORE},
                            payouts={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("create", ["attacker", "user"],
                   {"account": [ATTACKER_KEY], "score": [100]}, weight=6,
                   description="create a user account with a score"),
            OpSpec("claim", ["attacker", "user"],
                   {"account": [PDA, ATTACKER_KEY]}, weight=8,
                   description="claim a vault reward"),
        ]

    def _is_vault(self, st: AccountState, account: str) -> bool:
        """Vulnerable: ownership is checked, the type tag is not."""
        return account in st.scores

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "account:type-tagged",
                "the pool pays only a vault account's recorded reward, never a "
                "user account's caller-chosen score",
                lambda st: st.paid <= VAULT_SCORE,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: AccountState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        account = str(params.get("account", PDA))
        if op == "create":
            st.tags[account] = "user"
            st.scores[account] = int(params.get("score", 0))
        elif op == "claim":
            if not self._is_vault(st, account):
                return
            amount = min(st.scores.get(account, 0), POOL)
            st.scores[account] -= amount
            st.paid += amount
            st.payouts[actor] = st.payouts.get(actor, 0) + amount

    def snapshot(self, st: AccountState) -> dict[str, Any]:
        return {"tags": dict(st.tags), "scores": dict(st.scores),
                "paid": st.paid, "payouts": dict(st.payouts)}


class GuardedSolanaAccountConfusion(SolanaAccountConfusion):
    """The control: the account's type tag must be ``vault``."""

    name = "solana-account-confusion-guarded"

    def _is_vault(self, st: AccountState, account: str) -> bool:
        return st.tags.get(account) == "vault"


# --------------------------------------------------------------------------- #
# 3. CPI: the account list is bound to the signer
# --------------------------------------------------------------------------- #

@dataclass
class CpiState:
    balances: dict[str, int] = field(default_factory=dict)
    debited_by: dict[str, set[str]] = field(default_factory=dict)


class SolanaCpiAccounts(PureState, Target):
    """``cpi_transfer`` debits whatever source account the caller supplies."""

    name = "solana-cpi-accounts"
    #: One caller, because the point is what *this* signer can reach: the other
    #: account in the model is a victim's key, not a second attacker.
    ACTORS = ["attacker"]

    def reset(self) -> CpiState:
        return CpiState(balances={"attacker": 10, "victim": 10, PDA: 100},
                        debited_by={"attacker": set(), "victim": set(),
                                    PDA: set()})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("cpi_transfer", ["attacker"],
                   {"source": ["attacker", "victim", PDA],
                    "destination": ["attacker", "victim", PDA],
                    "amount": [5, 20]}, weight=8,
                   description="CPI a token transfer with a caller-supplied "
                               "account list"),
        ]

    def _authorized(self, actor: str, source: str) -> bool:
        """Vulnerable: any account in the instruction is accepted as the source."""
        return source in self.reset().balances

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "cpi:accounts-bound",
                "a CPI debits only the program's vault or the signer's own "
                "account, never a third party's",
                lambda st: all(debiter in ({PDA, account})
                               for account, debiters in st.debited_by.items()
                               for debiter in debiters),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: CpiState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "cpi_transfer":
            return
        source = str(params.get("source", actor))
        destination = str(params.get("destination", actor))
        amount = int(params.get("amount", 0))
        if not self._authorized(actor, source):
            return
        if st.balances.get(source, 0) < amount:
            return
        st.balances[source] -= amount
        st.balances[destination] = st.balances.get(destination, 0) + amount
        # A debit of the program's own vault is made by the program; any other
        # debit is made by the signer who supplied the account list.
        debiter = PDA if source == PDA else actor
        st.debited_by.setdefault(source, set()).add(debiter)

    def snapshot(self, st: CpiState) -> dict[str, Any]:
        return {"balances": dict(st.balances),
                "debited_by": {k: sorted(v) for k, v in st.debited_by.items()}}


class GuardedSolanaCpiAccounts(SolanaCpiAccounts):
    """The control: the source must be the vault or the signer's own account."""

    name = "solana-cpi-accounts-guarded"

    def _authorized(self, actor: str, source: str) -> bool:
        return source in (PDA, actor)


# --------------------------------------------------------------------------- #
# 4. Token-2022 confidential: the amount is never written in plaintext
# --------------------------------------------------------------------------- #

@dataclass
class ConfidentialState:
    balances: dict[str, int] = field(default_factory=dict)
    commitments: int = 0
    plaintext_amounts: int = 0


class Token2022Confidential(PureState, Target):
    """``transfer`` records the plaintext amount beside the commitment."""

    name = "token2022-confidential"
    ACTORS = ["attacker", "user"]

    def reset(self) -> ConfidentialState:
        return ConfidentialState(balances={"attacker": 10, "user": 10})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("transfer", ["attacker", "user"],
                   {"destination": ["attacker", "user"], "amount": [5]}, weight=8,
                   description="confidential transfer with a proof"),
        ]

    def _record(self, st: ConfidentialState, amount: int) -> None:
        """Vulnerable: the amount is written where anyone can read it."""
        st.commitments += 1
        st.plaintext_amounts += 1

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "token2022:amount-confidential",
                "a confidential transfer records no plaintext amount",
                lambda st: st.plaintext_amounts == 0,
                severity_if_broken="medium",
            ),
        ]

    def step(self, st: ConfidentialState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "transfer":
            return
        destination = str(params.get("destination", actor))
        amount = int(params.get("amount", 0))
        if st.balances.get(actor, 0) < amount:
            return
        st.balances[actor] -= amount
        st.balances[destination] = st.balances.get(destination, 0) + amount
        self._record(st, amount)

    def snapshot(self, st: ConfidentialState) -> dict[str, Any]:
        return {"balances": dict(st.balances), "commitments": st.commitments,
                "plaintext_amounts": st.plaintext_amounts}


class GuardedToken2022Confidential(Token2022Confidential):
    """The control: only a commitment is recorded."""

    name = "token2022-confidential-guarded"

    def _record(self, st: ConfidentialState, amount: int) -> None:
        st.commitments += 1
