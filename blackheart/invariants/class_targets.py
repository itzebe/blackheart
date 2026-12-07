"""Executable targets for two more attack classes the engine should be able to
*break*, not merely describe:

  * ``callback-reentrancy`` -- a vault that credits a withdrawal before it
    decrements the caller's balance, so a re-entrant withdrawal sees the stale
    balance and drains the vault (the classic checks-effects-interactions bug).
  * ``access-control``     -- privileged state that a non-owner can overwrite
    because the write is not gated on the caller's role.

Each ships a **vulnerable** variant (the modelled attack succeeds, so the stateful
fuzzer finds a genuine invariant violation) and a **guarded** variant (the attack
is prevented, so the same invariants hold -- the non-vacuity control).

Modelling note: reentrancy is a *single* call that re-enters itself, which the
step-based engine cannot express as two independent steps. The vulnerable and
guarded variants therefore differ only in the order of the credit and the balance
update inside one ``withdraw``-with-callback operation, exactly as the real
checks-effects-interactions fix does. They are engine fixtures: no network, no
real funds.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, Target


# --------------------------------------------------------------------------- #
# 1. Reentrant withdrawal (checks-effects-interactions)
# --------------------------------------------------------------------------- #

@dataclass
class CallbackState:
    balances: dict[str, int] = field(default_factory=dict)   # vault claim per actor
    wallet: dict[str, int] = field(default_factory=dict)     # liquid underlying
    vault_total: int = 0
    initial_total: int = 0
    initial: dict[str, int] = field(default_factory=dict)
    last_credit: int = 0


class CallbackVault(Target):
    """A vault whose ``withdraw`` credits the caller before updating state."""

    name = "callback-reentrancy"
    ATTACKER, VICTIM = "attacker", "victim"
    ACTORS = [ATTACKER, VICTIM]

    def reset(self) -> CallbackState:
        st = CallbackState()
        st.wallet = {self.ATTACKER: 1000, self.VICTIM: 1000}
        st.initial = dict(st.wallet)
        st.balances = {a: 0 for a in self.ACTORS}
        st.vault_total = 0
        st.initial_total = 0
        st.last_credit = 0
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", self.ACTORS, {"amount": [10, 50, 100]},
                   weight=3, description="deposit underlying into the vault"),
            OpSpec("withdraw_reentrant", [self.ATTACKER], {"amount": [10, 50, 100]},
                   weight=5, description="withdraw with a callback that re-enters withdraw"),
            OpSpec("withdraw", self.ACTORS, {"amount": [10, 50, 100]},
                   weight=2, description="a normal, non-reentrant withdrawal"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _withdraw_reentrant(self, st: CallbackState, actor: str, amount: int) -> None:
        """Vulnerable ordering: credit first (twice), then decrement once."""
        bal = st.balances.get(actor, 0)
        credit = min(amount, bal)
        if credit <= 0:
            return
        # First (outer) call credits before updating state...
        st.wallet[actor] = st.wallet.get(actor, 0) + credit
        # ...the callback re-enters while the balance is still stale...
        st.wallet[actor] = st.wallet.get(actor, 0) + credit
        # ...and the outer call decrements only once.
        st.balances[actor] = bal - credit
        st.vault_total -= credit
        st.last_credit = 2 * credit

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-material-attacker-profit",
                "the attacker's net value never exceeds their starting value by more "
                "than 0.1%",
                self._no_attacker_profit,
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "vault-solvency",
                "the vault always holds enough underlying to cover every claim",
                self._solvent,
                severity_if_broken="critical",
            ),
        ]

    ATTACKER_MATERIAL_BPS = 10
    BPS = 10_000

    def _no_attacker_profit(self, st: CallbackState) -> bool:
        a = self.ATTACKER
        net = st.wallet.get(a, 0) + st.balances.get(a, 0)
        return net - st.initial[a] <= (st.initial[a] * self.ATTACKER_MATERIAL_BPS) // self.BPS

    def _solvent(self, st: CallbackState) -> bool:
        return sum(st.balances.values()) <= st.vault_total

    def step(self, st: CallbackState, op: str, actor: str, params: dict[str, Any]) -> None:
        st.last_credit = 0
        if op == "deposit":
            amt = min(int(params["amount"]), st.wallet.get(actor, 0))
            if amt <= 0:
                return
            st.wallet[actor] -= amt
            st.balances[actor] = st.balances.get(actor, 0) + amt
            st.vault_total += amt
        elif op == "withdraw_reentrant":
            self._withdraw_reentrant(st, actor, int(params["amount"]))
        elif op == "withdraw":
            amt = min(int(params["amount"]), st.balances.get(actor, 0))
            if amt <= 0:
                return
            st.balances[actor] -= amt
            st.vault_total -= amt
            st.wallet[actor] = st.wallet.get(actor, 0) + amt

    def snapshot(self, st: CallbackState) -> dict[str, Any]:
        return {
            "balances": dict(st.balances),
            "wallet": dict(st.wallet),
            "vault_total": st.vault_total,
            "last_credit": st.last_credit,
        }


class GuardedCallbackVault(CallbackVault):
    """Same vault, but state is updated *before* any credit (checks-effects)."""

    name = "callback-guarded"

    def _withdraw_reentrant(self, st: CallbackState, actor: str, amount: int) -> None:
        bal = st.balances.get(actor, 0)
        first = min(amount, bal)
        if first <= 0:
            return
        # Effects first: the balance drops before anything is credited...
        st.balances[actor] = bal - first
        st.vault_total -= first
        st.wallet[actor] = st.wallet.get(actor, 0) + first
        # ...so the re-entrant call sees the already-reduced balance.
        second = min(amount, st.balances.get(actor, 0))
        st.balances[actor] -= second
        st.vault_total -= second
        st.wallet[actor] = st.wallet.get(actor, 0) + second
        st.last_credit = first + second


# --------------------------------------------------------------------------- #
# 2. Access control on privileged state
# --------------------------------------------------------------------------- #

@dataclass
class AccessState:
    owner: str = "owner"
    fee: int = 0
    owner_set_fee: int = 0
    attacker_set_fee: int = 0
    privileged_writes_by_non_owner: int = 0


class AccessRegistry(Target):
    """A registry whose privileged setter is not gated on the caller's role."""

    name = "access-control"
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]

    def reset(self) -> AccessState:
        st = AccessState()
        st.owner = self.OWNER
        st.fee = 0
        st.owner_set_fee = 0
        st.attacker_set_fee = 0
        st.privileged_writes_by_non_owner = 0
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("set_fee", self.ACTORS, {"value": [1, 100, 9999]},
                   weight=4, description="set the protocol fee (owner-only)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _authorized(self, st: AccessState, actor: str) -> bool:
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "privileged-state-only-by-owner",
                "privileged state only ever takes a value the owner actually set",
                self._only_owner_writes,
                severity_if_broken="high",
            ),
        ]

    def _only_owner_writes(self, st: AccessState) -> bool:
        return st.fee == st.owner_set_fee

    def step(self, st: AccessState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "set_fee":
            return
        if not self._authorized(st, actor):
            if actor != st.owner:
                st.attacker_set_fee = int(params["value"])
            return
        value = int(params["value"])
        st.fee = value
        if actor == st.owner:
            st.owner_set_fee = value
        else:
            st.privileged_writes_by_non_owner += 1
            st.attacker_set_fee = value

    def snapshot(self, st: AccessState) -> dict[str, Any]:
        return {
            "owner": st.owner,
            "fee": st.fee,
            "owner_set_fee": st.owner_set_fee,
            "privileged_writes_by_non_owner": st.privileged_writes_by_non_owner,
        }


class GuardedAccessRegistry(AccessRegistry):
    """Same registry, but only the owner may change privileged state."""

    name = "access-guarded"

    def _authorized(self, st: AccessState, actor: str) -> bool:
        return actor == st.owner


class _AuthzFeeState:
    """Shared state for the authorization shapes: only the owner may set ``fee``."""

    owner: str = "owner"
    fee: int = 0
    owner_fee: int = 0
    admins: tuple[str, ...] = ()


class AuthzWrongActor(Target):
    """The guard checks the wrong dimension: that a caller exists, not who it is."""

    name = "authz-wrong-actor"
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]

    def reset(self) -> _AuthzFeeState:
        st = _AuthzFeeState()
        st.owner = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [OpSpec("set_fee", self.ACTORS, {"value": [1, 100, 9999]}, weight=4,
                       description="set the protocol fee (owner-only)")]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("privileged-state-only-by-owner",
                              "privileged state only ever takes a value the owner set",
                              self._only_owner, severity_if_broken="high")]

    def _only_owner(self, st: _AuthzFeeState) -> bool:
        return st.fee == st.owner_fee

    def _authorized(self, st: _AuthzFeeState, actor: str) -> bool:
        return actor in self.ACTORS

    def step(self, st: _AuthzFeeState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "set_fee" or not self._authorized(st, actor):
            return
        st.fee = int(params["value"])
        if actor == st.owner:
            st.owner_fee = st.fee

    def snapshot(self, st: _AuthzFeeState) -> dict[str, Any]:
        return {"owner": st.owner, "fee": st.fee, "owner_fee": st.owner_fee}


class AuthzWrongActorGuarded(AuthzWrongActor):
    name = "authz-wrong-actor-guarded"

    def _authorized(self, st: _AuthzFeeState, actor: str) -> bool:
        return actor == st.owner


class AuthzSelfCall(AuthzWrongActor):
    """A public wrapper re-enters as ``self``, and the guard trusts that identity."""

    name = "authz-self-call"

    def ops(self) -> list[OpSpec]:
        return [OpSpec("set_fee_via_wrapper", self.ACTORS,
                       {"value": [1, 100, 9999]}, weight=4,
                       description="set the fee through the public wrapper")]

    def _authorized(self, st: _AuthzFeeState, actor: str) -> bool:
        return actor in ("self", st.owner)

    def step(self, st: _AuthzFeeState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "set_fee_via_wrapper" or not self._authorized(st, "self"):
            return
        st.fee = int(params["value"])
        if actor == st.owner:
            st.owner_fee = st.fee


class AuthzSelfCallGuarded(AuthzSelfCall):
    name = "authz-self-call-guarded"

    def _authorized(self, st: _AuthzFeeState, actor: str) -> bool:
        return actor == st.owner

    def step(self, st: _AuthzFeeState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "set_fee_via_wrapper" or not self._authorized(st, actor):
            return
        st.fee = int(params["value"])
        if actor == st.owner:
            st.owner_fee = st.fee


class AuthzRoleConfusion(AuthzWrongActor):
    """A public ``grant_role`` lets any caller make themselves an admin."""

    name = "authz-role-confusion"

    def reset(self) -> _AuthzFeeState:
        st = super().reset()
        st.admins = (self.OWNER,)
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("grant_role", self.ACTORS, {}, weight=2,
                   description="grant admin to the caller (intended: admin-only)"),
            OpSpec("set_fee", self.ACTORS, {"value": [1, 100, 9999]}, weight=4,
                   description="set the protocol fee (admin-only)"),
        ]

    def _authorized(self, st: _AuthzFeeState, actor: str) -> bool:
        return actor in st.admins

    def step(self, st: _AuthzFeeState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "grant_role":
            st.admins = tuple(sorted(set(st.admins) | {actor}))
            return
        super().step(st, op, actor, params)

    def snapshot(self, st: _AuthzFeeState) -> dict[str, Any]:
        snap = super().snapshot(st)
        snap["admins"] = list(st.admins)
        return snap


class AuthzRoleConfusionGuarded(AuthzRoleConfusion):
    name = "authz-role-confusion-guarded"

    def step(self, st: _AuthzFeeState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "grant_role":
            if actor == st.owner:
                st.admins = tuple(sorted(set(st.admins) | {actor}))
            return
        if op != "set_fee" or not self._authorized(st, actor):
            return
        st.fee = int(params["value"])
        if actor == st.owner:
            st.owner_fee = st.fee


class _InitState:
    owner: str = "owner"
    fee: int = 0
    owner_fee: int = 0


class AuthzUnprotectedInit(Target):
    """The initializer is callable by anyone, so any caller can take ownership."""

    name = "authz-unprotected-init"
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]

    def reset(self) -> _InitState:
        st = _InitState()
        st.owner = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("initialize", self.ACTORS, {}, weight=2,
                   description="set the owner (intended: deployer only, once)"),
            OpSpec("set_fee", self.ACTORS, {"value": [1, 100, 9999]}, weight=4,
                   description="set the protocol fee (owner-only)"),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("owner-is-the-deployer",
                              "the owner slot only ever holds the deploying account",
                              self._owner_is_deployer, severity_if_broken="high")]

    def _owner_is_deployer(self, st: _InitState) -> bool:
        return st.owner == self.OWNER

    def step(self, st: _InitState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "initialize":
            st.owner = actor
            return
        if op != "set_fee" or actor != st.owner:
            return
        st.fee = int(params["value"])
        st.owner_fee = st.fee

    def snapshot(self, st: _InitState) -> dict[str, Any]:
        return {"owner": st.owner, "fee": st.fee, "owner_fee": st.owner_fee}


class AuthzUnprotectedInitGuarded(AuthzUnprotectedInit):
    name = "authz-unprotected-init-guarded"

    def step(self, st: _InitState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "initialize":
            if st.owner == "":
                st.owner = actor
            return
        if op != "set_fee" or actor != st.owner:
            return
        st.fee = int(params["value"])
        st.owner_fee = st.fee


class _AllowanceState:
    owner: str = "owner"
    balance: int = 1000
    owner_moved: int = 0
    allowance: tuple = ()


class AuthzAllowanceForgery(Target):
    """Anyone may grant themselves an allowance over another account's balance."""

    name = "authz-allowance-forgery"
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]
    INITIAL = 1000

    def reset(self) -> _AllowanceState:
        st = _AllowanceState()
        st.owner = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("set_allowance", self.ACTORS, {"amount": [1, 100, 9999]},
                   weight=2, description="set an allowance over the owner's balance"),
            OpSpec("pull", self.ACTORS, {"amount": [1, 100, 9999]}, weight=4,
                   description="move the owner's balance using an allowance"),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("owner-balance-only-moves-for-owner",
                              "the owner's balance only falls by what the owner moved",
                              self._conserved, severity_if_broken="high")]

    def _conserved(self, st: _AllowanceState) -> bool:
        return st.balance == self.INITIAL - st.owner_moved

    def _allowance(self, st: _AllowanceState, spender: str) -> int:
        return next((a for s, a in st.allowance if s == spender), 0)

    def _may_grant(self, st: _AllowanceState, actor: str) -> bool:
        return True

    def step(self, st: _AllowanceState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "set_allowance":
            if not self._may_grant(st, actor):
                return
            rest = tuple((s, a) for s, a in st.allowance if s != actor)
            st.allowance = rest + ((actor, int(params["amount"])),)
            return
        if op != "pull":
            return
        amount = int(params["amount"])
        if self._allowance(st, actor) < amount or st.balance < amount:
            return
        st.balance -= amount
        if actor == st.owner:
            st.owner_moved += amount

    def snapshot(self, st: _AllowanceState) -> dict[str, Any]:
        return {"owner": st.owner, "balance": st.balance,
                "owner_moved": st.owner_moved, "allowance": list(st.allowance)}


class AuthzAllowanceForgeryGuarded(AuthzAllowanceForgery):
    name = "authz-allowance-forgery-guarded"

    def _may_grant(self, st: _AllowanceState, actor: str) -> bool:
        return actor == st.owner


class _SignerState:
    owner: str = "owner"
    balance: int = 1000
    owner_withdrawn: int = 0


class AuthzUncheckedSigner(Target):
    """A withdrawal checks that a signer was named, never whose signature it is."""

    name = "authz-unchecked-signer"
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]
    INITIAL = 1000

    def reset(self) -> _SignerState:
        st = _SignerState()
        st.owner = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [OpSpec("withdraw", self.ACTORS,
                       {"amount": [1, 100, 500], "signer": [self.OWNER, self.ATTACKER]},
                       weight=4, description="withdraw against a signature")]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("withdrawals-are-the-owners",
                              "the vault only ever pays out what the owner withdrew",
                              self._conserved, severity_if_broken="high")]

    def _conserved(self, st: _SignerState) -> bool:
        return st.balance == self.INITIAL - st.owner_withdrawn

    def _accepts(self, st: _SignerState, actor: str, signer: str) -> bool:
        return bool(signer)

    def step(self, st: _SignerState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "withdraw":
            return
        signer = str(params["signer"])
        if not self._accepts(st, actor, signer):
            return
        amount = int(params["amount"])
        if st.balance < amount:
            return
        st.balance -= amount
        if actor == st.owner and signer == st.owner:
            st.owner_withdrawn += amount

    def snapshot(self, st: _SignerState) -> dict[str, Any]:
        return {"owner": st.owner, "balance": st.balance,
                "owner_withdrawn": st.owner_withdrawn}


class AuthzUncheckedSignerGuarded(AuthzUncheckedSigner):
    name = "authz-unchecked-signer-guarded"

    def _accepts(self, st: _SignerState, actor: str, signer: str) -> bool:
        return signer == actor == st.owner


class _IdorState:
    owner: str = "owner"
    owner_balance: int = 1000
    owner_moved: int = 0
    attacker_balance: int = 0


class IdorTransfer(Target):
    """A transfer keys on a caller-supplied account id, never on the caller."""

    name = "idor-transfer"
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]
    INITIAL = 1000

    def reset(self) -> _IdorState:
        st = _IdorState()
        st.owner = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [OpSpec("transfer", self.ACTORS,
                       {"from_id": [self.OWNER, self.ATTACKER],
                        "amount": [1, 100, 500]}, weight=4,
                       description="move funds from the account named in the call")]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("an-account-only-moves-its-own-balance",
                              "an account's balance never falls except by what that "
                              "account moved",
                              self._no_unauthorized_debit, severity_if_broken="high")]

    def _no_unauthorized_debit(self, st: _IdorState) -> bool:
        return st.owner_balance >= self.INITIAL - st.owner_moved

    def _may_move(self, st: _IdorState, actor: str, from_id: str) -> bool:
        return True

    def step(self, st: _IdorState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "transfer":
            return
        from_id = str(params["from_id"])
        if not self._may_move(st, actor, from_id):
            return
        amount = int(params["amount"])
        if from_id == self.OWNER:
            if st.owner_balance < amount:
                return
            st.owner_balance -= amount
            st.attacker_balance += amount
            if actor == self.OWNER:
                st.owner_moved += amount
        elif st.attacker_balance >= amount:
            st.attacker_balance -= amount
            st.owner_balance += amount

    def snapshot(self, st: _IdorState) -> dict[str, Any]:
        return {"owner_balance": st.owner_balance,
                "attacker_balance": st.attacker_balance,
                "owner_moved": st.owner_moved}


class IdorTransferGuarded(IdorTransfer):
    name = "idor-transfer-guarded"

    def _may_move(self, st: _IdorState, actor: str, from_id: str) -> bool:
        return from_id == actor


class _SigCapState:
    owner: str = "owner"
    pulled: int = 0


class SigValueUnbound(Target):
    """The signature binds the signer but not the amount, so any amount is taken."""

    name = "sig-value-unbound"
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]
    CAP = 100

    def reset(self) -> _SigCapState:
        st = _SigCapState()
        st.owner = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [OpSpec("pull_signed", self.ACTORS, {"amount": [1, 100, 9999]},
                       weight=4, description="pull against a signed authorisation")]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("pulled-never-exceeds-the-signed-cap",
                              "a signed authorisation is never used beyond its cap",
                              self._capped, severity_if_broken="high")]

    def _capped(self, st: _SigCapState) -> bool:
        return st.pulled <= self.CAP

    def step(self, st: _SigCapState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "pull_signed":
            st.pulled += int(params["amount"])

    def snapshot(self, st: _SigCapState) -> dict[str, Any]:
        return {"owner": st.owner, "pulled": st.pulled, "cap": self.CAP}


class SigValueUnboundGuarded(SigValueUnbound):
    name = "sig-value-unbound-guarded"

    def step(self, st: _SigCapState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "pull_signed":
            return
        # The cap is cumulative: spend what is left of it, never past it.
        st.pulled += min(int(params["amount"]), self.CAP - st.pulled)


class _SigSpenderState:
    owner: str = "owner"
    signed_spender: str = "owner"
    allowance: tuple = ()


class SigSpenderUnbound(Target):
    """The signature binds the amount but not the spender, so any spender uses it."""

    name = "sig-spender-unbound"
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]

    def reset(self) -> _SigSpenderState:
        st = _SigSpenderState()
        st.owner = self.OWNER
        st.signed_spender = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [OpSpec("permit", self.ACTORS, {"amount": [1, 100]}, weight=4,
                       description="redeem the owner's signed permit")]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("only-the-named-spender-holds-an-allowance",
                              "an allowance exists only for the spender the signer named",
                              self._named_only, severity_if_broken="high")]

    def _named_only(self, st: _SigSpenderState) -> bool:
        return all(s == st.signed_spender for s, _ in st.allowance)

    def _may_redeem(self, st: _SigSpenderState, actor: str) -> bool:
        return True

    def step(self, st: _SigSpenderState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "permit" or not self._may_redeem(st, actor):
            return
        st.allowance = st.allowance + ((actor, int(params["amount"])),)

    def snapshot(self, st: _SigSpenderState) -> dict[str, Any]:
        return {"owner": st.owner, "signed_spender": st.signed_spender,
                "allowance": list(st.allowance)}


class SigSpenderUnboundGuarded(SigSpenderUnbound):
    name = "sig-spender-unbound-guarded"

    def _may_redeem(self, st: _SigSpenderState, actor: str) -> bool:
        return actor == st.signed_spender


class _ThresholdState:
    owner: str = "owner"
    executed: int = 0
    threshold_met: int = 0


class SigThresholdBypass(Target):
    """A multisig executes on fewer signatures than its own threshold."""

    name = "sig-threshold-bypass"
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]
    THRESHOLD = 2

    def reset(self) -> _ThresholdState:
        st = _ThresholdState()
        st.owner = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [OpSpec("execute", self.ACTORS, {"sigs": [1, 2, 3]}, weight=4,
                       description="execute a multisig operation")]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("executed-only-with-the-threshold",
                              "a multisig operation executes only when its "
                              "threshold of signatures is present",
                              self._conserved, severity_if_broken="high")]

    def _conserved(self, st: _ThresholdState) -> bool:
        return st.executed == st.threshold_met

    def _required(self) -> int:
        return 1

    def step(self, st: _ThresholdState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "execute":
            return
        sigs = int(params["sigs"])
        if sigs < self._required():
            return
        st.executed += 1
        if sigs >= self.THRESHOLD:
            st.threshold_met += 1

    def snapshot(self, st: _ThresholdState) -> dict[str, Any]:
        return {"owner": st.owner, "executed": st.executed,
                "threshold_met": st.threshold_met}


class SigThresholdBypassGuarded(SigThresholdBypass):
    name = "sig-threshold-bypass-guarded"

    def _required(self) -> int:
        return self.THRESHOLD


class _BatchState:
    owner: str = "owner"
    work: int = 0


class InputUnboundedBatch(Target):
    """A public batch runs whatever length the caller sends, with no cap."""

    name = "input-unbounded-batch"
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]
    MAX_WORK = 10

    def reset(self) -> _BatchState:
        st = _BatchState()
        st.owner = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [OpSpec("batch", self.ACTORS, {"count": [1, 5, 100]}, weight=4,
                       description="process a caller-sized batch")]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("bounded-work-per-call",
                              "a single call never does more work than the cap allows",
                              self._bounded, severity_if_broken="medium")]

    def _bounded(self, st: _BatchState) -> bool:
        return st.work <= self.MAX_WORK

    def step(self, st: _BatchState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "batch":
            st.work = int(params["count"])

    def snapshot(self, st: _BatchState) -> dict[str, Any]:
        return {"owner": st.owner, "work": st.work, "max_work": self.MAX_WORK}


class InputUnboundedBatchGuarded(InputUnboundedBatch):
    name = "input-unbounded-batch-guarded"

    def step(self, st: _BatchState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "batch":
            return
        count = int(params["count"])
        if count > self.MAX_WORK:
            return
        st.work = count


class _PauseState:
    owner: str = "owner"
    paused: bool = False
    owner_paused: bool = False


class PrivGuardianUnpause(Target):
    """The pause flag is set by the owner but cleared by anyone."""

    name = "priv-guardian-unpause"
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]

    def reset(self) -> _PauseState:
        st = _PauseState()
        st.owner = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("pause", [self.OWNER], {}, weight=2,
                   description="pause the protocol (owner-only)"),
            OpSpec("unpause", self.ACTORS, {}, weight=4,
                   description="clear the pause flag (guardian-only)"),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("pause-flag-only-changes-by-the-owner",
                              "the pause flag only ever holds the value the owner set",
                              self._conserved, severity_if_broken="high")]

    def _conserved(self, st: _PauseState) -> bool:
        return st.paused == st.owner_paused

    def step(self, st: _PauseState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "pause":
            if actor == st.owner:
                st.paused = True
                st.owner_paused = True
            return
        if op == "unpause":
            st.paused = False

    def snapshot(self, st: _PauseState) -> dict[str, Any]:
        return {"owner": st.owner, "paused": st.paused,
                "owner_paused": st.owner_paused}


class PrivGuardianUnpauseGuarded(PrivGuardianUnpause):
    name = "priv-guardian-unpause-guarded"

    def step(self, st: _PauseState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "pause":
            if actor == st.owner:
                st.paused = True
                st.owner_paused = True
            return
        if op == "unpause" and actor == st.owner:
            st.paused = False
            st.owner_paused = False


class _ImplState:
    owner: str = "owner"
    implementation: str = "impl"
    owner_implementation: str = "impl"


class PrivDelegatecallUserTarget(Target):
    """A privileged function delegatecalls an implementation the caller chooses."""

    name = "priv-delegatecall-user-target"
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]

    def reset(self) -> _ImplState:
        st = _ImplState()
        st.owner = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [OpSpec("upgrade", self.ACTORS, {"target": ["impl", "evil"]},
                       weight=4, description="set the implementation slot")]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("implementation-only-set-by-the-owner",
                              "the implementation slot only ever holds what the owner set",
                              self._conserved, severity_if_broken="high")]

    def _conserved(self, st: _ImplState) -> bool:
        return st.implementation == st.owner_implementation

    def step(self, st: _ImplState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "upgrade":
            return
        st.implementation = str(params["target"])
        if actor == st.owner:
            st.owner_implementation = st.implementation

    def snapshot(self, st: _ImplState) -> dict[str, Any]:
        return {"owner": st.owner, "implementation": st.implementation,
                "owner_implementation": st.owner_implementation}


class PrivDelegatecallUserTargetGuarded(PrivDelegatecallUserTarget):
    name = "priv-delegatecall-user-target-guarded"

    def step(self, st: _ImplState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "upgrade" or actor != st.owner:
            return
        st.implementation = str(params["target"])
        st.owner_implementation = st.implementation


class _RoleState:
    owner: str = "owner"
    admin: str = "owner"
    owner_admin: str = "owner"


class PrivRoleEscalation(Target):
    """A caller may grant a role to an account the owner never named."""

    name = "priv-role-escalation"
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]

    def reset(self) -> _RoleState:
        st = _RoleState()
        st.owner = self.OWNER
        st.admin = self.OWNER
        st.owner_admin = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [OpSpec("grant_admin", self.ACTORS, {"account": ["owner", "attacker"]},
                       weight=4, description="grant the admin role")]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("admin-only-holds-what-the-owner-granted",
                              "the admin role only ever holds the account the owner granted",
                              self._conserved, severity_if_broken="high")]

    def _conserved(self, st: _RoleState) -> bool:
        return st.admin == st.owner_admin

    def step(self, st: _RoleState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "grant_admin":
            return
        st.admin = str(params["account"])
        if actor == st.owner:
            st.owner_admin = st.admin

    def snapshot(self, st: _RoleState) -> dict[str, Any]:
        return {"owner": st.owner, "admin": st.admin,
                "owner_admin": st.owner_admin}


class PrivRoleEscalationGuarded(PrivRoleEscalation):
    name = "priv-role-escalation-guarded"

    def step(self, st: _RoleState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "grant_admin" or actor != st.owner:
            return
        st.admin = str(params["account"])
        st.owner_admin = st.admin


class _OwnershipState:
    owner: str = "owner"
    owner_set: str = "owner"
    pending: str = ""


class PrivTwoStepOwnership(Target):
    """The second step of a two-step transfer accepts any claimant."""

    name = "priv-two-step-ownership"
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]

    def reset(self) -> _OwnershipState:
        st = _OwnershipState()
        st.owner = self.OWNER
        st.owner_set = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("transfer_ownership", [self.OWNER], {"to": ["attacker"]},
                   weight=2, description="nominate a new owner"),
            OpSpec("accept_ownership", self.ACTORS, {}, weight=4,
                   description="claim the nominated ownership"),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("owner-only-holds-what-the-owner-set",
                              "the owner slot only ever holds the account the owner "
                              "handed it to",
                              self._conserved, severity_if_broken="high")]

    def _conserved(self, st: _OwnershipState) -> bool:
        return st.owner == st.owner_set

    def step(self, st: _OwnershipState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "transfer_ownership":
            if actor == st.owner:
                st.pending = str(params["to"])
            return
        if op == "accept_ownership":
            st.owner = actor

    def snapshot(self, st: _OwnershipState) -> dict[str, Any]:
        return {"owner": st.owner, "owner_set": st.owner_set,
                "pending": st.pending}


class PrivTwoStepOwnershipGuarded(PrivTwoStepOwnership):
    name = "priv-two-step-ownership-guarded"

    def step(self, st: _OwnershipState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "transfer_ownership":
            if actor == st.owner:
                st.pending = str(params["to"])
            return
        if op == "accept_ownership" and actor == st.pending:
            st.owner = actor
            st.owner_set = actor
