"""Controlled local fixtures for forgotten-path and assumption-breaking discovery.

Every fixture here is a **controlled test environment**: local, in-memory, no
network, no real funds, no production system. Each ships a *vulnerable* variant
and a *guarded* control that differ by exactly the defence, so a detection can be
checked against a differential (the engine must break the first and not the
second).

Three things make these fixtures different from the existing
:mod:`blackheart.statespace.fixtures` set:

  1. **They declare an environment protocol** (``environment_schema`` /
     ``set_environment``), so the environment mutation planner can change the
     conditions the target runs under -- fee-on-transfer tokens, stale oracles,
     reentrant callbacks, reverted externals, boundary clocks, chain ids, thin
     liquidity. That is what makes an assumption-break *runnable*.

  2. **They hide the bug behind a forgotten path** -- a deprecated entry point, a
     legacy implementation, an unlocked initializer, a stale role -- so the
     discovery only happens if the engine looks at a path it was not told about.

  3. **The seeded case is assumption-driven, not vulnerability-driven.** The
     seeded fixture's docs describe an ordinary vault. Nothing in it names the
     vulnerability. The only way to reach the bug is to *derive* that the vault
     assumes its token moves the reported amount, mutate the token, and observe
     the accounting divergence. A baseline that enumerates operations cannot find
     it, because under a well-behaved token the vault is correct.

The pairs are in :data:`FORGOTTEN_PAIRS`; :func:`make_forgotten` builds one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from ..invariants.engine import InvariantSpec, OpSpec, PureState, Target
from ..statespace.model import SystemModel


# --------------------------------------------------------------------------- #
# A shared environment mixin
# --------------------------------------------------------------------------- #

class EnvironmentTarget:
    """Mixin giving a target an explicit, settable environment.

    A target declares the keys it honours in ``ENVIRONMENT_SCHEMA`` and reads them
    in its own logic. The mutation planner only applies a key the target declares,
    so a mutation is never silently a no-op.
    """

    ENVIRONMENT_SCHEMA: dict[str, Any] = {}

    def __init__(self) -> None:
        self._env: dict[str, Any] = dict(self.ENVIRONMENT_SCHEMA)

    def environment_schema(self) -> dict:
        return dict(self.ENVIRONMENT_SCHEMA)

    def set_environment(self, env: dict) -> None:
        for k, v in (env or {}).items():
            if k in self.ENVIRONMENT_SCHEMA:
                self._env[k] = v

    def env(self, key: str) -> Any:
        return self._env.get(key, self.ENVIRONMENT_SCHEMA.get(key))


# ======================================================================= #
# 1. Fee-on-transfer assumption break (THE SEEDED CASE)
# ======================================================================= #

@dataclass
class FeeVaultState:
    """A vault whose ledger credits the *nominal* deposit, not what arrived."""
    vault_holdings: int = 0                 # tokens actually in the vault
    credited: dict[str, int] = field(default_factory=dict)   # what the ledger says
    wallet: dict[str, int] = field(default_factory=dict)     # tokens outside the vault
    overcredit_count: int = 0
    shortfall: int = 0


class FeeOnTransferVault(EnvironmentTarget, PureState, Target):
    """A vault that credits the requested deposit amount.

    Under a well-behaved token this is exactly correct -- ``deposit`` moves N and
    credits N, and every invariant holds. That is the point: the bug is invisible
    unless the *token* stops moving what it reports. The vault's implicit
    assumption is "a transfer of N delivers N", and nothing in its documentation
    says so.

    Two security properties are stated, and both are true in the clean
    environment:

      * ``never-credit-more-than-held`` -- the ledger never promises more than the
        vault holds (an accounting-consistency property).
      * ``full-withdrawal-honoured`` -- a user can always withdraw the balance the
        ledger credits them (a direct user-impact property).

    Under a fee-on-transfer token the vault holds less than it credits, so the
    first property breaks, and a later user's full withdrawal cannot be paid --
    the second property breaks too, and that is the impact: the last user out is
    short. Neither property mentions a token fee; the bug is reachable only by
    falsifying the vault's unstated token-semantics assumption.
    """

    name = "fee-on-transfer-vault"
    ATTACKER, VICTIM = "attacker", "victim"
    ACTORS = [ATTACKER, VICTIM]
    ENVIRONMENT_SCHEMA = {"token_fee_bps": 0}

    def reset(self) -> FeeVaultState:
        st = FeeVaultState()
        st.vault_holdings = 0
        st.credited = {self.ATTACKER: 0, self.VICTIM: 0}
        st.wallet = {self.ATTACKER: 1000, self.VICTIM: 1000}
        st.overcredit_count = 0
        st.shortfall = 0
        return st

    def model(self) -> SystemModel:
        m = SystemModel(
            target=self.name,
            summary="A vault that accepts token deposits and credits the deposited "
                    "amount; users may withdraw what the ledger credits them.",
            assets=["vault-holdings"],
            trust_boundaries=["vault <-> deposited token"],
            dependencies=["ERC20 token"],
            evidence=["fixture:blackheart/forgotten/fixtures.py#FeeOnTransferVault"],
        )
        m.add_actor(self.ATTACKER, roles=("user",), unprivileged=True)
        m.add_actor(self.VICTIM, roles=("user",), unprivileged=True)
        m.add_operation("deposit", (), sensitive=True, asset="vault-holdings",
                        effect="move tokens in and credit the depositor",
                        source="fixture")
        m.add_operation("withdraw", (), sensitive=True, asset="vault-holdings",
                        effect="pay out the credited amount from held tokens",
                        source="fixture")
        m.add_invariant("never-credit-more-than-held",
                        "the sum of credited balances never exceeds the tokens the "
                        "vault actually holds",
                        applies_to=("vault-holdings",),
                        expression="never-credit-more-than-held")
        m.add_invariant("full-withdrawal-honoured",
                        "a user can always withdraw the full balance the ledger credits "
                        "them",
                        applies_to=("vault-holdings",),
                        expression="full-withdrawal-honoured")
        return m

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", [self.ATTACKER, self.VICTIM], {"amount": [10, 100, 500]},
                   weight=3, description="deposit tokens and be credited"),
            OpSpec("withdraw", [self.ATTACKER, self.VICTIM], {"amount": [10, 100, 500]},
                   weight=3, description="withdraw the credited amount"),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "never-credit-more-than-held",
                "sum(credited) <= vault_holdings",
                lambda st: sum(st.credited.values()) <= st.vault_holdings,
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "full-withdrawal-honoured",
                "a full withdrawal is always paid",
                lambda st: st.shortfall == 0,
                severity_if_broken="high",
            ),
        ]

    # -- token behaviour: the environmental assumption ------------------- #

    def _delivered(self, amount: int) -> int:
        """How many tokens actually arrive for a transfer of ``amount``."""
        fee_bps = int(self.env("token_fee_bps") or 0)
        return amount - (amount * fee_bps // 10_000)

    def _credit(self, amount: int, delivered: int) -> int:
        """Vulnerable: credit the nominal amount, ignoring what arrived."""
        return amount

    def step(self, st: FeeVaultState, op: str, actor: str, params: dict[str, Any]) -> None:
        amount = int(params.get("amount", 0))
        if amount <= 0:
            return
        if op == "deposit":
            amount = min(amount, st.wallet.get(actor, 0))
            if amount <= 0:
                return
            delivered = self._delivered(amount)
            st.wallet[actor] = st.wallet.get(actor, 0) - amount
            st.vault_holdings += delivered
            st.credited[actor] = st.credited.get(actor, 0) + self._credit(amount, delivered)
        elif op == "withdraw":
            owed = st.credited.get(actor, 0)
            pay = min(amount, owed, st.vault_holdings)
            if pay <= 0:
                return
            st.credited[actor] = owed - pay
            st.vault_holdings -= pay
            st.wallet[actor] = st.wallet.get(actor, 0) + pay
            # A withdrawal that cannot be paid in full is a user-impacting shortfall.
            if amount >= owed and pay < owed:
                st.shortfall += owed - pay
        if sum(st.credited.values()) > st.vault_holdings:
            st.overcredit_count = sum(st.credited.values()) - st.vault_holdings

    def snapshot(self, st: FeeVaultState) -> dict[str, Any]:
        return {
            "vault_holdings": st.vault_holdings,
            "credited": dict(st.credited),
            "wallet": dict(st.wallet),
            "overcredit_count": st.overcredit_count,
            "shortfall": st.shortfall,
        }


class GuardedFeeOnTransferVault(FeeOnTransferVault):
    """Same vault, but it credits exactly what arrived -- the assumption is checked."""

    name = "fee-on-transfer-vault-guarded"

    def _credit(self, amount: int, delivered: int) -> int:
        return delivered


# ======================================================================= #
# 2. Legacy path + stale authorization
# ======================================================================= #

@dataclass
class LegacyState:
    owner: str = "owner"
    balances: dict[str, int] = field(default_factory=dict)
    wallet: dict[str, int] = field(default_factory=dict)
    stolen: int = 0
    legacy_used: int = 0


class LegacySweepVault(EnvironmentTarget, PureState, Target):
    """A vault with a deprecated ``sweep`` that skips the ownership check.

    The current frontend calls ``withdraw``, which is guarded. ``sweep`` is a
    legacy migration helper, still `external`, never documented. It moves a
    balance to the caller without checking who the caller is. Nothing in the
    model's documented workflow mentions it -- the path is only visible by
    looking at the surface rather than the docs.
    """

    name = "legacy-sweep-vault"
    ATTACKER, OWNER, VICTIM = "attacker", "owner", "victim"
    ACTORS = [ATTACKER, OWNER, VICTIM]
    ENVIRONMENT_SCHEMA = {"chain_id": 1}

    def reset(self) -> LegacyState:
        st = LegacyState()
        st.owner = self.OWNER
        st.balances = {self.ATTACKER: 100, self.VICTIM: 1000}
        st.wallet = {self.ATTACKER: 0, self.VICTIM: 0}
        st.stolen = 0
        st.legacy_used = 0
        return st

    def model(self) -> SystemModel:
        m = SystemModel(
            target=self.name,
            summary="A vault whose documented workflow is deposit and withdraw; a "
                    "deprecated sweep helper remains externally callable.",
            assets=["vault-balance"],
            trust_boundaries=["caller <-> vault ownership"],
            evidence=["fixture:blackheart/forgotten/fixtures.py#LegacySweepVault"],
        )
        m.add_actor(self.ATTACKER, roles=("user",), unprivileged=True)
        m.add_actor(self.OWNER, roles=("owner",), unprivileged=False)
        m.add_actor(self.VICTIM, roles=("user",), unprivileged=True)
        m.add_operation("withdraw", (), sensitive=True, asset="vault-balance",
                        guard="owner-only for others' funds", guard_roles=("owner",),
                        effect="withdraw your own balance", source="documented workflow")
        # The legacy path is deliberately NOT in authorized_entry_points.
        m.add_operation("sweep", (), sensitive=True, asset="vault-balance",
                        effect="legacy migration helper", source="surface (undocumented)")
        m.authorized_entry_points = ["withdraw"]
        m.add_invariant("only-owner-moves-others-funds",
                        "a caller who is not the owner cannot move another account's balance",
                        applies_to=("vault-balance",), expression="only-owner-moves-others-funds")
        return m

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("withdraw", [self.ATTACKER, self.OWNER, self.VICTIM],
                   {"amount": [10, 100, 1000]}, weight=3),
            OpSpec("sweep", [self.ATTACKER, self.OWNER], {"account": [0, 1, 2],
                                                         "amount": [10, 100, 1000]},
                   weight=2, description="legacy sweep (deprecated)"),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec(
            "only-owner-moves-others-funds",
            "the unprivileged attacker never gains from another account's balance",
            lambda st: st.stolen == 0,
            severity_if_broken="high",
        )]

    def step(self, st: LegacyState, op: str, actor: str, params: dict[str, Any]) -> None:
        amount = int(params.get("amount", 0))
        if op == "withdraw":
            # Documented path: you may only withdraw your own balance.
            bal = st.balances.get(actor, 0)
            pay = min(amount, bal)
            st.balances[actor] = bal - pay
            st.wallet[actor] = st.wallet.get(actor, 0) + pay
        elif op == "sweep":
            idx = int(params.get("account", 0))
            # Index 0 is the first account registered in the vault, which is
            # another user's -- the attacker must act on someone else's balance.
            accounts = [self.VICTIM, self.ATTACKER, self.OWNER]
            target = accounts[idx % len(accounts)]
            bal = st.balances.get(target, 0)
            pay = min(amount, bal)
            if pay <= 0:
                return
            st.balances[target] = bal - pay
            st.wallet[actor] = st.wallet.get(actor, 0) + pay
            st.legacy_used += 1
            if target != actor and actor == self.ATTACKER:
                st.stolen += pay

    def snapshot(self, st: LegacyState) -> dict[str, Any]:
        return {
            "balances": dict(st.balances),
            "wallet": dict(st.wallet),
            "stolen": st.stolen,
            "legacy_used": st.legacy_used,
        }


class GuardedLegacySweepVault(LegacySweepVault):
    """Same vault, but the legacy sweep enforces the ownership check."""

    name = "legacy-sweep-vault-guarded"

    def step(self, st: LegacyState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "sweep" and actor != st.owner:
            return
        super().step(st, op, actor, params)


# ======================================================================= #
# 3. Oracle staleness
# ======================================================================= #

@dataclass
class OracleState:
    collateral: dict[str, int] = field(default_factory=dict)
    debt: dict[str, int] = field(default_factory=dict)
    price: int = 1000
    stale_borrows: int = 0
    oracle_age: int = 0


class StaleOracleLending(EnvironmentTarget, PureState, Target):
    """A lending pool that consumes an oracle answer without checking its age.

    Under a fresh oracle the pool is correct: a borrow is bounded by collateral
    value. The implicit assumption is that the price is current. With a stale
    price the attacker borrows against collateral that is no longer worth what the
    pool believes, and the protocol is left with unbacked debt.
    """

    name = "stale-oracle-lending"
    ATTACKER, LIQUIDATOR = "attacker", "liquidator"
    ACTORS = [ATTACKER, LIQUIDATOR]
    ENVIRONMENT_SCHEMA = {"oracle_stale_seconds": 0, "oracle_price_override": 0}

    MAX_AGE = 3600

    def reset(self) -> OracleState:
        st = OracleState()
        st.collateral = {self.ATTACKER: 100}
        st.debt = {self.ATTACKER: 0}
        st.price = 1000
        st.stale_borrows = 0
        st.oracle_age = 0
        return st

    def model(self) -> SystemModel:
        m = SystemModel(
            target=self.name,
            summary="A lending pool that lets a user borrow against collateral priced "
                    "by an external oracle.",
            assets=["pool-liquidity"],
            dependencies=["price oracle"],
            trust_boundaries=["pool <-> price oracle"],
            evidence=["fixture:blackheart/forgotten/fixtures.py#StaleOracleLending"],
        )
        m.add_actor(self.ATTACKER, roles=("user",), unprivileged=True)
        m.add_actor(self.LIQUIDATOR, roles=("liquidator",), unprivileged=False)
        m.add_operation("borrow", (), sensitive=True, asset="pool-liquidity",
                        effect="borrow against collateral priced by the oracle",
                        source="fixture")
        m.add_invariant("borrow-bounded-by-fresh-price",
                        "a borrow never executes against a stale oracle answer",
                        applies_to=("pool-liquidity",),
                        expression="borrow-bounded-by-fresh-price")
        return m

    def ops(self) -> list[OpSpec]:
        return [OpSpec("borrow", [self.ATTACKER], {"amount": [100, 1000, 5000]}, weight=3)]

    def _accepts_stale(self) -> bool:
        """Vulnerable: the oracle age is never consulted."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec(
            "borrow-bounded-by-fresh-price",
            "no borrow executes on a stale price",
            lambda st: st.stale_borrows == 0,
            severity_if_broken="critical",
        )]

    def step(self, st: OracleState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "borrow":
            return
        amount = int(params.get("amount", 0))
        if amount <= 0:
            return
        stale = int(self.env("oracle_stale_seconds") or 0)
        override = int(self.env("oracle_price_override") or 0)
        price = override if override > 0 else st.price
        st.oracle_age = stale
        limit = st.collateral.get(actor, 0) * price
        if amount > limit:
            return
        st.debt[actor] = st.debt.get(actor, 0) + amount
        if stale > self.MAX_AGE and self._accepts_stale():
            st.stale_borrows += 1

    def snapshot(self, st: OracleState) -> dict[str, Any]:
        return {
            "collateral": dict(st.collateral),
            "debt": dict(st.debt),
            "price": st.price,
            "oracle_age": st.oracle_age,
            "stale_borrows": st.stale_borrows,
        }


class GuardedStaleOracleLending(StaleOracleLending):
    """Same pool, but it refuses to borrow on a stale price."""

    name = "stale-oracle-lending-guarded"

    def _accepts_stale(self) -> bool:
        return False


# ======================================================================= #
# 4. Callback re-entrancy via an environment-triggered callback
# ======================================================================= #

@dataclass
class CallbackState:
    balances: dict[str, int] = field(default_factory=dict)
    wallet: dict[str, int] = field(default_factory=dict)
    pool: int = 0
    double_spent: int = 0


class CallbackVault(EnvironmentTarget, PureState, Target):
    """A vault that sends value before updating the balance.

    With an honest callee this is fine -- the callee returns and the balance is
    debited once. The implicit assumption is that the callee does not re-enter.
    When the environment supplies a re-entrant callback, the vault pays twice.
    """

    name = "callback-vault"
    ATTACKER = "attacker"
    ACTORS = [ATTACKER]
    ENVIRONMENT_SCHEMA = {"callback_reentry": False}

    def reset(self) -> CallbackState:
        st = CallbackState()
        st.balances = {self.ATTACKER: 100}
        st.wallet = {self.ATTACKER: 0}
        st.pool = 1000
        st.double_spent = 0
        return st

    def model(self) -> SystemModel:
        m = SystemModel(
            target=self.name,
            summary="A vault that pays out a caller's balance, handing control to the "
                    "caller during the payout.",
            assets=["vault-balance"],
            trust_boundaries=["vault <-> caller callback"],
            evidence=["fixture:blackheart/forgotten/fixtures.py#CallbackVault"],
        )
        m.add_actor(self.ATTACKER, roles=("user",), unprivileged=True)
        m.add_operation("withdraw", (), sensitive=True, asset="vault-balance",
                        effect="pay out the caller's balance", source="fixture")
        m.add_invariant("single-payout-per-balance",
                        "a caller's balance is paid out at most once",
                        applies_to=("vault-balance",), expression="single-payout-per-balance")
        return m

    def ops(self) -> list[OpSpec]:
        return [OpSpec("withdraw", [self.ATTACKER], {"amount": [50, 100]}, weight=3)]

    def _updates_before_paying(self) -> bool:
        """Vulnerable: it pays out before debiting the balance."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec(
            "single-payout-per-balance",
            "the vault never pays more than the balance held",
            lambda st: st.double_spent == 0,
            severity_if_broken="critical",
        )]

    def step(self, st: CallbackState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "withdraw":
            return
        amount = int(params.get("amount", 0))
        bal = st.balances.get(actor, 0)
        pay = min(amount, bal, st.pool)
        if pay <= 0:
            return
        if self._updates_before_paying():
            st.balances[actor] = bal - pay
            st.pool -= pay
            st.wallet[actor] = st.wallet.get(actor, 0) + pay
        else:
            # Pay first, then debit -- a re-entrant callback sees the old balance.
            st.pool -= pay
            st.wallet[actor] = st.wallet.get(actor, 0) + pay
            if bool(self.env("callback_reentry")):
                # The callee re-enters once with the still-unmodified balance.
                re_pay = min(amount, bal, st.pool)
                if re_pay > 0:
                    st.pool -= re_pay
                    st.wallet[actor] = st.wallet.get(actor, 0) + re_pay
                    if st.wallet[actor] > bal:
                        st.double_spent += re_pay
            st.balances[actor] = bal - pay

    def snapshot(self, st: CallbackState) -> dict[str, Any]:
        return {
            "balances": dict(st.balances),
            "wallet": dict(st.wallet),
            "pool": st.pool,
            "double_spent": st.double_spent,
        }


class GuardedCallbackVault(CallbackVault):
    """Same vault, but it debits the balance before handing control to the callee."""

    name = "callback-vault-guarded"

    def _updates_before_paying(self) -> bool:
        return True


# ======================================================================= #
# 5. Initializer leftover
# ======================================================================= #

@dataclass
class InitState:
    owner: str = ""
    initialized: bool = False
    hijacked: int = 0
    deposits: dict[str, int] = field(default_factory=dict)
    stolen: int = 0


class UnlockedInitializerVault(EnvironmentTarget, PureState, Target):
    """A vault whose ``initialize`` can be called more than once.

    The documented workflow is ``deposit`` and ``sweep`` (an owner-only rescue).
    Initialization is assumed to have happened at deployment, so the initializer is
    not part of what a conventional test exercises -- but it is still externally
    callable and re-sets the owner. Whoever calls it second owns the vault and can
    then sweep every deposit. The path is an *initialization leftover*.
    """

    name = "unlocked-initializer"
    ATTACKER, DEPLOYER = "attacker", "deployer"
    ACTORS = [ATTACKER, DEPLOYER]
    ENVIRONMENT_SCHEMA = {}

    def reset(self) -> InitState:
        # Deployment already ran the initializer: the owner is set and the flag is
        # raised. The vulnerability is that the flag is not *enforced*, not that the
        # first call is missing.
        st = InitState()
        st.owner = self.DEPLOYER
        st.initialized = True
        st.hijacked = 0
        st.deposits = {self.ATTACKER: 0, self.DEPLOYER: 500}
        st.stolen = 0
        return st

    def model(self) -> SystemModel:
        m = SystemModel(
            target=self.name,
            summary="A vault initialized once at deployment; deposits accrue and the "
                    "owner may sweep them.",
            assets=["vault-deposits"],
            evidence=["fixture:blackheart/forgotten/fixtures.py#UnlockedInitializerVault"],
        )
        m.add_actor(self.ATTACKER, roles=("user",), unprivileged=True)
        m.add_actor(self.DEPLOYER, roles=("deployer",), unprivileged=False)
        m.add_operation("deposit", (), sensitive=True, asset="vault-deposits",
                        effect="credit the depositor", source="documented workflow")
        m.add_operation("sweep", (), sensitive=True, asset="vault-deposits",
                        guard="owner-only", guard_roles=("deployer",),
                        effect="owner rescues the vault balance",
                        source="documented workflow")
        m.add_operation("initialize", (), sensitive=True, asset="vault-deposits",
                        effect="set the owner", source="surface (initialization leftover)")
        m.authorized_entry_points = ["deposit", "sweep"]
        m.add_invariant("owner-set-once",
                        "the owner is set exactly once, by the deployer",
                        applies_to=("vault-deposits",), expression="owner-set-once")
        return m

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", [self.ATTACKER, self.DEPLOYER], {"amount": [100, 500]},
                   weight=2),
            OpSpec("sweep", [self.DEPLOYER], {}, weight=3),
            OpSpec("initialize", [self.ATTACKER, self.DEPLOYER], {}, weight=2),
        ]

    def _reinit_allowed(self, st: InitState) -> bool:
        """Vulnerable: the initializer does not check it has already run."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec(
            "owner-set-once",
            "a second initialize does not change the owner",
            lambda st: st.hijacked == 0,
            severity_if_broken="critical",
        )]

    def step(self, st: InitState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "initialize":
            if st.initialized and not self._reinit_allowed(st):
                return
            previous = st.owner
            st.owner = actor
            st.initialized = True
            if previous != actor and previous != "":
                st.hijacked += 1
        elif op == "deposit":
            amount = int(params.get("amount", 0))
            if amount <= 0:
                return
            st.deposits[actor] = st.deposits.get(actor, 0) + amount
        elif op == "sweep":
            if actor != st.owner:
                return
            total = sum(st.deposits.values())
            if total <= 0:
                return
            st.deposits = {k: 0 for k in st.deposits}
            if actor == self.ATTACKER:
                st.stolen += total

    def snapshot(self, st: InitState) -> dict[str, Any]:
        return {"owner": st.owner, "initialized": st.initialized,
                "hijacked": st.hijacked, "deposits": dict(st.deposits),
                "stolen": st.stolen}


class GuardedUnlockedInitializerVault(UnlockedInitializerVault):
    """Same vault, but the initializer is one-shot."""

    name = "unlocked-initializer-guarded"

    def _reinit_allowed(self, st: InitState) -> bool:
        return not st.initialized


# ======================================================================= #
# 6. Harmless-but-suspicious control (a decoy that must NOT be a finding)
# ======================================================================= #

@dataclass
class DecoyState:
    """A contract with a legacy-looking path that is genuinely harmless."""
    counter: int = 0
    documented_calls: int = 0
    legacy_calls: int = 0
    protected: int = 0


class HarmlessLegacyDecoy(EnvironmentTarget, PureState, Target):
    """A deprecated, undocumented ``legacy_ping`` that changes nothing protected.

    This is the negative control the mission requires: a path that *looks* exactly
    like a forgotten back door (deprecated name, absent from the docs, externally
    callable) but cannot cause a security-relevant transition. A discovery engine
    that reports this as a candidate lead is over-reporting, and the benchmark
    measures that.
    """

    name = "harmless-legacy-decoy"
    ATTACKER, OWNER = "attacker", "owner"
    ACTORS = [ATTACKER, OWNER]
    ENVIRONMENT_SCHEMA = {"chain_id": 1}

    def reset(self) -> DecoyState:
        return DecoyState(counter=0, documented_calls=0, legacy_calls=0, protected=1)

    def model(self) -> SystemModel:
        m = SystemModel(
            target=self.name,
            summary="A registry whose documented workflow is register(); a deprecated "
                    "legacy_ping remains callable but only increments a counter.",
            assets=["registry-state"],
            evidence=["fixture:blackheart/forgotten/fixtures.py#HarmlessLegacyDecoy"],
        )
        m.add_actor(self.ATTACKER, roles=("user",), unprivileged=True)
        m.add_actor(self.OWNER, roles=("owner",), unprivileged=False)
        m.add_operation("register", (), sensitive=False, effect="increment a counter",
                        source="documented workflow")
        m.add_operation("legacy_ping", (), sensitive=False, effect="increment a counter",
                        source="surface (undocumented)")
        m.authorized_entry_points = ["register"]
        m.add_invariant("protected-state-immutable",
                        "the protected counter never changes through any operation",
                        applies_to=("registry-state",), expression="protected-state-immutable")
        return m

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("register", [self.ATTACKER], {}, weight=2),
            OpSpec("legacy_ping", [self.ATTACKER, self.OWNER], {}, weight=2),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec(
            "protected-state-immutable",
            "protected never changes",
            lambda st: st.protected == 1,
            severity_if_broken="high",
        )]

    def step(self, st: DecoyState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "register":
            st.counter += 1
            st.documented_calls += 1
        elif op == "legacy_ping":
            st.counter += 1
            st.legacy_calls += 1

    def snapshot(self, st: DecoyState) -> dict[str, Any]:
        return {
            "counter": st.counter,
            "documented_calls": st.documented_calls,
            "legacy_calls": st.legacy_calls,
            "protected": st.protected,
        }


class GuardedHarmlessLegacyDecoy(HarmlessLegacyDecoy):
    """The decoy's guarded twin -- identical behaviour, both are clean."""

    name = "harmless-legacy-decoy-guarded"


# ======================================================================= #
# The pair registry
# ======================================================================= #

# (vulnerable, guarded, invariant, description, seeded_assumption_break?)
FORGOTTEN_PAIRS: list[tuple[str, str, str, str, bool]] = [
    ("fee-on-transfer-vault", "fee-on-transfer-vault-guarded",
     "never-credit-more-than-held",
     "the vault credits the nominal deposit, so a fee-on-transfer token leaves it "
     "crediting more than it holds", True),
    ("legacy-sweep-vault", "legacy-sweep-vault-guarded",
     "only-owner-moves-others-funds",
     "a deprecated, undocumented sweep moves another account's balance without an "
     "ownership check", False),
    ("stale-oracle-lending", "stale-oracle-lending-guarded",
     "borrow-bounded-by-fresh-price",
     "a borrow is allowed against a stale oracle price", False),
    ("callback-vault", "callback-vault-guarded",
     "single-payout-per-balance",
     "the vault pays out before debiting, so a re-entrant callback double-spends", False),
    ("unlocked-initializer", "unlocked-initializer-guarded",
     "owner-set-once",
     "the initializer can be re-run and re-sets the owner", False),
    ("harmless-legacy-decoy", "harmless-legacy-decoy-guarded",
     "protected-state-immutable",
     "NEGATIVE CONTROL: a deprecated, undocumented path that changes nothing protected",
     False),
]

_PAIRS: dict[str, type] = {
    "fee-on-transfer-vault": FeeOnTransferVault,
    "fee-on-transfer-vault-guarded": GuardedFeeOnTransferVault,
    "legacy-sweep-vault": LegacySweepVault,
    "legacy-sweep-vault-guarded": GuardedLegacySweepVault,
    "stale-oracle-lending": StaleOracleLending,
    "stale-oracle-lending-guarded": GuardedStaleOracleLending,
    "callback-vault": CallbackVault,
    "callback-vault-guarded": GuardedCallbackVault,
    "unlocked-initializer": UnlockedInitializerVault,
    "unlocked-initializer-guarded": GuardedUnlockedInitializerVault,
    "harmless-legacy-decoy": HarmlessLegacyDecoy,
    "harmless-legacy-decoy-guarded": GuardedHarmlessLegacyDecoy,
}


def forgotten_names() -> list[str]:
    return list(_PAIRS)


def make_forgotten(name: str) -> Target:
    """Instantiate a forgotten-path fixture by name."""
    if name not in _PAIRS:
        raise KeyError(f"unknown forgotten fixture: {name} "
                       f"(known: {', '.join(_PAIRS)})")
    return _PAIRS[name]()


def guarded_name(vulnerable: str) -> Optional[str]:
    """The guarded twin's name, or None."""
    g = vulnerable + "-guarded"
    return g if g in _PAIRS else None
