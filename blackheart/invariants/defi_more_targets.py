"""Executable models for seven money classes the registry did not hold.

Each pair differs in exactly one method, so the guarded twin is the control that
proves the invariant is not vacuous:

* ``token-burn-bypass`` -- a burn that lowers the supply without debiting the
  burner, so the remaining balances are no longer covered by the supply.
* ``harvest-unbacked`` -- a harvest that trusts the strategy's own report and
  raises the asset total with no transfer behind it.
* ``lst-queue-bypass`` -- a withdrawal queue served last-in-first-out, so a
  request made later is paid while an earlier one is stranded.
* ``session-key-expiry`` -- a session key whose expiry is never enforced.
* ``session-key-replay`` -- a session key whose nonce is never consumed, so one
  authorisation executes twice.
* ``restaking-slash-bypass`` -- an operator that exits before a reported offence
  is settled, so the slash finds no stake.
* ``chain-account-confusion`` -- a bridge message credited on the wrong chain
  because the target chain is not part of the message's identity.

The honest limit is stated on each row: these are the accounting shapes around a
primitive, not implementations of a token, a queue, a session-key validator or a
bridge. What is modelled is where the value moves.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Burn: a burn must debit the burner
# --------------------------------------------------------------------------- #

@dataclass
class BurnState:
    balances: dict[str, int] = field(default_factory=dict)
    total: int = 0
    redeemed: dict[str, int] = field(default_factory=dict)


class TokenBurnBypass(PureState, Target):
    """``burn`` lowers the supply and leaves the burner's balance untouched."""

    name = "token-burn-bypass"
    ACTORS = ["attacker", "user"]

    def reset(self) -> BurnState:
        return BurnState(balances={"attacker": 10, "user": 10}, total=20,
                         redeemed={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("burn", ["attacker", "user"], {"amount": [1, 5]}, weight=6,
                   description="burn your own tokens"),
            OpSpec("redeem", ["attacker", "user"], {"amount": [1, 5]}, weight=6,
                   description="redeem tokens for the backing"),
        ]

    def _burn(self, st: BurnState, actor: str, amount: int) -> None:
        """Vulnerable: the supply drops, the balance that backs it does not."""

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "token:burn-debits",
                "the supply covers every balance: burning lowers the burner's "
                "balance as well as the total supply",
                lambda st: st.total >= sum(st.balances.values()),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: BurnState, op: str, actor: str, params: dict[str, Any]) -> None:
        amount = int(params.get("amount", 0))
        if st.balances.get(actor, 0) < amount:
            return
        if op == "burn":
            self._burn(st, actor, amount)
            st.total -= amount
        elif op == "redeem":
            st.balances[actor] -= amount
            st.total -= amount
            st.redeemed[actor] = st.redeemed.get(actor, 0) + amount

    def snapshot(self, st: BurnState) -> dict[str, Any]:
        return {"balances": dict(st.balances), "total": st.total,
                "redeemed": dict(st.redeemed)}


class GuardedTokenBurnBypass(TokenBurnBypass):
    """The control: the burn debits the balance it lowers the supply for."""

    name = "token-burn-bypass-guarded"

    def _burn(self, st: BurnState, actor: str, amount: int) -> None:
        st.balances[actor] -= amount


# --------------------------------------------------------------------------- #
# 2. Harvest: the asset total may only rise by what actually arrived
# --------------------------------------------------------------------------- #

@dataclass
class HarvestState:
    shares: dict[str, int] = field(default_factory=dict)
    assets: int = 0
    received: int = 0
    paid: dict[str, int] = field(default_factory=dict)


class HarvestUnbacked(PureState, Target):
    """``report`` raises the asset total by the strategy's own claim."""

    name = "harvest-unbacked"
    ACTORS = ["attacker", "user"]

    def reset(self) -> HarvestState:
        return HarvestState(shares={"attacker": 0, "user": 0},
                            paid={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", ["attacker", "user"], {"amount": [10]}, weight=6,
                   description="deposit assets for shares"),
            OpSpec("report", ["attacker", "user"], {"reported": [100]}, weight=8,
                   description="report a harvest to the vault"),
            OpSpec("withdraw", ["attacker", "user"], {"amount": [5, 10]}, weight=6,
                   description="redeem shares for assets"),
        ]

    def _report(self, st: HarvestState, reported: int) -> None:
        """Vulnerable: the claim is credited with nothing behind it."""
        st.assets += reported

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "harvest:assets-backed",
                "the asset total never exceeds what was actually transferred in: a "
                "harvest credits only the tokens the strategy delivered",
                lambda st: st.assets <= st.received,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: HarvestState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "deposit":
            amount = int(params.get("amount", 0))
            st.assets += amount
            st.received += amount
            st.shares[actor] = st.shares.get(actor, 0) + amount
        elif op == "report":
            self._report(st, int(params.get("reported", 0)))
        elif op == "withdraw":
            amount = int(params.get("amount", 0))
            supply = sum(st.shares.values())
            if supply == 0 or st.shares.get(actor, 0) < amount:
                return
            payout = amount * st.assets // supply
            st.shares[actor] -= amount
            st.assets -= payout
            st.paid[actor] = st.paid.get(actor, 0) + payout

    def snapshot(self, st: HarvestState) -> dict[str, Any]:
        return {"shares": dict(st.shares), "assets": st.assets,
                "received": st.received, "paid": dict(st.paid)}


class GuardedHarvestUnbacked(HarvestUnbacked):
    """The control: the asset total tracks the tokens that actually arrived."""

    name = "harvest-unbacked-guarded"

    def _report(self, st: HarvestState, reported: int) -> None:
        st.assets = max(st.assets, st.received)


# --------------------------------------------------------------------------- #
# 3. LST withdrawal queue: served first-in-first-out
# --------------------------------------------------------------------------- #

@dataclass
class QueueState:
    pending: list[tuple[int, str, int]] = field(default_factory=list)
    next_seq: int = 0
    served: list[int] = field(default_factory=list)
    paid: dict[str, int] = field(default_factory=dict)


class LstQueueBypass(PureState, Target):
    """``claim`` serves the newest request first, stranding the older ones."""

    name = "lst-queue-bypass"
    ACTORS = ["attacker", "user"]

    def reset(self) -> QueueState:
        return QueueState(paid={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("request", ["attacker", "user"], {"shares": [1, 5]}, weight=6,
                   description="queue a withdrawal request"),
            OpSpec("claim", ["attacker", "user"], {}, weight=8,
                   description="serve the next request in the queue"),
        ]

    def _take(self, st: QueueState) -> int:
        """Vulnerable: the queue is a stack."""
        return len(st.pending) - 1

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "lst:queue-fifo",
                "a request is served only after every request made before it: no "
                "unserved request is older than a served one",
                lambda st: (not st.served
                            or all(seq > max(st.served) for seq, _, _ in st.pending)),
                severity_if_broken="medium",
            ),
        ]

    def step(self, st: QueueState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "request":
            st.pending.append((st.next_seq, actor, int(params.get("shares", 0))))
            st.next_seq += 1
        elif op == "claim":
            if not st.pending:
                return
            seq, owner, shares = st.pending.pop(self._take(st))
            st.served.append(seq)
            st.paid[owner] = st.paid.get(owner, 0) + shares

    def snapshot(self, st: QueueState) -> dict[str, Any]:
        return {"pending": list(st.pending), "served": list(st.served),
                "paid": dict(st.paid)}


class GuardedLstQueueBypass(LstQueueBypass):
    """The control: the head of the queue is served."""

    name = "lst-queue-bypass-guarded"

    def _take(self, st: QueueState) -> int:
        return 0


# --------------------------------------------------------------------------- #
# 4. Session key: the expiry is enforced
# --------------------------------------------------------------------------- #

@dataclass
class SessionState:
    now: int = 0
    valid_until: int = 10
    spent: int = 0
    last_spend_at: int = 0


class SessionKeyExpiry(PureState, Target):
    """``spend`` ignores the key's expiry, so the key never dies."""

    name = "session-key-expiry"
    ACTORS = ["attacker", "user"]

    def reset(self) -> SessionState:
        return SessionState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("advance", ["attacker", "user"], {"seconds": [20]}, weight=4,
                   description="time passes"),
            OpSpec("spend", ["attacker", "user"], {"amount": [1]}, weight=6,
                   description="spend with the session key"),
        ]

    def _expired(self, st: SessionState) -> bool:
        """Vulnerable: the expiry is recorded but never consulted."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "session-key:expires",
                "a session key never spends after its expiry",
                lambda st: st.last_spend_at == 0 or st.last_spend_at <= st.valid_until,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: SessionState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "advance":
            st.now += int(params.get("seconds", 0))
        elif op == "spend":
            if self._expired(st):
                return
            st.spent += int(params.get("amount", 0))
            st.last_spend_at = st.now

    def snapshot(self, st: SessionState) -> dict[str, Any]:
        return {"now": st.now, "valid_until": st.valid_until, "spent": st.spent,
                "last_spend_at": st.last_spend_at}


class GuardedSessionKeyExpiry(SessionKeyExpiry):
    """The control: a spend past the expiry is refused."""

    name = "session-key-expiry-guarded"

    def _expired(self, st: SessionState) -> bool:
        return st.now > st.valid_until


# --------------------------------------------------------------------------- #
# 5. Session key: the nonce is consumed
# --------------------------------------------------------------------------- #

@dataclass
class SessionReplayState:
    used: set[int] = field(default_factory=set)
    executions: list[int] = field(default_factory=list)
    spent: int = 0


class SessionKeyReplay(PureState, Target):
    """``execute`` never consumes the nonce, so one authorisation replays."""

    name = "session-key-replay"
    ACTORS = ["attacker", "user"]

    def reset(self) -> SessionReplayState:
        return SessionReplayState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("execute", ["attacker", "user"], {"nonce": [1, 2],
                                                     "amount": [1]}, weight=8,
                   description="execute an authorised call"),
        ]

    def _consume(self, st: SessionReplayState, nonce: int) -> bool:
        """Vulnerable: the nonce is not recorded, so it is not spent."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "session-key:single-use",
                "each authorised nonce executes at most once",
                lambda st: len(st.executions) == len(set(st.executions)),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: SessionReplayState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "execute":
            return
        nonce = int(params.get("nonce", 0))
        if not self._consume(st, nonce):
            return
        st.executions.append(nonce)
        st.spent += int(params.get("amount", 0))

    def snapshot(self, st: SessionReplayState) -> dict[str, Any]:
        return {"used": sorted(st.used), "executions": list(st.executions),
                "spent": st.spent}


class GuardedSessionKeyReplay(SessionKeyReplay):
    """The control: a nonce that was already consumed is refused."""

    name = "session-key-replay-guarded"

    def _consume(self, st: SessionReplayState, nonce: int) -> bool:
        if nonce in st.used:
            return False
        st.used.add(nonce)
        return True


# --------------------------------------------------------------------------- #
# 6. Restaking: a reported offence is settled against stake before exit
# --------------------------------------------------------------------------- #

@dataclass
class RestakeState:
    stake: dict[str, int] = field(default_factory=dict)
    offences: dict[str, int] = field(default_factory=dict)
    slashed: dict[str, int] = field(default_factory=dict)
    withdrawn: dict[str, int] = field(default_factory=dict)
    exited: set[str] = field(default_factory=set)


class RestakingSlashBypass(PureState, Target):
    """``report`` defers the slash and ``exit`` does not wait for it."""

    name = "restaking-slash-bypass"
    ACTORS = ["attacker", "user"]

    def reset(self) -> RestakeState:
        return RestakeState(stake={"attacker": 0, "user": 0},
                            offences={"attacker": 0, "user": 0},
                            slashed={"attacker": 0, "user": 0},
                            withdrawn={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("stake", ["attacker", "user"], {"amount": [10]}, weight=5,
                   description="stake as an operator"),
            OpSpec("report", ["attacker", "user"],
                   {"target": ["attacker", "user"]}, weight=5,
                   description="report a slashable offence against an operator"),
            OpSpec("slash", ["attacker", "user"],
                   {"target": ["attacker", "user"]}, weight=5,
                   description="settle a reported offence"),
            OpSpec("exit", ["attacker", "user"], {}, weight=7,
                   description="withdraw the stake"),
        ]

    def _report(self, st: RestakeState, target: str) -> None:
        """Vulnerable: the offence is recorded, the slash is deferred."""
        if st.stake.get(target, 0) == 0:
            return
        st.offences[target] = st.offences.get(target, 0) + 1

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "restaking:slash-applied",
                "an operator cannot exit while an offence reported against it is "
                "unsettled",
                lambda st: all(st.offences.get(a, 0) <= st.slashed.get(a, 0)
                               for a in st.exited),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: RestakeState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        target = str(params.get("target", actor))
        if op == "stake":
            st.stake[actor] = st.stake.get(actor, 0) + int(params.get("amount", 0))
            st.exited.discard(actor)
        elif op == "report":
            self._report(st, target)
        elif op == "slash":
            if st.slashed.get(target, 0) >= st.offences.get(target, 0):
                return
            st.slashed[target] = st.slashed.get(target, 0) + 1
            st.stake[target] = max(0, st.stake.get(target, 0) - 5)
        elif op == "exit":
            st.withdrawn[actor] = st.withdrawn.get(actor, 0) + st.stake.get(actor, 0)
            st.stake[actor] = 0
            st.exited.add(actor)

    def snapshot(self, st: RestakeState) -> dict[str, Any]:
        return {"stake": dict(st.stake), "offences": dict(st.offences),
                "slashed": dict(st.slashed), "withdrawn": dict(st.withdrawn),
                "exited": sorted(st.exited)}


class GuardedRestakingSlashBypass(RestakingSlashBypass):
    """The control: an offence is settled at report time, so an exit is clean."""

    name = "restaking-slash-bypass-guarded"

    def _report(self, st: RestakeState, target: str) -> None:
        if st.stake.get(target, 0) == 0:
            return
        st.offences[target] = st.offences.get(target, 0) + 1
        st.slashed[target] = st.slashed.get(target, 0) + 1
        st.stake[target] = max(0, st.stake.get(target, 0) - 5)


# --------------------------------------------------------------------------- #
# 7. Chain abstraction: a message is bound to its target chain
# --------------------------------------------------------------------------- #

CHAIN = 1
FOREIGN_CHAIN = 999
MESSAGE_VALUE = 10


@dataclass
class ChainState:
    credited: dict[str, int] = field(default_factory=dict)
    messages: dict[int, int] = field(default_factory=dict)
    executed: set[int] = field(default_factory=set)


class ChainAccountConfusion(PureState, Target):
    """A message is identified by its nonce only, so a foreign one executes here."""

    name = "chain-account-confusion"
    ACTORS = ["attacker", "user"]

    def reset(self) -> ChainState:
        return ChainState(credited={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("send", ["attacker", "user"],
                   {"nonce": [1, 2], "chain": [CHAIN, FOREIGN_CHAIN]}, weight=5,
                   description="send a message to a target chain"),
            OpSpec("execute", ["attacker", "user"], {"nonce": [1, 2]}, weight=7,
                   description="execute a delivered message"),
        ]

    def _bound(self, st: ChainState, nonce: int) -> bool:
        """Vulnerable: the target chain is not part of the message identity."""
        return nonce in st.messages

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "chain:account-bound",
                "credit is backed by a message addressed to this chain: the amount "
                "credited never exceeds the value of this chain's executed messages",
                lambda st: sum(st.credited.values()) <= MESSAGE_VALUE * sum(
                    1 for nonce in st.executed if st.messages.get(nonce) == CHAIN),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ChainState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        nonce = int(params.get("nonce", 0))
        if op == "send":
            # A nonce identifies one message: re-sending it cannot rewrite the
            # chain the delivered message was addressed to.
            if nonce not in st.messages:
                st.messages[nonce] = int(params.get("chain", 0))
        elif op == "execute":
            if nonce in st.executed or not self._bound(st, nonce):
                return
            st.executed.add(nonce)
            st.credited[actor] = st.credited.get(actor, 0) + MESSAGE_VALUE

    def snapshot(self, st: ChainState) -> dict[str, Any]:
        return {"credited": dict(st.credited), "messages": dict(st.messages),
                "executed": sorted(st.executed)}


class GuardedChainAccountConfusion(ChainAccountConfusion):
    """The control: a message addressed to another chain is not executed here."""

    name = "chain-account-confusion-guarded"

    def _bound(self, st: ChainState, nonce: int) -> bool:
        return st.messages.get(nonce) == CHAIN
