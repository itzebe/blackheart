"""Counterparty-behaviour variants -- the poison that can actually discriminate.

An *external state shock* (a rebase or a donation written straight onto a field
the certifier reads) breaks any invariant over that field for **every**
implementation at the instant of the shock, because the shock lands before any
code runs. A guarded twin cannot survive it, so such a shock can never isolate a
defect. The poison that *does* discriminate is a **counterparty whose behaviour
differs while it is being called**: the protocol's own code chooses whether to
trust the requested amount or the amount actually delivered, so a fee-aware twin
holds where a naive one breaks.

These variants wrap a token sub-target transparently. Every attribute is
delegated (``__getattr__``) and the whole :class:`Target` surface is forwarded,
so a variant is a drop-in replacement inside a ``ProtocolTarget``. Only the
transfer path is altered. The link executor calls ``callee.apply_ordered`` (not
``callee.step``), so the hook is installed on both -- a variant behaves the same
whether the token is called through a link or directly by the certifier.

A variant is a model of an environment, never a finding. ``screen`` turns it into
a verdict by comparing a target against its control.
"""

from __future__ import annotations

from typing import Any

#: Operation names whose effect a counterparty variant rewrites. The ERC20 core
#: the composition assumes; a token that does not expose these is not a
#: counterparty this family applies to and the screen reports it inapplicable.
TRANSFER_OPS = frozenset({"transfer", "transferFrom"})


def _credit(state: dict, who: Any, delta: int) -> int:
    """Add ``delta`` to a holder's balance if the mapping carries the holder."""
    balances = state.get("balanceOf")
    if isinstance(balances, dict) and who in balances:
        balances[who] = int(balances[who]) + delta
        return delta
    return 0


def _burn(state: dict, amount: int) -> None:
    if amount <= 0 or not isinstance(state.get("totalSupply"), int):
        return
    state["totalSupply"] = max(0, state["totalSupply"] - amount)


class CounterpartyVariant:
    """Transparent proxy over a token sub-target whose transfer path is altered.

    Subclasses implement :meth:`_after_transfer`. The base class forwards the
    full :class:`~blackheart.invariants.engine.Target` interface so the wrapped
    object can replace the original in a ``ProtocolTarget.targets`` mapping.
    """

    def __init__(self, base: Any) -> None:
        # ``name`` must match the original so links and invariant ids resolve.
        object.__setattr__(self, "_base", base)
        object.__setattr__(self, "name", getattr(base, "name", "token"))

    def __getattr__(self, attribute: str) -> Any:
        return getattr(self._base, attribute)

    # The Target surface, delegated explicitly so a proxy is not confused with a
    # partial object by any caller that probes it.
    def reset(self) -> Any:
        return self._base.reset()

    def ops(self) -> list[Any]:
        return self._base.ops()

    def invariants(self) -> list[Any]:
        return self._base.invariants()

    def snapshot(self, state: Any) -> Any:
        return self._base.snapshot(state)

    def op_model(self, name: str) -> Any:
        return self._base.op_model(name)

    def state_is_isolated(self) -> bool:
        return True

    def step(self, state: dict, op_name: str, actor: str,
             params: dict[str, Any]) -> None:
        self._base.step(state, op_name, actor, params)
        if op_name in TRANSFER_OPS:
            self._after_transfer(state, params, actor)

    def apply_ordered(self, state: dict, model: Any, actor: str,
                      params: dict[str, Any], **kwargs: Any) -> bool:
        ok = self._base.apply_ordered(state, model, actor, params, **kwargs)
        if ok and getattr(model, "name", "") in TRANSFER_OPS:
            self._after_transfer(state, params, actor)
        return ok

    def _after_transfer(self, state: dict, params: dict[str, Any],
                        actor: str) -> None:  # pragma: no cover - abstract
        raise NotImplementedError


class FeeToken(CounterpartyVariant):
    """A fee-on-transfer token: the recipient is credited ``amount - fee``.

    The fee is burned (supply drops with it), so the token's own conservation
    invariant ``sum(balanceOf) == totalSupply`` still holds -- the variant is a
    *consistent* token, not a corrupt state. A caller that credits the requested
    amount then over-states the balance it actually holds.
    """

    def __init__(self, base: Any, fee_bps: int = 500) -> None:
        super().__init__(base)
        object.__setattr__(self, "fee_bps", max(0, int(fee_bps)))

    def fee_on(self, amount: int) -> int:
        return int(amount) * self.fee_bps // 10_000

    def _after_transfer(self, state: dict, params: dict[str, Any],
                        actor: str) -> None:
        fee = self.fee_on(int(params.get("amount", 0) or 0))
        if fee and _credit(state, params.get("to"), -fee):
            _burn(state, fee)


class SilentTransferToken(CounterpartyVariant):
    """A token whose transfer reports nothing and moves nothing.

    The base move is undone net-zero (the sender keeps the funds, the recipient
    gains none), which preserves the token's own conservation. A caller that
    ignores the (false) return value credits funds that never arrived.
    """

    def _after_transfer(self, state: dict, params: dict[str, Any],
                        actor: str) -> None:
        amount = int(params.get("amount", 0) or 0)
        sender = params.get("from", actor)
        if amount and _credit(state, sender, amount):
            _credit(state, params.get("to"), -amount)


class RebaseToken(CounterpartyVariant):
    """A rebasing token: every transfer rescales *all* holder balances.

    Unlike a fee (which shrinks only the recipient), a rebase moves every
    holder's balance and the supply together. The token's own conservation is
    restored exactly (``totalSupply`` is recomputed from the scaled balances), so
    it is a consistent token: a caller that tracks its own claim counter -- which
    does not rebase -- diverges from the live holding it actually has.
    """

    def __init__(self, base: Any, num: int = 1, den: int = 2) -> None:
        super().__init__(base)
        object.__setattr__(self, "_num", max(0, int(num)))
        object.__setattr__(self, "_den", max(1, int(den)))

    def _after_transfer(self, state: dict, params: dict[str, Any],
                        actor: str) -> None:
        balances = state.get("balanceOf")
        if not isinstance(balances, dict):
            return
        for holder in list(balances):
            balances[holder] = int(balances[holder]) * self._num // self._den
        state["totalSupply"] = sum(int(value) for value in balances.values())


#: Named variants a caller can select by id. Each factory takes the token
#: sub-target and returns a variant. Kept small and explicit -- a new environment
#: is a deliberate addition with its own model, never a guessed flag.
VARIANTS: dict[str, Any] = {
    "fee-on-transfer": lambda base: FeeToken(base, 500),
    "silent-transfer": lambda base: SilentTransferToken(base),
    "rebase-on-transfer": lambda base: RebaseToken(base),
}


__all__ = [
    "CounterpartyVariant",
    "FeeToken",
    "RebaseToken",
    "SilentTransferToken",
    "TRANSFER_OPS",
    "VARIANTS",
]
