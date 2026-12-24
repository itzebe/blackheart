"""Executable target for the caller-chosen memory-offset overwrite class.

A router exposes ``swapAndCall``, which writes the swap amount into memory at
``base + offset`` where ``offset`` comes from the caller. The only check is a
lower bound (``offset > 35``), so nothing stops an offset that makes
``base + offset`` wrap modulo 2**256 and land on ``0x40`` -- Solidity's free
memory pointer.

Once that pointer is rewritten, the next allocation (the ``approve`` call data
the router builds) is placed wherever the attacker chose, on top of the call the
router already whitelisted. The router then executes the slot it validated and
finds the attacker's ``transferFrom`` there instead.

The vulnerable and guarded variants differ in one method, :meth:`ButterRouter._accepts`:
the vulnerable one accepts any offset, the guarded one refuses an offset that
could wrap or leave a bounded window. Three invariants make the defect explicit:

  * ``free-memory-pointer-intact`` -- the swap write never rewrites ``0x40``.
  * ``validated-call-is-executed`` -- the slot the router executes still holds
    the call it validated.
  * ``victim-funds-not-drained`` -- no victim balance moves without the victim's
    own approval.

This is an engine fixture reconstructed from the published description of the
Butter Network router exploit; it models the mechanism, not that contract's
storage layout or bytecode.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target

MEM_WORD = 2 ** 256
FREE_PTR_SLOT = 0x40
VALIDATED_SLOT = 0x80
BASE = 0x80
VICTIM_BALANCE = 1_000

#: The offset whose ``BASE + offset`` wraps to ``FREE_PTR_SLOT``.
WRAPPING_OFFSET = MEM_WORD - BASE + FREE_PTR_SLOT


@dataclass
class RouterState:
    free_ptr: int = 0x80
    #: memory word -> (target, selector) of the call described there
    mem: dict[int, tuple[str, int]] = field(default_factory=dict)
    validated: tuple[str, int] = ("1inch", 0x1234)
    executed: list[tuple[str, int]] = field(default_factory=list)
    balances: dict[str, int] = field(default_factory=dict)
    approved: dict[str, int] = field(default_factory=dict)
    drained: dict[str, int] = field(default_factory=dict)


class ButterRouter(PureState, Target):
    """A router that writes at a caller-chosen offset with only a lower bound."""

    name = "memory-offset-overwrite"
    ACTORS = ["attacker", "victim"]

    def reset(self) -> RouterState:
        st = RouterState()
        st.mem[VALIDATED_SLOT] = ("1inch", 0x1234)
        st.balances = {"victim": VICTIM_BALANCE}
        st.approved = {"victim": 0}
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("swapAndCall", ["attacker"],
                   {"offset": [36, 64, 0x80, WRAPPING_OFFSET]}, weight=6,
                   description="call the router with a caller-chosen memory offset"),
            OpSpec("execute", ["attacker"], {}, weight=4,
                   description="the router executes the call it validated"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _accepts(self, offset: int) -> bool:
        """Vulnerable: any offset passes, including one that wraps."""
        return True

    def _write_address(self, offset: int) -> int:
        """Vulnerable: the address wraps modulo the machine word."""
        return (BASE + offset) % MEM_WORD

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "free-memory-pointer-intact",
                "the swap write never rewrites Solidity's free memory pointer at 0x40",
                lambda st: st.free_ptr == 0x80,
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "validated-call-is-executed",
                "the slot the router executes still holds the call it validated, so "
                "a whitelisted target is the one that runs",
                lambda st: st.mem.get(VALIDATED_SLOT) == st.validated,
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "victim-funds-not-drained",
                "no victim balance moves without the victim's own approval",
                lambda st: st.balances.get("victim", 0)
                >= VICTIM_BALANCE - st.approved.get("victim", 0),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: RouterState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "swapAndCall":
            offset = int(params["offset"])
            if not self._accepts(offset):
                return
            addr = self._write_address(offset)
            st.mem[addr] = ("1inch", 0x1234)
            if addr == FREE_PTR_SLOT:
                # The write corrupted the free memory pointer. The next allocation
                # (the approve call data) lands at the attacker's address, on top of
                # the already-whitelisted call.
                st.free_ptr = VALIDATED_SLOT
                st.mem[VALIDATED_SLOT] = ("realToken", 0xF00D)
        elif op == "execute":
            call = st.mem.get(VALIDATED_SLOT)
            if call is None:
                return
            st.executed.append(call)
            if call == ("realToken", 0xF00D):
                amount = st.balances.get("victim", 0)
                if amount > 0:
                    st.balances["victim"] = 0
                    st.drained["attacker"] = st.drained.get("attacker", 0) + amount

    def snapshot(self, st: RouterState) -> dict[str, Any]:
        return {
            "free_ptr": st.free_ptr,
            "validated_slot": st.mem.get(VALIDATED_SLOT),
            "executed": list(st.executed),
            "balances": dict(st.balances),
            "drained": dict(st.drained),
        }


class GuardedButterRouter(ButterRouter):
    """The control: the offset is bounded, so the write can never wrap."""

    name = "memory-offset-overwrite-guarded"
    MAX_OFFSET = 0x10_000

    def _accepts(self, offset: int) -> bool:
        """Guarded: an offset above the scratch area and inside a fixed window."""
        return 35 < offset <= self.MAX_OFFSET

    def _write_address(self, offset: int) -> int:
        """Guarded: no wrap is possible once the offset is bounded."""
        return BASE + offset
