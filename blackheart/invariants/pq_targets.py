"""Post-quantum signature misuse: the flaws that survive a correct primitive.

These targets model how a *correct* PQC primitive is used wrongly. The primitive
is not where the bugs are -- ML-KEM and ML-DSA are heavily reviewed. The bugs are
in the state around them: a one-time key signed twice, a leaf counter that is not
persisted, a hybrid handshake that lets the PQ half be stripped.

XMSS and LMS are hash-only, so unlike lattice schemes their failure is fully
executable and their severity is not a matter of opinion: sign twice with one
one-time key and the private chain is recoverable, which is a universal forgery
for that leaf. That is an invariant, not a heuristic.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, Target


@dataclass
class _OtsState:
    owner: str = "owner"
    next_leaf: int = 0
    persisted_leaf: int = 0
    signed: tuple = ()
    in_memory: int = 0
    on_disk: int = 0


class XmssBase(Target):
    """A stateful hash-based signer (XMSS/LMS shape).

    ``FLAW`` names the single state defect a vulnerable subclass has; its guarded
    twin has none. The invariant is the scheme's own rule: a one-time key signs at
    most one message. Reuse is not a style problem -- it discloses the private
    chain, so every later signature from that leaf can be forged.
    """

    FLAW = ""
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]
    LEAVES = 4

    def reset(self) -> _OtsState:
        st = _OtsState()
        st.owner = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("sign", self.ACTORS, {"message": [1, 2]}, weight=4,
                   description="sign a message with the next one-time key"),
            OpSpec("restart", self.ACTORS, {}, weight=3,
                   description="restart the signer process"),
            OpSpec("advance", self.ACTORS, {}, weight=2,
                   description="advance the leaf counter"),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("a-one-time-key-signs-once",
                              "no one-time key ever signs more than one message",
                              self._conserved, severity_if_broken="critical")]

    def _conserved(self, st: _OtsState) -> bool:
        leaves = [leaf for leaf, _msg in st.signed]
        return len(set(leaves)) == len(leaves)

    def _leaf(self, st: _OtsState) -> int:
        return st.next_leaf % self.LEAVES

    def step(self, st: _OtsState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "sign":
            # A correct signer refuses once its leaves are spent rather than
            # wrapping onto one it has already used.
            if self.FLAW != "no_advance" and st.next_leaf >= self.LEAVES:
                return
            st.signed = st.signed + ((self._leaf(st), int(params["message"])),)
            if self.FLAW != "no_advance":
                st.next_leaf += 1
            if self.FLAW != "not_persisted":
                st.persisted_leaf = st.next_leaf
            return
        if op == "restart":
            # The counter is rebuilt from what was persisted; a signer that never
            # wrote it back restarts on a leaf it has already used.
            st.next_leaf = st.persisted_leaf
            return
        if op == "advance":
            st.next_leaf += 1
            st.persisted_leaf = st.next_leaf

    def snapshot(self, st: _OtsState) -> dict[str, Any]:
        return {"next_leaf": st.next_leaf, "persisted_leaf": st.persisted_leaf,
                "signed": list(st.signed)}


class XmssOtsReuse(XmssBase):
    """The leaf counter is never advanced, so every signature reuses one leaf."""

    name = "xmss-ots-reuse"
    FLAW = "no_advance"


class XmssOtsReuseGuarded(XmssBase):
    name = "xmss-ots-reuse-guarded"


class XmssRestartReuse(XmssBase):
    """The advanced counter is never persisted, so a restart reuses a leaf."""

    name = "xmss-restart-reuse"
    FLAW = "not_persisted"


class XmssRestartReuseGuarded(XmssBase):
    name = "xmss-restart-reuse-guarded"


@dataclass
class _HybridState:
    owner: str = "owner"
    suite: str = ""
    accepted: int = 0
    pq_accepted: int = 0


class HybridBase(Target):
    """A hybrid handshake: a classical share and a post-quantum share.

    The attacker is the man in the middle. A correct hybrid requires both shares;
    a downgrade accepts the classical one alone, which is the harvest-now,
    decrypt-later failure -- traffic recorded today is decrypted once a quantum
    computer exists.
    """

    FLAW = ""
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]

    def reset(self) -> _HybridState:
        st = _HybridState()
        st.owner = self.OWNER
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("offer", self.ACTORS, {"suite": ["hybrid", "classical"]},
                   weight=3, description="offer a key-exchange suite"),
            OpSpec("accept", self.ACTORS, {}, weight=4,
                   description="accept the offered suite"),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("the-pq-component-is-required",
                              "an accepted suite always carries its post-quantum "
                              "component",
                              self._conserved, severity_if_broken="high")]

    def _conserved(self, st: _HybridState) -> bool:
        return st.accepted == st.pq_accepted

    def step(self, st: _HybridState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "offer":
            st.suite = str(params["suite"])
            return
        if op != "accept":
            return
        if self.FLAW != "no_pq_check" and st.suite != "hybrid":
            return
        st.accepted += 1
        if st.suite == "hybrid":
            st.pq_accepted += 1

    def snapshot(self, st: _HybridState) -> dict[str, Any]:
        return {"suite": st.suite, "accepted": st.accepted,
                "pq_accepted": st.pq_accepted}


class HybridDowngrade(HybridBase):
    """The acceptor never checks that the PQ share is present."""

    name = "pq-hybrid-downgrade"
    FLAW = "no_pq_check"


class HybridDowngradeGuarded(HybridBase):
    name = "pq-hybrid-downgrade-guarded"


PQ_TARGETS: tuple[tuple[str, type], ...] = (
    ("xmss-ots-reuse", XmssOtsReuse),
    ("xmss-ots-reuse-guarded", XmssOtsReuseGuarded),
    ("xmss-restart-reuse", XmssRestartReuse),
    ("xmss-restart-reuse-guarded", XmssRestartReuseGuarded),
    ("pq-hybrid-downgrade", HybridDowngrade),
    ("pq-hybrid-downgrade-guarded", HybridDowngradeGuarded),
)
