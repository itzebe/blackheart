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


# --------------------------------------------------------------------------- #
# Migration code: the three shapes that are exploitable today
# --------------------------------------------------------------------------- #
#
# A protocol moving to post-quantum signatures writes new code long before a
# quantum computer exists: a key-rotation path, a bridge that lets a legacy key
# claim a PQ key, and a verifier that now accepts more than one algorithm. Each
# is ordinary signature logic with one control missing, so each is executable
# today and each is a bug *now*, not in 2035.

@dataclass
class _RotationState:
    epoch: int = 0
    current_key: str = "k0"
    retired: tuple = ()
    last_sig: tuple = ()          # (key, epoch, message) the owner produced
    accepted_retired: int = 0     # actions accepted under a retired key


class RotationBase(Target):
    """Key rotation with an epoch.

    The owner signs, rotates to a fresh key, and the old key is retired. A
    correct verifier binds a signature to the epoch it was made in, so a
    signature from a retired key is refused. The vulnerable twin verifies the
    signature but never checks that its key is still current, so an attacker who
    recorded one message before rotation replays it afterwards.
    """

    FLAW = ""
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]

    def reset(self) -> _RotationState:
        return _RotationState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("sign", [self.OWNER], {"message": [1, 2]}, weight=4,
                   description="sign a message with the current key"),
            OpSpec("rotate", [self.OWNER], {}, weight=3,
                   description="rotate to a fresh key and retire the old one"),
            OpSpec("submit", [self.ATTACKER], {}, weight=4,
                   description="submit the last signature for an action"),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("a-retired-key-never-authorizes",
                              "no action is accepted under a key that has been retired",
                              self._conserved, severity_if_broken="critical")]

    def _conserved(self, st: _RotationState) -> bool:
        return st.accepted_retired == 0

    def step(self, st: _RotationState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "sign":
            st.last_sig = (st.current_key, st.epoch, int(params["message"]))
            return
        if op == "rotate":
            st.retired = st.retired + (st.current_key,)
            st.epoch += 1
            st.current_key = f"k{st.epoch}"
            return
        if op != "submit" or not st.last_sig:
            return
        key, _epoch, _message = st.last_sig
        if key not in st.retired:
            return
        if self.FLAW != "no_epoch_binding":
            return
        st.accepted_retired += 1

    def snapshot(self, st: _RotationState) -> dict[str, Any]:
        return {"epoch": st.epoch, "current_key": st.current_key,
                "retired": list(st.retired), "last_sig": list(st.last_sig),
                "accepted_retired": st.accepted_retired}


class RotationReplay(RotationBase):
    """The verifier never binds a signature to the epoch it was made in."""

    name = "pq-key-rotation-replay"
    FLAW = "no_epoch_binding"


class RotationReplayGuarded(RotationBase):
    name = "pq-key-rotation-replay-guarded"


@dataclass
class _ClaimState:
    pq_of: dict = field(default_factory=dict)   # identity -> claimed PQ key
    unproven_bound: int = 0                     # bindings made without proof
    authed_unproven: int = 0                    # logins under an unproven key


class LegacyClaimBase(Target):
    """A migration bridge from a legacy (classical) key to a PQ key.

    A legitimate migration is authorized by the *legacy* key: the holder signs
    the binding, and proves possession of the new PQ secret. A correct bridge
    checks both. The vulnerable twin checks neither, so an attacker who only
    reads the victim's public legacy key registers *their own* PQ key for the
    victim's identity and then authenticates as the victim -- today, with no
    quantum computer.
    """

    FLAW = ""
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]
    VICTIM = "owner"

    def reset(self) -> _ClaimState:
        return _ClaimState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("claim_unproven", [self.ATTACKER], {}, weight=4,
                   description="bind a PQ key for the victim with no legacy "
                               "authorization and no proof of possession"),
            OpSpec("claim_proven", [self.OWNER], {}, weight=2,
                   description="the victim's authorized, proof-of-possession claim"),
            OpSpec("authenticate", [self.ATTACKER], {}, weight=4,
                   description="authenticate as the victim with the bound key"),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("a-pq-key-is-bound-only-with-proof",
                              "an identity's PQ key is bound only with legacy "
                              "authorization and proof of possession, and never "
                              "authenticates unproven",
                              self._conserved, severity_if_broken="critical")]

    def _conserved(self, st: _ClaimState) -> bool:
        return st.unproven_bound == 0 and st.authed_unproven == 0

    def step(self, st: _ClaimState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "claim_unproven":
            if self.FLAW != "no_auth":
                return
            st.pq_of[self.VICTIM] = "attacker-key"
            st.unproven_bound += 1
            return
        if op == "claim_proven":
            st.pq_of[self.VICTIM] = "victim-key"
            return
        if op != "authenticate":
            return
        if st.pq_of.get(self.VICTIM) == "attacker-key":
            st.authed_unproven += 1

    def snapshot(self, st: _ClaimState) -> dict[str, Any]:
        return {"pq_of": dict(st.pq_of), "unproven_bound": st.unproven_bound,
                "authed_unproven": st.authed_unproven}


class LegacyKeyClaim(LegacyClaimBase):
    """The bridge binds a claimed PQ key with no legacy authorization and no PoP."""

    name = "pq-legacy-key-claim"
    FLAW = "no_auth"


class LegacyKeyClaimGuarded(LegacyClaimBase):
    name = "pq-legacy-key-claim-guarded"


@dataclass
class _VerifyState:
    signed: tuple = ()          # (domain, algorithm)
    wrong_domain: int = 0       # verifications in a domain/algorithm not signed for


class VerifierDomainBase(Target):
    """A verifier that now accepts more than one algorithm and context.

    A hybrid migration adds a PQ algorithm beside the legacy one and names a
    domain per signature. A correct verifier binds the signature to both its
    algorithm and its domain. The vulnerable twin checks the signature but not
    the binding, so a signature minted for one context verifies in another --
    the cross-domain confusion that lets a session signature authorize an
    account action, or a legacy signature pass as a PQ one.
    """

    FLAW = ""
    OWNER, ATTACKER = "owner", "attacker"
    ACTORS = [OWNER, ATTACKER]

    def reset(self) -> _VerifyState:
        return _VerifyState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("sign", [self.OWNER],
                   {"domain": ["account", "session"], "alg": ["ml-dsa", "ecdsa"]},
                   weight=3, description="sign in a domain with an algorithm"),
            OpSpec("verify", [self.ATTACKER],
                   {"domain": ["account", "session"], "alg": ["ml-dsa", "ecdsa"]},
                   weight=4, description="present the signature in another domain"),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("a-signature-verifies-only-in-its-own-context",
                              "a signature verifies only in the domain and algorithm "
                              "it was made for",
                              self._conserved, severity_if_broken="critical")]

    def _conserved(self, st: _VerifyState) -> bool:
        return st.wrong_domain == 0

    def step(self, st: _VerifyState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "sign":
            st.signed = (str(params["domain"]), str(params["alg"]))
            return
        if op != "verify" or not st.signed:
            return
        domain, alg = str(params["domain"]), str(params["alg"])
        matches = (domain, alg) == st.signed
        if not matches and self.FLAW != "no_domain_binding":
            return
        if not matches:
            st.wrong_domain += 1

    def snapshot(self, st: _VerifyState) -> dict[str, Any]:
        return {"signed": list(st.signed), "wrong_domain": st.wrong_domain}


class VerifierDomainConfusion(VerifierDomainBase):
    """The verifier checks the signature but not its domain or algorithm."""

    name = "pq-verifier-domain"
    FLAW = "no_domain_binding"


class VerifierDomainConfusionGuarded(VerifierDomainBase):
    name = "pq-verifier-domain-guarded"


#: Migration-code models, each ``(name, kind, class)``. The kind is the objective
#: class the pair covers; the guarded twin follows its vulnerable model with the
#: same kind, which is the registry's only pairing rule.
PQ_MIGRATION_TARGETS: tuple[tuple[str, str, type], ...] = (
    ("pq-key-rotation-replay", "pq-rotation", RotationReplay),
    ("pq-key-rotation-replay-guarded", "pq-rotation", RotationReplayGuarded),
    ("pq-legacy-key-claim", "pq-legacy-claim", LegacyKeyClaim),
    ("pq-legacy-key-claim-guarded", "pq-legacy-claim", LegacyKeyClaimGuarded),
    ("pq-verifier-domain", "pq-verifier-domain", VerifierDomainConfusion),
    ("pq-verifier-domain-guarded", "pq-verifier-domain", VerifierDomainConfusionGuarded),
)
