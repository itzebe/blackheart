"""Executable models for the privacy-primitive classes: ZK proofs, FHE state and
commit-reveal.

These are the classes where the *primitive* is not the subject -- the state
around it is. A verifier that checks a proof but not the input it was computed
over, a nullifier ledger that never records a spend, an FHE handle read before
its ACL grant, a ciphertext decrypted to a value the caller supplied, a reveal
accepted without matching its commit. Each is a state machine, so each is
executable, and each vulnerable/guarded pair differs in exactly one method.

The honest limit is stated in the module and in ``docs/TAXONOMY.md``: no lattice
or circuit arithmetic is modelled, so a flaw *inside* the primitive (a bad
constraint system, a weak key) is out of scope. What is modelled is the contract
logic around the primitive -- which is where the payouts are.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


def _digest(secret: int) -> int:
    """A deterministic one-way-ish digest for the commit-reveal model."""
    return (secret * 2_654_435_761 + 0x9E3779B1) % (2**32)


# --------------------------------------------------------------------------- #
# ZK 1: a nullifier is spent once
# --------------------------------------------------------------------------- #

@dataclass
class NullifierState:
    nullifiers: list[str] = field(default_factory=list)
    credits: dict[str, int] = field(default_factory=dict)
    minted: int = 0


class ZKNullifierReuse(PureState, Target):
    """A proof is accepted every time, even for a nullifier already spent."""

    name = "zk-nullifier-reuse"
    ACTORS = ["attacker", "user"]

    def reset(self) -> NullifierState:
        return NullifierState(credits={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("prove", ["attacker"], {"nullifier": ["n1", "n2"]}, weight=8,
                   description="submit a valid proof for a nullifier and mint its credit"),
        ]

    def _spent(self, st: NullifierState, nullifier: str) -> bool:
        """Vulnerable: never records or checks a spend."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "zk:nullifier-unique",
                "a nullifier is spent at most once: the credits minted never exceed "
                "the number of distinct nullifiers spent",
                lambda st: st.minted <= len(set(st.nullifiers)),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: NullifierState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "prove":
            return
        nullifier = str(params["nullifier"])
        if self._spent(st, nullifier):
            return
        st.nullifiers.append(nullifier)
        st.credits[actor] = st.credits.get(actor, 0) + 1
        st.minted += 1

    def snapshot(self, st: NullifierState) -> dict[str, Any]:
        return {"nullifiers": list(st.nullifiers), "minted": st.minted,
                "credits": dict(st.credits)}


class GuardedZKNullifierReuse(ZKNullifierReuse):
    """The control: a nullifier already spent is refused."""

    name = "zk-nullifier-reuse-guarded"

    def _spent(self, st: NullifierState, nullifier: str) -> bool:
        return nullifier in st.nullifiers


# --------------------------------------------------------------------------- #
# ZK 2: a proof is bound to the public input it was computed over
# --------------------------------------------------------------------------- #

@dataclass
class ProofBindingState:
    state_root: str = "root-1"
    #: The public input the last accepted proof named, and the state root that was
    #: current when it was accepted. A bound proof makes the two equal.
    last_proof_root: str = "root-1"
    root_at_last_proof: str = "root-1"
    paid: int = 0


class ZKProofUnbound(PureState, Target):
    """A withdrawal accepts a proof for any root, not the current state root."""

    name = "zk-proof-unbound"
    ACTORS = ["attacker", "user"]

    def reset(self) -> ProofBindingState:
        return ProofBindingState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("advance", ["user"], {"root": ["root-2"]}, weight=2,
                   description="a legitimate state update moves the root"),
            OpSpec("withdraw", ["attacker"], {"proof_root": ["root-1", "root-2"]},
                   weight=8, description="withdraw against a proof's public input"),
        ]

    def _accepts(self, st: ProofBindingState, proof_root: str) -> bool:
        """Vulnerable: the proof's public input is never compared to the state root."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "zk:proof-binds-input",
                "a proof is only accepted for the current state root, so a proof "
                "computed for an earlier state cannot withdraw",
                lambda st: st.last_proof_root == st.root_at_last_proof,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ProofBindingState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "advance":
            st.state_root = str(params["root"])
        elif op == "withdraw":
            proof_root = str(params["proof_root"])
            if not self._accepts(st, proof_root):
                return
            st.last_proof_root = proof_root
            st.root_at_last_proof = st.state_root
            st.paid += 1

    def snapshot(self, st: ProofBindingState) -> dict[str, Any]:
        return {"state_root": st.state_root, "last_proof_root": st.last_proof_root,
                "root_at_last_proof": st.root_at_last_proof, "paid": st.paid}


class GuardedZKProofUnbound(ZKProofUnbound):
    """The control: the proof's public input must equal the current state root."""

    name = "zk-proof-unbound-guarded"

    def _accepts(self, st: ProofBindingState, proof_root: str) -> bool:
        return proof_root == st.state_root


# --------------------------------------------------------------------------- #
# FHE 1: a decryption is granted only to the ACL grantee
# --------------------------------------------------------------------------- #

@dataclass
class AclState:
    acl: dict[str, str] = field(default_factory=dict)
    revealed: dict[str, list[str]] = field(default_factory=dict)


class FheAclBypass(PureState, Target):
    """A decrypt returns the value to anyone, ignoring the ACL grantee."""

    name = "fhe-acl-bypass"
    ACTORS = ["attacker", "user"]

    def reset(self) -> AclState:
        return AclState(acl={}, revealed={})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("encrypt", ["user"], {"handle": ["h1"]}, weight=2,
                   description="a user encrypts a value and grants itself the ACL"),
            OpSpec("decrypt", ["attacker"], {"handle": ["h1"]}, weight=8,
                   description="request the decryption of a handle"),
        ]

    def _allowed(self, st: AclState, handle: str, actor: str) -> bool:
        """Vulnerable: any caller may decrypt any handle."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "fhe:acl-grant",
                "a handle is revealed only to its ACL grantee, so no other caller "
                "learns the value",
                lambda st: all(grantee == st.acl.get(handle)
                               for handle, grantees in st.revealed.items()
                               for grantee in grantees),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: AclState, op: str, actor: str, params: dict[str, Any]) -> None:
        handle = str(params["handle"])
        if op == "encrypt":
            st.acl[handle] = actor
            # A re-encryption replaces the handle, so a reveal of the old value is
            # stale and must not be compared against the new grantee.
            st.revealed[handle] = []
        elif op == "decrypt":
            if handle not in st.acl:
                return
            if not self._allowed(st, handle, actor):
                return
            st.revealed.setdefault(handle, []).append(actor)

    def snapshot(self, st: AclState) -> dict[str, Any]:
        return {"acl": dict(st.acl),
                "revealed": {k: list(v) for k, v in st.revealed.items()}}


class GuardedFheAclBypass(FheAclBypass):
    """The control: only the ACL grantee may decrypt."""

    name = "fhe-acl-bypass-guarded"

    def _allowed(self, st: AclState, handle: str, actor: str) -> bool:
        return st.acl.get(handle) == actor


# --------------------------------------------------------------------------- #
# FHE 2: a handle is initialised before it is read
# --------------------------------------------------------------------------- #

@dataclass
class InitialisedState:
    initialised: set[str] = field(default_factory=set)
    read: set[str] = field(default_factory=set)


class FheUninitialized(PureState, Target):
    """A read of a handle that was never encrypted returns an uninitialised value."""

    name = "fhe-uninitialized-ciphertext"
    ACTORS = ["attacker", "user"]

    def reset(self) -> InitialisedState:
        return InitialisedState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("encrypt", ["user"], {"handle": ["h1"]}, weight=2,
                   description="a user encrypts a value (initialises the handle)"),
            OpSpec("read", ["attacker"], {"handle": ["h1", "h2"]}, weight=8,
                   description="read a handle's value"),
        ]

    def _readable(self, st: InitialisedState, handle: str) -> bool:
        """Vulnerable: reads any handle, initialised or not."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "fhe:ciphertext-initialised",
                "a handle is read only after it is initialised, so an uninitialised "
                "ciphertext is never accepted as a value",
                lambda st: st.read <= st.initialised,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: InitialisedState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        handle = str(params["handle"])
        if op == "encrypt":
            st.initialised.add(handle)
        elif op == "read":
            if not self._readable(st, handle):
                return
            st.read.add(handle)

    def snapshot(self, st: InitialisedState) -> dict[str, Any]:
        return {"initialised": sorted(st.initialised), "read": sorted(st.read)}


class GuardedFheUninitialized(FheUninitialized):
    """The control: only an initialised handle can be read."""

    name = "fhe-uninitialized-ciphertext-guarded"

    def _readable(self, st: InitialisedState, handle: str) -> bool:
        return handle in st.initialised


# --------------------------------------------------------------------------- #
# FHE 3: a decrypted value equals the committed ciphertext's value
# --------------------------------------------------------------------------- #

@dataclass
class IntegrityState:
    committed: dict[str, int] = field(default_factory=dict)
    decrypted: dict[str, int] = field(default_factory=dict)


class FheCiphertextIntegrity(PureState, Target):
    """A decrypt trusts the caller's claimed value instead of the ciphertext."""

    name = "fhe-ciphertext-integrity"
    ACTORS = ["attacker", "user"]

    def reset(self) -> IntegrityState:
        return IntegrityState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("publish", ["user"], {"handle": ["h1"], "value": [100]}, weight=2,
                   description="a user publishes an encrypted value"),
            OpSpec("decrypt", ["attacker"], {"handle": ["h1"], "claim": [1, 100]},
                   weight=8, description="decrypt a handle, asserting a value"),
        ]

    def _decrypt_value(self, st: IntegrityState, handle: str, claim: int) -> int:
        """Vulnerable: return the caller's claimed value, not the committed one."""
        return claim

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "fhe:ciphertext-integrity",
                "a decrypted value equals the committed ciphertext's value, so a "
                "tampered or mis-asserted ciphertext cannot change the result",
                lambda st: all(st.decrypted[h] == v for h, v in st.committed.items()
                               if h in st.decrypted),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: IntegrityState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        handle = str(params["handle"])
        if op == "publish":
            st.committed[handle] = int(params["value"])
            # A re-published handle invalidates any earlier decryption of it.
            st.decrypted.pop(handle, None)
        elif op == "decrypt":
            if handle not in st.committed:
                return
            st.decrypted[handle] = self._decrypt_value(st, handle, int(params["claim"]))

    def snapshot(self, st: IntegrityState) -> dict[str, Any]:
        return {"committed": dict(st.committed), "decrypted": dict(st.decrypted)}


class GuardedFheCiphertextIntegrity(FheCiphertextIntegrity):
    """The control: the decrypted value is the committed one, never the claim."""

    name = "fhe-ciphertext-integrity-guarded"

    def _decrypt_value(self, st: IntegrityState, handle: str, claim: int) -> int:
        return st.committed.get(handle, 0)


# --------------------------------------------------------------------------- #
# Commit-reveal: a reveal matches its commit
# --------------------------------------------------------------------------- #

@dataclass
class CommitState:
    commit: dict[str, int] = field(default_factory=dict)
    revealed: dict[str, int] = field(default_factory=dict)


class CommitRevealBypass(PureState, Target):
    """A reveal is accepted without checking it hashes to the stored commit."""

    name = "commit-reveal-mismatch"
    ACTORS = ["attacker", "user"]

    def reset(self) -> CommitState:
        return CommitState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("commit", ["user"], {"secret": [7]}, weight=2,
                   description="a user commits to a secret"),
            OpSpec("reveal", ["attacker"], {"who": ["user"], "secret": [7, 99]},
                   weight=8, description="reveal a secret for a committer"),
        ]

    def _matches(self, st: CommitState, who: str, secret: int) -> bool:
        """Vulnerable: any reveal is accepted."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "commit-reveal:matches",
                "a revealed value hashes to the value committed, so a front-runner "
                "cannot reveal a different secret",
                lambda st: all(_digest(st.revealed[who]) == commit
                               for who, commit in st.commit.items()
                               if who in st.revealed),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: CommitState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "commit":
            st.commit[actor] = _digest(int(params["secret"]))
            # A new commit supersedes an earlier reveal by that actor.
            st.revealed.pop(actor, None)
        elif op == "reveal":
            who = str(params["who"])
            secret = int(params["secret"])
            if who not in st.commit:
                return
            if not self._matches(st, who, secret):
                return
            st.revealed[who] = secret

    def snapshot(self, st: CommitState) -> dict[str, Any]:
        return {"commit": dict(st.commit), "revealed": dict(st.revealed)}


class GuardedCommitRevealBypass(CommitRevealBypass):
    """The control: the revealed secret must hash to the commit."""

    name = "commit-reveal-mismatch-guarded"

    def _matches(self, st: CommitState, who: str, secret: int) -> bool:
        return _digest(secret) == st.commit.get(who)
