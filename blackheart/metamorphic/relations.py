"""Structural knowledge for metamorphic relations over a target's operation surface.

A metamorphic relation compares two *executions of the same target* that should
be equivalent (or ordered) by the semantics the developer assumes. Nothing here
is written per target: the relations are inferred from the operation surface --
an operation and its inverse by name, an operation with a splittable amount, and
the same operation invoked by two distinct unprivileged actors. That is what
makes the engine universal: any language whose model implements the ``Target``
protocol exposes the same surface, so the same inference runs on Solidity,
Substrate, Anchor, JS/TS, Python and Cosmos models alike.

This module holds only the static knowledge (name tables, parameter roles,
normalisation). It never executes a target; :mod:`blackheart.metamorphic.engine`
does that behind the execution gate.
"""

from __future__ import annotations

from typing import Any, Iterable, Optional

from ..invariants.engine import OpSpec

#: Operation name pairs that undo one another. Matched on the *normalised* name
#: (lower-cased, non-alphanumerics removed), so ``removeLiquidity`` and
#: ``remove_liquidity`` are the same word. The list is deliberately broad: a
#: missing pair is a relation the engine never tries, so breadth widens recall
#: without inventing a single relation.
INVERSE_PAIRS: tuple[tuple[str, str], ...] = (
    ("deposit", "withdraw"),
    ("deposit", "redeem"),
    ("mint", "burn"),
    ("mint", "redeem"),
    ("supply", "redeem"),
    ("supply", "withdraw"),
    ("stake", "unstake"),
    ("stake", "withdraw"),
    ("lock", "unlock"),
    ("lock", "withdraw"),
    ("borrow", "repay"),
    ("addliquidity", "removeliquidity"),
    ("addliquidity", "remove"),
    ("provide", "remove"),
    ("join", "exit"),
    ("enter", "exit"),
    ("open", "close"),
    ("buy", "sell"),
    ("wrap", "unwrap"),
    ("pledge", "unpledge"),
    ("delegate", "undelegate"),
    ("bond", "unbond"),
    ("lend", "redeem"),
    ("increase", "decrease"),
    ("add", "remove"),
    ("fund", "defund"),
    ("subscribe", "redeem"),
    ("purchase", "refund"),
    ("bid", "cancel"),
    ("offer", "accept"),
    ("list", "delist"),
    ("enqueue", "dequeue"),
    ("mint", "withdraw"),
    ("credit", "debit"),
)

#: Parameter names that name *where value goes*, not *how much*. An amount-like
#: parameter is the one the relation varies; every other parameter is held fixed
#: between the two runs, so a divergence cannot be blamed on a different
#: recipient.
POINTER_TOKENS: tuple[str, ...] = (
    "to", "from", "recipient", "receiver", "spender", "owner", "account",
    "who", "addr", "address", "target", "beneficiary", "delegate", "user",
    "src", "dst", "onbehalfof", "on_behalf_of", "operator", "caller",
    "payer", "payee", "dest", "sender",
)

#: Parameter names that look numeric but are not a quantity to split (an index,
#: a deadline, a flag). Splitting these is meaningless.
_NON_AMOUNT_TOKENS: tuple[str, ...] = (
    "id", "index", "idx", "nonce", "deadline", "timestamp", "time", "block",
    "round", "epoch", "slot", "flag", "mode", "kind", "type", "version",
    "count", "len", "size",
)


#: Actor-name tokens that denote a privileged role. A relation that compares two
#: actors assumes they are interchangeable, which is false when one is an owner,
#: an admin or a keeper: the privileged actor is allowed to do what the other is
#: not, and the "asymmetry" is the access control working, not a bug.
PRIVILEGED_TOKENS: tuple[str, ...] = (
    "owner", "admin", "governance", "governor", "keeper", "guardian",
    "operator", "treasury", "deployer", "controller", "manager", "multisig",
    "timelock", "dao", "team", "feerecipient", "authority", "signer",
    "relayer", "strategist", "guard", "pauser", "minter", "burner",
)


def canonical(name: str) -> str:
    """Lower-case a name and drop every non-alphanumeric character."""
    return "".join(ch for ch in str(name).lower() if ch.isalnum())


def is_privileged(actor: str) -> bool:
    low = str(actor).lower()
    return any(token in low for token in PRIVILEGED_TOKENS)


def is_pointer(name: str) -> bool:
    low = str(name).lower()
    return any(token in low for token in POINTER_TOKENS)


def amount_param(op: OpSpec) -> Optional[tuple[str, list[int], int]]:
    """The integer quantity an operation moves, as ``(name, values, max)``.

    Returns ``None`` when the operation carries no positive integer quantity a
    relation could vary (a pure view, a call that takes only an address, an op
    whose only numeric parameters are indices or flags). A relation that needs an
    amount is skipped, never guessed.
    """
    best: Optional[tuple[str, list[int], int]] = None
    for name, domain in op.param_domain.items():
        ints = [int(v) for v in domain
                if isinstance(v, int) and not isinstance(v, bool) and int(v) > 0]
        if not ints:
            continue
        low = str(name).lower()
        if is_pointer(name) or any(tok in low for tok in _NON_AMOUNT_TOKENS):
            continue
        hi = max(ints)
        if best is None or hi > best[2]:
            best = (str(name), sorted(set(ints)), hi)
    return best


def fill_params(op: OpSpec, amount_name: str, amount: int,
                actor: str) -> dict[str, Any]:
    """A concrete call: ``amount`` for the varied parameter, everything else fixed.

    A pointer-like parameter resolves to the actor when the actor is a legal
    value, so value the operation credits lands with the actor the relation is
    about instead of an arbitrary first domain value. A non-pointer parameter
    takes its first declared value, identically in both runs.
    """
    params: dict[str, Any] = {}
    for name, domain in op.param_domain.items():
        if name == amount_name:
            params[name] = int(amount)
        elif domain:
            if is_pointer(name) and actor in domain:
                params[name] = actor
            else:
                params[name] = domain[0]
    return params


def inverse_of(op: OpSpec, ops: Iterable[OpSpec]) -> Optional[OpSpec]:
    """The operation that undoes ``op``, by name, or ``None``.

    A forward op may match several pairs; the first inverse that also carries an
    integer quantity is chosen, because the round trip has to hand the inverse a
    number of units to unwind.
    """
    key = canonical(op.name)
    by_name = {canonical(o.name): o for o in ops}
    for fwd, inv in INVERSE_PAIRS:
        if fwd == key and inv in by_name:
            candidate = by_name[inv]
            if candidate is not op and amount_param(candidate) is not None:
                return candidate
    return None


def attacker_actor(target: Any) -> str:
    """The actor the relations are about: the attacker, else the first actor."""
    from ..value import is_attacker_actor

    actors: list[str] = []
    for op in target.ops():
        for actor in op.actors:
            if actor not in actors:
                actors.append(actor)
    for actor in actors:
        if is_attacker_actor(actor):
            return actor
    return actors[0] if actors else "attacker"


def other_actor(target: Any, actor: str) -> Optional[str]:
    """A second *unprivileged* actor distinct from ``actor``, if one exists.

    A privileged actor is never returned: comparing an owner with an attacker
    would report the access control as an asymmetry, which it is not.
    """
    for op in target.ops():
        for candidate in op.actors:
            if candidate == actor or is_privileged(candidate):
                continue
            return candidate
    return None
