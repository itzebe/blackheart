"""The gate: nothing proceeds on a target whose claims were never falsified."""

from __future__ import annotations

from pathlib import Path

from .ledger import TESTED, BeliefLedger, tree_digest


class BeliefError(RuntimeError):
    """The target has not been falsified, so it may not be believed or used."""

    def __init__(self, message: str, ledger: BeliefLedger | None = None):
        super().__init__(message)
        self.ledger = ledger


def require_belief(target: str | Path, ledger: BeliefLedger | None) -> None:
    """Fail closed unless every claim was subjected to a real attempt.

    An absent ledger is not "nothing to worry about"; it is an un-falsified
    target. A ledger whose digest no longer matches the target is stale and is
    refused. ``UNTESTABLE`` claims make the ledger ``UNTESTED`` and are refused.
    """
    if ledger is None:
        raise BeliefError(
            "no belief ledger: the target has not been falsified; run "
            "`blackheart belief PATH` first")
    if ledger.status != TESTED:
        detail = "; ".join(ledger.reasons) or "no claim was actually tested"
        raise BeliefError(f"belief is UNTESTED: {detail}", ledger)
    try:
        current = tree_digest(target)
    except (OSError, ValueError) as exc:
        raise BeliefError(f"cannot bind the target: {exc}", ledger) from exc
    if ledger.digest != current:
        raise BeliefError(
            "the belief ledger is stale: the target changed since it was "
            "falsified; re-run `blackheart belief PATH`", ledger)
