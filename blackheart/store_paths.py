"""Where the durable stores live, and how to move them for one run.

The defaults are the repository's own ``research/private`` tree: a mission run
from the checkout writes there, and an operator reads it back. That is correct for
an operator and wrong for a test: a fixture run reproducing the same witness
derives the same content-addressed finding id, so a suite run used to overwrite a
live finding's status in the operator's store with the unconfirmed state of the
fixture run.

Each store is therefore resolvable from the environment (``BLACKHEART_FINDINGS_
ROOT``, ``BLACKHEART_EVIDENCE_ROOT``, ``BLACKHEART_REPORTS_ROOT``). The test suite
points all three at a session temporary directory, so the suite can never rewrite
an operator's record.
"""

from __future__ import annotations

import os


def _root(kind: str, default: str) -> str:
    return os.environ.get(f"BLACKHEART_{kind.upper()}_ROOT") or default


def findings_root() -> str:
    return _root("findings", "research/private/findings")


def evidence_root() -> str:
    return _root("evidence", "research/private/evidence")


def reports_root() -> str:
    return _root("reports", "research/private/reports")


def registry_root() -> str:
    """Where auto-registered targets live, one record per program.

    Separate from the package registry on purpose: an unattended run must not
    rewrite the repository's own reviewed data. A record written here is read back
    by :func:`blackheart.watch.registry.load_registry` (the overlay wins on the
    same slug, so a correction is possible) and can be promoted into
    ``targets.json`` by review.
    """
    return _root("registry", "research/private/registry")
