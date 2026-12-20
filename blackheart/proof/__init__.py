"""Proof-shaped evidence: obligations a machine can discharge.

``lean`` emits a Lean 4 statement from a numeric model and checks it only when a
Lean binary resolves; the repository never depends on one.
"""

from .lean import LeanCheck, check_lean, emit_lean

__all__ = ["LeanCheck", "check_lean", "emit_lean"]
