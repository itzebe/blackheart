"""Exact-rational differential over a contract's own fixed-point arithmetic.

The class this closes is the one no state machine can express: a *numerics-defined
invariant*. A solver that must land on its curve, a share conversion that must not
return more than it took, a fixed-point multiply that must round in the safe
direction -- each is a property of the numbers, and the defect is invisible to a
search over operations.

``run_math`` executes the same model twice (Solidity integers and exact
:class:`fractions.Fraction`) and reports the smallest input where the integer run
breaks a declared property the exact run holds. A bounded sweep that finds nothing
is ``NO_WITNESS`` -- never "safe".

Honest limits, printed with every result:

* the exact reference covers ``+ - * / **`` and comparisons; bit operations,
  shifts and modulo have no rational counterpart and are ``UNSUPPORTED``;
* the input grid is declared, not discovered -- the engine cannot prove the grid
  contains the adversarial corner, only that it checked what it was given;
* a source function is read only when its body is in the documented subset; every
  other statement is a named ``UNMODELLED`` gap with ``file:line``.
"""

from __future__ import annotations

from .engine import ModelError, run_math, with_invariants
from .expr import EXACT, INT, Evaluator, Helper, MathRevert, Unsupported
from .model import (
    ALGORITHM,
    BLOCKED,
    INCOMPLETE,
    INTEGER_ONLY,
    INTEGER_VS_EXACT,
    NO_WITNESS,
    UNMODELLED,
    WITNESS,
    Assign,
    Guard,
    Iterate,
    MathInvariant,
    MathModel,
    MathParam,
    MathResult,
    MathWitness,
)
from .source import ExtractionGap, SourceModel, extract_function

__all__ = [
    "ALGORITHM", "BLOCKED", "EXACT", "Evaluator", "ExtractionGap", "Guard",
    "Helper", "INCOMPLETE", "INT", "INTEGER_ONLY", "INTEGER_VS_EXACT", "Assign",
    "Iterate", "MathInvariant", "MathModel", "MathParam", "MathResult",
    "MathRevert", "MathWitness", "ModelError", "NO_WITNESS", "SourceModel",
    "UNMODELLED", "Unsupported", "WITNESS", "extract_function", "run_math",
    "with_invariants",
]
