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

* the exact reference covers ``+ - * / ** %`` and comparisons; bit operations
  and shifts have no rational counterpart and are ``UNSUPPORTED``, so a function
  using them is asserted on the integer side alone (``integer-only``);
* a data-dependent iteration has no exact fixed point -- the exact run stops at
  sixteen steps and is ``UNSUPPORTED`` beyond them;
* the input grid is declared or derived from the source, never discovered -- the
  engine cannot prove the grid contains the adversarial corner, only that it
  checked what it was given (and it says which parameters were derived);
* a source function is read only when its body is in the documented subset; every
  other statement is a named ``UNMODELLED`` gap with ``file:line``.
"""

from __future__ import annotations

from .binding import MathBinding, bind_math_source
from .engine import ModelError, run_math, with_invariants
from .expr import EXACT, INT, Evaluator, Helper, MathRevert, Unsupported
from .model import (
    ALGORITHM,
    BLOCKED,
    INCOMPLETE,
    INTEGER_ONLY,
    INTEGER_VS_EXACT,
    NO_WITNESS,
    PROVEN,
    UNMODELLED,
    UNPROVEN,
    WITNESS,
    Assign,
    Branch,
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
    "Branch", "Iterate", "MathBinding", "MathInvariant", "MathModel", "MathParam", "MathResult",
    "MathRevert", "MathWitness", "ModelError", "NO_WITNESS", "PROVEN", "SourceModel", "UNPROVEN",
    "UNMODELLED", "Unsupported", "WITNESS", "extract_function", "run_math",
    "with_invariants", "bind_math_source",
]
