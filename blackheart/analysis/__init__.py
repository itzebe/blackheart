"""Sound static analyses that a verdict can stand on.

``abstract`` is an interval domain over the same expression trees the numeric
model executes. It over-approximates, so a property it proves holds for *every*
input in the declared range -- not a sample -- and a property it cannot decide is
``UNKNOWN``, never a negative.
"""

from .abstract import AbstractResult, Interval, abstract_eval, run_abstract

__all__ = ["Interval", "AbstractResult", "abstract_eval", "run_abstract"]
