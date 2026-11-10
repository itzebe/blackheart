"""Local, deterministic harnesses used to exercise the engine end-to-end.

The fixtures here are synthetic, self-contained models with *deliberate* defects so
the invariant-breaking engine, minimiser, reproducer and verifier can be shown to
work against a real reachable counterexample. They are not claims about any live
target; they are the engine's own test double.
"""
