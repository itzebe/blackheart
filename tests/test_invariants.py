"""Tests for the stateful invariant-breaking engine: fuzz, minimise, reproduce."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from blackheart.harness.fixture import (  # noqa: E402
    build_engine,
    classify_reachability,
    fixed_holds_demonstration,
    known_exploit_demonstration,
    known_exploit_sequence,
)
from blackheart.invariants import FuzzEngine, InvariantSpec, Op  # noqa: E402


class InvariantEngineTests(unittest.TestCase):
    def test_vulnerable_vault_exhibits_donation_inflation(self):
        demo = known_exploit_demonstration()
        self.assertTrue(demo["vulnerable"])
        self.assertEqual(demo["victim_principal"], 1000)
        self.assertEqual(demo["victim_shares"], 0)
        self.assertEqual(demo["victim_redeemable"], 0)

    def test_fixed_vault_survives_the_same_sequence(self):
        demo = fixed_holds_demonstration()
        self.assertTrue(demo["fixed_holds"])
        self.assertEqual(demo["violations"], [])

    def test_fuzz_finds_violation_on_vulnerable(self):
        engine = build_engine(vulnerable=True)
        result = engine.fuzz(runs=200, steps=20, seed=0)
        self.assertGreater(result["violations_found"], 0)

    def test_fuzz_finds_nothing_on_fixed(self):
        engine = build_engine(vulnerable=False)
        result = engine.fuzz(runs=1000, steps=30, seed=0)
        self.assertEqual(result["violations_found"], 0)

    def test_minimised_sequence_is_shorter_and_still_fails(self):
        engine = build_engine(vulnerable=True)
        # A long sequence that is already known to violate; minimisation should keep
        # only the operations required to reproduce the violation.
        long_seq = [
            Op("donate", "attacker", {"amount": 1}),
            Op("deposit", "attacker", {"amount": 1}),
            Op("donate", "attacker", {"amount": 10000}),
            Op("deposit", "victim", {"amount": 1000}),
            Op("deposit", "attacker", {"amount": 5}),
            Op("donate", "victim", {"amount": 2}),
        ]
        pre_violations, _ = engine.run_sequence(long_seq)
        self.assertTrue(any(v.invariant == "principal_preserved" for v in pre_violations))
        minimized = engine.minimize(long_seq, "principal_preserved")
        self.assertLessEqual(len(minimized), len(long_seq))
        violations, _ = engine.run_sequence(minimized)
        self.assertTrue(any(v.invariant == "principal_preserved" for v in violations))

    def test_reproduction_is_deterministic(self):
        engine = build_engine(vulnerable=True)
        seq = known_exploit_sequence()
        r1 = engine.reproduce(seq, "principal_preserved")
        r2 = engine.reproduce(seq, "principal_preserved")
        self.assertTrue(r1["reproduced"])
        self.assertTrue(r2["reproduced"])
        self.assertEqual(r1["final_state"], r2["final_state"])

    def test_saved_seed_replays_to_same_counterexample(self):
        engine = build_engine(vulnerable=True)
        result = engine.fuzz(runs=50, steps=20, seed=1234)
        self.assertGreater(result["violations_found"], 0)
        ce = result["counterexamples"][0]
        # Re-run the exact saved sequence and confirm the same violation.
        from blackheart.invariants import Op as _Op

        seq = [_Op.from_dict(d) for d in ce["sequence"]]
        violations, _ = engine.run_sequence(seq)
        self.assertTrue(any(v.invariant == ce["invariant"] for v in violations))

    def test_hunt_minimises_reproduces_and_classifies(self):
        engine = build_engine(vulnerable=True)
        result = engine.hunt(runs=300, steps=25, seed=0, reachability=classify_reachability)
        self.assertGreater(result["violations_found"], 0)
        for ce in result["counterexamples"]:
            self.assertTrue(ce["reproduced"])
            self.assertLessEqual(ce["minimized_length"], len(ce["sequence"]))
            self.assertIn("permissionless", ce["reachable"])
            self.assertIn("def test_regression_", ce["regression_test"])

    def test_emitted_regression_test_is_importable_source(self):
        engine = build_engine(vulnerable=True)
        seq = known_exploit_sequence()
        src = engine.emit_regression_test(seq, "principal_preserved")
        compile(src, "<regression>", "exec")  # raises SyntaxError if malformed

    def test_violation_predicate_error_is_reported_not_crashed(self):
        engine = FuzzEngine(
            system_factory=lambda: _Dummy(),
            invariants=[InvariantSpec("boom", lambda s: 1 / 0)],
            actors=["a"],
        )
        violations, _ = engine.run_sequence([Op("noop", "a", {})])
        self.assertEqual(len(violations), 1)
        self.assertIn("raised", violations[0].message)


class _Dummy:
    def operations(self):
        return ["noop"]

    def apply(self, op, actor, args):
        return {}

    def state(self):
        return {}

    def clone(self):
        return _Dummy()


if __name__ == "__main__":
    unittest.main()
