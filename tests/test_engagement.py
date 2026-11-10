"""Integration test: the full attack loop on the self-owned fixture program."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from blackheart.engagement import Engagement  # noqa: E402
from blackheart.harness.fixture import build_fixture_harness, classify_reachability  # noqa: E402
from blackheart.models import CONFIRMED, Finding  # noqa: E402
from blackheart.programs import ProgramRegistry  # noqa: E402
from blackheart.verification import GATES, Verifier  # noqa: E402


class EngagementIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.program = ProgramRegistry().load("fixture-vault")
        self.eng = Engagement(self.program, os.path.join(self.tmp, "fixture-vault"))

    def test_authorization_then_objectives_then_chains(self):
        record = self.eng.verify_authorization()
        self.assertTrue(record["all_mandatory_checks_passed"])
        decision = self.eng.decide()
        self.assertTrue(decision.allows_active_testing)

        objectives = self.eng.generate_objectives(entry_points=["deposit", "withdraw", "donate"])
        self.assertGreater(len(objectives), 10)
        chains = self.eng.generate_chains(objectives)
        self.assertGreater(len(chains), 5)

        summary = self.eng.summary()
        self.assertGreaterEqual(summary["objectives"], len(objectives))
        self.assertGreaterEqual(summary["chains"], len(chains))

    def test_stateful_hunt_preserves_evidence(self):
        harness = build_fixture_harness(vulnerable=True)
        result = self.eng.run_stateful_hunt(
            system_factory=harness.system_factory,
            invariants=harness.invariants,
            runs=300,
            steps=25,
            seed=0,
            arg_generators=harness.arg_generators,
            reachability=classify_reachability,
        )
        self.assertGreater(result["violations_found"], 0)
        self.assertGreaterEqual(len(self.eng.ledger.evidence()), 1)
        # Evidence artefact must exist and hash-verify.
        ev_rows = self.eng.ledger.evidence()
        from blackheart.models import Evidence

        ev = Evidence(**ev_rows[0])
        self.assertTrue(self.eng.evidence.verify_artifact(ev))

    def test_unauthorized_program_blocks_hunt(self):
        prog = ProgramRegistry().load("fixture-vault")
        prog.self_owned = False
        prog.nigerian_eligible = "unknown"
        eng = Engagement(prog, os.path.join(self.tmp, "blocked"))
        harness = build_fixture_harness(vulnerable=True)
        from blackheart.authorization import AuthorizationError

        with self.assertRaises(AuthorizationError):
            eng.run_stateful_hunt(
                system_factory=harness.system_factory,
                invariants=harness.invariants,
                runs=10,
                steps=5,
            )

    def test_end_to_end_confirmed_finding_and_report(self):
        # Discover a counterexample, turn it into a finding, verify, report.
        harness = build_fixture_harness(vulnerable=True)
        result = self.eng.run_stateful_hunt(
            system_factory=harness.system_factory,
            invariants=harness.invariants,
            runs=300,
            steps=25,
            seed=0,
            arg_generators=harness.arg_generators,
            reachability=classify_reachability,
        )
        ce = result["counterexamples"][0]
        finding = Finding.new(
            title=f"Invariant {ce['invariant']} broken",
            target=self.program.in_scope[0].name,
            component="vault",
            reproduction_steps=[f"{o['op']}({o['actor']}, {o['args']})" for o in ce["minimized_sequence"]],
            impact="victim loses principal to share-price inflation",
            root_cause="share price uses raw token balance",
        )
        gates = {g: {"pass": True, "note": "established by harness"} for g in GATES}
        verifier = Verifier()
        self.eng.verify_finding(finding, gates, verifier)
        self.assertEqual(finding.classification, CONFIRMED)
        paths = self.eng.write_report(finding)
        self.assertTrue(os.path.exists(paths["markdown"]))

    def test_ledger_never_loses_prior_records(self):
        self.eng.generate_objectives(entry_points=["deposit"])
        n1 = len(self.eng.ledger.objectives())
        self.eng.generate_objectives(entry_points=["deposit"])
        n2 = len(self.eng.ledger.objectives())
        self.assertGreater(n2, n1)  # append-only, nothing overwritten


if __name__ == "__main__":
    unittest.main()
