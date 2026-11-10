"""Regression tests for the CLI authorization gate — the safety-critical surface.

These exercise the actual command-line entry point (``blackheart.cli.main``), not the
library, so a change that weakens the gate at the CLI layer is caught here. The gate
must block active testing for any target that is not AUTHORIZED, while still allowing
the self-owned fixture to be attacked locally.
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from blackheart import cli  # noqa: E402
from blackheart.programs import DATA_DIR  # noqa: E402


class CliGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def _run(self, argv):
        """Run the CLI in-process and capture stdout; return (exit_code, parsed_json)."""
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(["--root", self.tmp] + argv)
        out = buf.getvalue().strip()
        parsed = json.loads(out) if out.startswith("{") else None
        return code, parsed

    def test_self_owned_fixture_authorizes_active_testing(self):
        code, payload = self._run(["authorize", "fixture-vault"])
        self.assertEqual(code, 0)
        self.assertTrue(payload["active_testing_allowed"])
        self.assertIn("active_testing", payload["decision"]["allowed_actions"])

    def test_hunt_is_refused_for_a_non_authorized_program(self):
        """A program whose only asset is UNKNOWN must not permit a hunt."""
        program = {
            "program_id": "unknown-target",
            "name": "Unresolved external target",
            "platform": "external",
            "program_url": "https://example.invalid/security",
            "status": "active",
            "scope_url": "https://example.invalid/security/scope",
            "self_owned": False,
            "in_scope": [
                {
                    "name": "mystery-contract",
                    "asset_type": "evm",
                    "classification": "UNKNOWN",
                    "notes": "Authorization not established.",
                }
            ],
            "out_of_scope": [],
            "rules": [],
            "safe_harbor": "unknown",
            "poc_required": "unknown",
            "kyc_required": "unknown",
            "nigerian_eligible": "unknown",
            "payout_feasible": "unknown",
            "zero_cost": "unknown",
            "last_verified": "",
            "evidence": [],
        }
        path = os.path.join(DATA_DIR, "unknown-target.json")
        with open(path, "w") as fh:
            json.dump(program, fh)
        try:
            code, payload = self._run(["authorize", "unknown-target"])
            self.assertNotEqual(code, 0, "gate must fail closed for an UNKNOWN asset")
            self.assertFalse(payload["active_testing_allowed"])
            self.assertEqual(payload["decision"]["classification"], "UNKNOWN")

            # The hunt command must refuse rather than run.
            code, _ = self._run(["hunt", "unknown-target"])
            self.assertEqual(code, 2, "hunt must exit non-zero when the gate refuses")
        finally:
            os.remove(path)

    def test_out_of_scope_asset_blocks_even_when_program_is_active(self):
        program = {
            "program_id": "scope-test",
            "name": "Active program with an excluded asset",
            "platform": "external",
            "program_url": "https://example.invalid/security",
            "status": "active",
            "scope_url": "https://example.invalid/security/scope",
            "self_owned": False,
            "in_scope": [],
            "out_of_scope": [
                {
                    "name": "excluded-contract",
                    "asset_type": "evm",
                    "classification": "OUT_OF_SCOPE",
                    "notes": "Explicitly excluded by the program.",
                }
            ],
            "rules": [],
            "safe_harbor": "yes",
            "poc_required": "yes",
            "kyc_required": "no",
            "nigerian_eligible": "yes",
            "payout_feasible": "yes",
            "zero_cost": "yes",
            "last_verified": "",
            "evidence": [],
        }
        path = os.path.join(DATA_DIR, "scope-test.json")
        with open(path, "w") as fh:
            json.dump(program, fh)
        try:
            code, payload = self._run(["authorize", "scope-test", "--asset", "excluded-contract"])
            self.assertNotEqual(code, 0)
            self.assertFalse(payload["active_testing_allowed"])
            self.assertEqual(payload["decision"]["classification"], "OUT_OF_SCOPE")
        finally:
            os.remove(path)

    def test_production_actions_are_always_blocked(self):
        _, payload = self._run(["authorize", "fixture-vault"])
        blocked = payload["decision"]["blocked_actions"]
        for action in ("production_exploitation", "dos", "data_exfiltration", "social_engineering"):
            self.assertIn(action, blocked)

    def test_missing_safe_harbor_blocks_even_with_authorized_asset(self):
        program = {
            "program_id": "no-harbor",
            "name": "Program without safe harbor",
            "platform": "external",
            "program_url": "https://example.invalid/security",
            "status": "active",
            "scope_url": "https://example.invalid/security/scope",
            "self_owned": False,
            "in_scope": [
                {
                    "name": "some-contract",
                    "asset_type": "evm",
                    "classification": "AUTHORIZED",
                    "notes": "In scope.",
                }
            ],
            "out_of_scope": [],
            "rules": [],
            "safe_harbor": "no",
            "poc_required": "yes",
            "kyc_required": "no",
            "nigerian_eligible": "yes",
            "payout_feasible": "yes",
            "zero_cost": "yes",
            "last_verified": "",
            "evidence": [],
        }
        path = os.path.join(DATA_DIR, "no-harbor.json")
        with open(path, "w") as fh:
            json.dump(program, fh)
        try:
            code, payload = self._run(["authorize", "no-harbor"])
            self.assertNotEqual(code, 0)
            self.assertFalse(payload["active_testing_allowed"])
            self.assertEqual(payload["decision"]["classification"], "UNKNOWN")
        finally:
            os.remove(path)


class CliReportGateTests(unittest.TestCase):
    """A submission-ready report must not be produced for an unverified finding."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def _write(self, name, payload):
        path = os.path.join(self.tmp, name)
        with open(path, "w") as fh:
            json.dump(payload, fh)
        return path

    def _base_finding(self):
        return {
            "finding_id": "bh-test",
            "title": "t",
            "target": "vault-fixture",
            "classification": "NEEDS_MORE_EVIDENCE",
            "attacker_prerequisites": "permissionless",
            "reproduction_steps": "1. step one\n2. step two",
            "limitations": "synthetic",
        }

    def test_report_refuses_a_non_confirmed_finding(self):
        path = self._write("f.json", self._base_finding())
        import io
        from contextlib import redirect_stderr

        err = io.StringIO()
        with redirect_stderr(err):
            code = cli.main(["--root", self.tmp, "report", path, "--out", self.tmp])
        self.assertEqual(code, 1)
        self.assertIn("refusing", err.getvalue())

    def test_report_refuses_confirmed_with_failing_gates(self):
        finding = self._base_finding()
        finding["classification"] = "CONFIRMED"
        finding["gates"] = {"reachability": {"pass": True}, "impact": {"pass": False}}
        path = self._write("f2.json", finding)
        import io
        from contextlib import redirect_stderr

        err = io.StringIO()
        with redirect_stderr(err):
            code = cli.main(["--root", self.tmp, "report", path, "--out", self.tmp])
        self.assertEqual(code, 1)

    def test_string_fields_render_as_bullets_and_steps(self):
        from blackheart.models import Finding
        from blackheart.report import render_markdown

        finding = Finding(**self._base_finding())
        md = render_markdown(finding)
        self.assertIn("1. step one", md)
        self.assertIn("2. step two", md)
        self.assertIn("- permissionless", md)

    def test_verify_uses_embedded_gates_when_none_supplied(self):
        """A finding that carries its own gate evidence must be judged on it."""
        finding = self._base_finding()
        finding["gates"] = {
            g: {"pass": True, "note": "ok"}
            for g in (
                "reachability",
                "control",
                "defense_bypass",
                "reproduction",
                "impact",
                "independent_verification",
                "scope",
            )
        }
        path = self._write("verified.json", finding)
        import io
        from contextlib import redirect_stdout

        out = io.StringIO()
        with redirect_stdout(out):
            code = cli.main(["--root", self.tmp, "verify", path])
        self.assertEqual(code, 0)
        self.assertIn("CONFIRMED", out.getvalue())

    def test_verify_fails_closed_when_no_gate_evidence(self):
        """No embedded gates and no --gates must not yield CONFIRMED."""
        path = self._write("nogates.json", self._base_finding())
        import io
        from contextlib import redirect_stdout

        out = io.StringIO()
        with redirect_stdout(out):
            cli.main(["--root", self.tmp, "verify", path])
        self.assertNotIn("CONFIRMED", out.getvalue())


if __name__ == "__main__":
    unittest.main()
