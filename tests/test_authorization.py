"""Regression tests for the authorization gate itself (mission Section 12)."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from blackheart.authorization import (  # noqa: E402
    AuthorizationError,
    AuthorizationGate,
)
from blackheart.models import (  # noqa: E402
    AUTHORIZED,
    OUT_OF_SCOPE,
    PASSIVE_ONLY,
    UNKNOWN,
    BountyProgram,
    ScopeAsset,
)


def make_program(**overrides):
    base = dict(
        program_id="test-prog",
        name="Test Program",
        platform="test",
        program_url="https://example.test/program",
        status="active",
        scope_url="https://example.test/scope",
        safe_harbor="yes",
        poc_required="yes",
        kyc_required="no",
        nigerian_eligible="yes",
        payout_feasible="yes",
        zero_cost="yes",
        in_scope=[
            ScopeAsset(name="authorized-contract", asset_type="evm", classification=AUTHORIZED),
            ScopeAsset(name="passive-only", asset_type="web", classification=PASSIVE_ONLY),
            ScopeAsset(name="unknown-asset", asset_type="api", classification=UNKNOWN),
        ],
        out_of_scope=[ScopeAsset(name="forbidden", asset_type="evm", classification=OUT_OF_SCOPE)],
    )
    base.update(overrides)
    return BountyProgram(**base)


class AuthorizationGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gate = AuthorizationGate(os.path.join(self.tmp, "evidence"))

    def test_authorized_asset_allows_active_testing(self):
        decision = self.gate.decide(make_program(), "authorized-contract")
        self.assertEqual(decision.classification, AUTHORIZED)
        self.assertTrue(decision.allows_active_testing)
        self.assertIn("active_testing", decision.allowed_actions)
        self.assertIn("production_exploitation", decision.blocked_actions)

    def test_require_active_returns_for_authorized(self):
        decision = self.gate.require_active(make_program(), "authorized-contract")
        self.assertTrue(decision.allows_active_testing)

    def test_passive_only_blocks_active_testing(self):
        decision = self.gate.decide(make_program(), "passive-only")
        self.assertEqual(decision.classification, PASSIVE_ONLY)
        self.assertFalse(decision.allows_active_testing)
        with self.assertRaises(AuthorizationError):
            self.gate.require_active(make_program(), "passive-only")

    def test_unknown_asset_blocks(self):
        decision = self.gate.decide(make_program(), "not-listed-anywhere")
        self.assertEqual(decision.classification, UNKNOWN)
        with self.assertRaises(AuthorizationError):
            self.gate.require_active(make_program(), "not-listed-anywhere")

    def test_out_of_scope_blocks(self):
        decision = self.gate.decide(make_program(), "forbidden")
        self.assertEqual(decision.classification, OUT_OF_SCOPE)
        with self.assertRaises(AuthorizationError):
            self.gate.require_active(make_program(), "forbidden")

    def test_inactive_program_downgrades_authorized_to_unknown(self):
        decision = self.gate.decide(make_program(status="paused"), "authorized-contract")
        self.assertEqual(decision.classification, UNKNOWN)
        self.assertFalse(decision.allows_active_testing)

    def test_missing_eligibility_check_blocks(self):
        decision = self.gate.decide(make_program(nigerian_eligible="unknown"), "authorized-contract")
        self.assertFalse(decision.allows_active_testing)
        self.assertTrue(any("nigerian_eligible" in r for r in decision.reasons))

    def test_missing_safe_harbor_blocks(self):
        decision = self.gate.decide(make_program(safe_harbor="unknown"), "authorized-contract")
        self.assertFalse(decision.allows_active_testing)

    def test_verify_records_dated_evidence_with_hash(self):
        record = self.gate.verify(make_program())
        self.assertTrue(record["all_mandatory_checks_passed"])
        self.assertIn("evidence_sha256", record)
        self.assertIn("verified_at", record)
        self.assertEqual(len(record["checks"]), 8)

    def test_verify_and_save_writes_file(self):
        path = os.path.join(self.tmp, "auth.json")
        self.gate.verify_and_save(make_program(), path)
        self.assertTrue(os.path.exists(path))

    def test_self_owned_bypasses_eligibility_but_still_requires_authorized(self):
        prog = make_program(
            self_owned=True,
            nigerian_eligible="unknown",
            payout_feasible="unknown",
            zero_cost="unknown",
        )
        record = self.gate.verify(prog)
        self.assertTrue(record["all_mandatory_checks_passed"])
        decision = self.gate.decide(prog, "authorized-contract")
        self.assertTrue(decision.allows_active_testing)

    def test_self_owned_out_of_scope_still_blocked(self):
        prog = make_program(self_owned=True)
        decision = self.gate.decide(prog, "forbidden")
        self.assertEqual(decision.classification, OUT_OF_SCOPE)

    def test_decision_ledger_is_append_only(self):
        path = os.path.join(self.tmp, "auth-ledger.json")
        self.gate.append_decision(path, self.gate.decide(make_program(), "authorized-contract"))
        self.gate.append_decision(path, self.gate.decide(make_program(), "passive-only"))
        rows = self.gate.check_ledger(path)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["classification"], AUTHORIZED)
        self.assertEqual(rows[1]["classification"], PASSIVE_ONLY)


if __name__ == "__main__":
    unittest.main()
