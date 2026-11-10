"""Tests for objectives, chains, surface, evidence, ledger and reporting."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from blackheart.chains import ChainGenerator  # noqa: E402
from blackheart.evidence import EvidenceStore  # noqa: E402
from blackheart.ledger import Ledger  # noqa: E402
from blackheart.models import (  # noqa: E402
    CONFIRMED,
    NEEDS_MORE_EVIDENCE,
    AttackerObjective,
    Finding,
)
from blackheart.objectives import ObjectiveEngine  # noqa: E402
from blackheart.report import ReportGenerator, render_markdown  # noqa: E402
from blackheart.surface import declared_surface, scan_solidity  # noqa: E402
from blackheart.verification import GATES, Verifier  # noqa: E402

SOLIDITY_SAMPLE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Sample {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() { owner = msg.sender; }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balances[msg.sender] -= amount;
    }

    function setOwner(address who) external {
        require(msg.sender == owner, "not owner");
        owner = who;
    }

    function internalHelper() internal view returns (uint256) { return 1; }
}
"""


class ObjectiveEngineTests(unittest.TestCase):
    def test_generates_one_objective_per_category(self):
        engine = ObjectiveEngine()
        objectives = engine.generate(target="t", entry_points=["withdraw"], trust_boundaries=["user->c"])
        self.assertEqual(len(objectives), len(engine.categories()))
        self.assertGreaterEqual(len(objectives), 15)

    def test_objectives_are_structured(self):
        engine = ObjectiveEngine()
        objectives = engine.generate(target="t", entry_points=["withdraw"])
        for o in objectives:
            self.assertTrue(o.expected_invariant)
            self.assertTrue(o.safe_test_environment)
            self.assertTrue(o.attacker_capabilities)
            self.assertIn("withdraw", o.entry_points)

    def test_prioritization_is_deterministic(self):
        engine = ObjectiveEngine()
        objectives = engine.generate(target="t")
        order1 = [o.objective_id for o in engine.prioritize(objectives)]
        order2 = [o.objective_id for o in engine.prioritize(objectives)]
        self.assertEqual(order1, order2)

    def test_filter_by_category(self):
        engine = ObjectiveEngine()
        objectives = engine.generate(target="t", categories=["asset_theft"])
        self.assertEqual(len(objectives), 1)
        self.assertEqual(objectives[0].category, "asset_theft")


class ChainGeneratorTests(unittest.TestCase):
    def test_generates_chains(self):
        gen = ChainGenerator()
        chains = gen.generate(target="t")
        self.assertGreaterEqual(len(chains), 10)

    def test_chains_bind_to_objectives(self):
        objectives = ObjectiveEngine().generate(target="t")
        chains = ChainGenerator().generate(target="t", objectives=objectives)
        bound = [c for c in chains if c.objective_id]
        self.assertTrue(bound)

    def test_multi_step_chains_have_state_transitions(self):
        chains = ChainGenerator().generate(target="t")
        for c in chains:
            self.assertTrue(c.steps)
            self.assertTrue(c.expected_invariant)
            self.assertTrue(c.impact_hypothesis)


class SurfaceTests(unittest.TestCase):
    def test_scan_solidity_finds_public_functions(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "Sample.sol")
        with open(path, "w") as fh:
            fh.write(SOLIDITY_SAMPLE)
        surface = scan_solidity(path)
        names = {e.name for e in surface.entry_points}
        self.assertIn("deposit", names)
        self.assertIn("withdraw", names)
        self.assertIn("setOwner", names)
        self.assertNotIn("internalHelper", names)
        withdraw = next(e for e in surface.entry_points if e.name == "withdraw")
        self.assertTrue(withdraw.external_calls)
        self.assertTrue(withdraw.value_transfer)

    def test_declared_surface_for_web(self):
        surface = declared_surface("api", [{"name": "GET /orders/{id}", "kind": "endpoint"}])
        self.assertEqual(surface.entry_points[0].name, "GET /orders/{id}")
        self.assertIn("caller -> resource", surface.trust_boundaries)


class EvidenceTests(unittest.TestCase):
    def test_write_once_and_hash_verify(self):
        tmp = tempfile.mkdtemp()
        store = EvidenceStore(tmp)
        ev = store.put_text("tool_output", "out", "hello world", suffix=".txt")
        self.assertTrue(store.verify_artifact(ev))
        # Same content -> same filename, must not overwrite / duplicate badly.
        ev2 = store.put_text("tool_output", "out", "hello world", suffix=".txt")
        self.assertEqual(ev.sha256, ev2.sha256)
        self.assertEqual(ev.path, ev2.path)

    def test_tamper_detected(self):
        tmp = tempfile.mkdtemp()
        store = EvidenceStore(tmp)
        ev = store.put_text("tool_output", "out", "hello", suffix=".txt")
        with open(os.path.join(tmp, ev.path), "w") as fh:
            fh.write("tampered")
        self.assertFalse(store.verify_artifact(ev))


class LedgerTests(unittest.TestCase):
    def test_append_only_records(self):
        tmp = tempfile.mkdtemp()
        led = Ledger(tmp)
        led.add_objective(AttackerObjective.new("steal", "asset_theft", target="t"))
        led.add_objective(AttackerObjective.new("bypass", "authn_bypass", target="t"))
        self.assertEqual(len(led.objectives()), 2)
        summary = led.summary()
        self.assertEqual(summary["objectives"], 2)

    def test_findings_and_evidence_indexed(self):
        tmp = tempfile.mkdtemp()
        led = Ledger(tmp)
        f = Finding.new("test finding", "target")
        led.add_finding(f)
        self.assertEqual(len(led.findings()), 1)


class VerifierTests(unittest.TestCase):
    def _all_gates_pass(self):
        return {g: {"pass": True, "note": "ok"} for g in GATES}

    def test_all_gates_pass_and_no_refutation_is_confirmed(self):
        v = Verifier()
        f = Finding.new("f", "t")
        v.apply_gates(f, self._all_gates_pass())
        result = v.verify(f)
        self.assertEqual(f.classification, CONFIRMED)
        self.assertTrue(result.passed)

    def test_missing_gate_evidence_is_not_confirmed(self):
        v = Verifier()
        f = Finding.new("f", "t")
        v.apply_gates(f, {"reachability": {"pass": True}})
        v.verify(f)
        self.assertNotEqual(f.classification, CONFIRMED)

    def test_refuting_challenge_forces_false_positive(self):
        v = Verifier(challenge_handlers={"disprove": lambda f: (True, "precondition missing")})
        f = Finding.new("f", "t")
        v.apply_gates(f, self._all_gates_pass())
        v.verify(f)
        self.assertEqual(f.classification, "FALSE_POSITIVE")

    def test_assert_confirmable_blocks_incomplete_confirmation(self):
        v = Verifier()
        f = Finding.new("f", "t")
        f.classification = CONFIRMED
        f.gates = {"reachability": False}
        with self.assertRaises(AssertionError):
            v.assert_confirmable(f)

    def test_failed_scope_gate_classified_out_of_scope(self):
        v = Verifier()
        f = Finding.new("f", "t")
        gates = self._all_gates_pass()
        gates["scope"] = {"pass": False, "note": "excluded"}
        v.apply_gates(f, gates)
        v.verify(f)
        self.assertEqual(f.classification, "OUT_OF_SCOPE")


class ReportTests(unittest.TestCase):
    def test_report_renders_all_required_sections(self):
        f = Finding.new(
            "Donation share-price inflation",
            "vault-fixture",
            component="deposit()",
            classification=NEEDS_MORE_EVIDENCE,
            severity="high",
            vulnerability_class="accounting",
            attacker_prerequisites=["permissionless deposit", "donate"],
            root_cause="share price uses raw balance",
            reproduction_steps=["deposit 1", "donate 10000", "victim deposit"],
            expected_behavior="victim receives shares",
            actual_behavior="victim receives zero shares",
            impact="victim loses principal",
            remediation="use accounted assets",
            limitations=["synthetic fixture"],
        )
        md = render_markdown(f)
        for section in ["Root cause", "Reproduction steps", "Demonstrated impact", "Remediation", "Quality gates"]:
            self.assertIn(section, md)

    def test_report_generator_writes_markdown_and_json(self):
        tmp = tempfile.mkdtemp()
        f = Finding.new("t", "target")
        paths = ReportGenerator(tmp).generate(f)
        self.assertTrue(os.path.exists(paths["markdown"]))
        self.assertTrue(os.path.exists(paths["json"]))


if __name__ == "__main__":
    unittest.main()
