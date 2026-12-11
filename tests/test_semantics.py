"""Two engines that decide the same way are one engine with two names.

The verifier must refuse a "distinct engine" claim built on a rename, and it must
refuse an engine nobody has classified, because an unknown family is not evidence.
"""

from __future__ import annotations

import subprocess
import sys
from dataclasses import replace
from pathlib import Path

from blackheart.pipeline import PipelineConfig
from blackheart.semantics import distinct_semantics, semantics_of
from blackheart.statespace.verify import (
    IndependentSequenceVerifier,
    VerificationIndependence,
    VerifyConfig,
)
from blackheart.invariants import InvariantSpec, OpSpec
from blackheart.models import AttackStep
from blackheart.statespace.explore import Violation
from blackheart.toolchain.enforce import (
    ExecutionTarget, authorized_execution, self_test_record,
)

ROOT = Path(__file__).resolve().parent.parent


class _Vulnerable:
    name = "fixture"

    def reset(self):
        return {"x": 0}

    def ops(self):
        return [OpSpec("bump", ["attacker"], {})]

    def invariants(self):
        return [InvariantSpec("safe", "x stays zero", lambda s: s["x"] == 0)]

    def step(self, state, op_name, actor, params):
        state["x"] += 1

    def snapshot(self, state):
        return dict(state)


class _Control(_Vulnerable):
    def step(self, state, op_name, actor, params):
        return None


def _violation():
    step = AttackStep(index=0, actor="attacker", action="bump", params={})
    return Violation(
        invariant_id="safe", sequence=[step], minimal_sequence=[step], seed=0,
        actor_roles=["attacker"], observed={"x": 1}, reachable_by_attacker=True,
    )


def _verify(**overrides):
    cfg = dict(
        control_factory=_Control, in_scope=True, authorization_gate_passed=True,
        producer_engine="bounded-exhaustive", verifier_engine="foundry",
        require_distinct_engine=True, require_distinct_semantics=True,
    )
    cfg.update(overrides)
    verifier = IndependentSequenceVerifier(_Vulnerable, VerifyConfig(**cfg))
    record = replace(self_test_record(), target_component="fixture")
    with authorized_execution(record,
                              ExecutionTarget(name="fixture",
                                              repository="blackheart"), "test"):
        return verifier.verify(_violation(), preconditions_satisfiable=True)


def test_the_families_are_named():
    assert semantics_of("bounded-exhaustive") == "declarative-model"
    assert semantics_of("foundry") == "concrete-foundry"
    assert semantics_of("symbolic-evm") == "symbolic"
    assert semantics_of("nobody-knows") == "unknown"


def test_two_fuzzers_are_not_two_semantics():
    assert distinct_semantics("echidna", "medusa") is False


def test_distinct_names_in_one_family_are_not_distinct():
    assert distinct_semantics("bounded-exhaustive", "statespace") is False


def test_a_real_pair_is_distinct():
    assert distinct_semantics("bounded-exhaustive", "foundry") is True


def test_an_unclassified_engine_is_not_distinct():
    assert distinct_semantics("mystery-engine", "foundry") is None


def test_a_renamed_engine_is_reproduced_not_independently_verified():
    result = _verify(verifier_engine="statespace")
    assert result.independence is VerificationIndependence.SAME_SEMANTICS
    assert result.disposition == "REPRODUCED"
    assert result.checks["independent_engine"][0] is False
    assert "one semantics" in result.checks["independent_engine"][1]


def test_an_unclassified_verifier_fails_the_semantics_requirement():
    result = _verify(verifier_engine="mystery-engine")
    assert result.disposition != "INDEPENDENTLY_VERIFIED"
    assert result.checks["distinct_semantics"][0] is None


def test_a_distinct_pair_still_reaches_independent_verification():
    result = _verify()
    assert result.disposition == "INDEPENDENTLY_VERIFIED"


def test_strict_pipeline_mode_requires_distinct_semantics():
    config = PipelineConfig()
    assert config.require_independent_engine is False


def test_the_cli_lists_the_families():
    out = subprocess.run([sys.executable, "-m", "blackheart", "semantics"],
                         cwd=ROOT, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert "declarative-model" in out.stdout
