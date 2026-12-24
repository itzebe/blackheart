"""Acceptance bar for the universal ``poison --execute`` dispatch.

A model witness is a claim; ``--execute`` runs it on the real source through the
engine for the tree's language. These tests prove a JS/TS tree (Node) and a
Python tree (python3) reproduce on the target *and* the guarded twin rejects the
same sequence, and that the honest boundaries hold: no control is
``REPRODUCED_UNCONTROLLED`` (never a confirmation), a control that also breaks is
``CONTROL_UNSOUND``, a missing runtime is ``UNAVAILABLE``, and a language with no
runnable reproduction is ``UNEXECUTABLE`` -- never a clean result.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from blackheart.poison import (
    CONTROL_UNSOUND,
    NOT_EXECUTED,
    NOT_REPRODUCED,
    NO_WITNESS,
    REPRODUCED,
    REPRODUCED_UNCONTROLLED,
    UNAVAILABLE,
    UNEXECUTABLE,
    UNMODELLED,
    WITNESS,
    PoisonPortfolio,
    _execute_portfolio,
    _execution_word,
    poison,
)

ROOT = Path(__file__).resolve().parent.parent
JS_VUL = ROOT / "tests" / "fixtures" / "aede_js" / "vulnerable_token.js"
JS_CTL = ROOT / "tests" / "fixtures" / "aede_js" / "guarded_token.js"
PY_VUL = ROOT / "tests" / "fixtures" / "aede_python" / "vulnerable_token.py"
PY_CTL = ROOT / "tests" / "fixtures" / "aede_python" / "guarded_token.py"

needs_node = pytest.mark.skipif(shutil.which("node") is None,
                                reason="node is not installed")
needs_python = pytest.mark.skipif(
    not (shutil.which("python3") or shutil.which("python")),
    reason="python runtime is not installed")


def _witness_words(portfolio: PoisonPortfolio) -> list[str]:
    return [a.execution for a in portfolio.artifacts if a.kind == WITNESS]


@needs_node
def test_js_target_reproduces_and_the_guarded_twin_rejects() -> None:
    portfolio = poison(str(JS_VUL), execute=True, control_source=str(JS_CTL))
    assert portfolio.execution["status"] == REPRODUCED
    assert portfolio.execution["control"] == "FAIL"  # the guarded twin held
    assert portfolio.execution["reproduced"] is True
    assert portfolio.verdict == REPRODUCED
    assert REPRODUCED in _witness_words(portfolio)


@needs_python
def test_python_target_reproduces_and_the_guarded_twin_rejects() -> None:
    portfolio = poison(str(PY_VUL), execute=True, control_source=str(PY_CTL))
    assert portfolio.execution["status"] == REPRODUCED
    assert portfolio.execution["control"] == "FAIL"
    assert portfolio.execution["reproduced"] is True
    assert portfolio.verdict == REPRODUCED
    assert REPRODUCED in _witness_words(portfolio)


@needs_node
def test_without_a_control_a_run_is_not_a_confirmation() -> None:
    portfolio = poison(str(JS_VUL), execute=True)
    assert portfolio.execution["status"] == REPRODUCED
    assert portfolio.execution["reproduced"] is False
    # a run with no guarded twin never upgrades the portfolio to REPRODUCED
    assert portfolio.verdict != REPRODUCED
    assert _witness_words(portfolio) == [REPRODUCED_UNCONTROLLED]


@needs_node
def test_a_control_that_also_breaks_is_unsound() -> None:
    portfolio = poison(str(JS_VUL), execute=True, control_source=str(JS_VUL))
    assert portfolio.execution["status"] == REPRODUCED
    assert portfolio.execution["control"] == REPRODUCED
    assert portfolio.execution["reproduced"] is False
    assert _witness_words(portfolio) == [CONTROL_UNSOUND]


@needs_node
def test_missing_runtime_is_unavailable_never_clean(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("blackheart.ingest.js_ts_repro.shutil.which",
                        lambda _name: None)
    portfolio = poison(str(JS_VUL), execute=True, control_source=str(JS_CTL))
    assert portfolio.execution["status"] == UNAVAILABLE
    assert portfolio.execution["reproduced"] is False
    assert portfolio.verdict != REPRODUCED


def test_a_language_with_no_reproduction_is_unexecutable() -> None:
    portfolio = PoisonPortfolio(source="anchor-program")
    _execute_portfolio(
        portfolio, "anchor-program", "", 3, 200_000, None, "", "", None,
        model=SimpleNamespace(kind="anchor"),
        violations=[{"invariant_id": "conservation", "minimal_sequence": []}])
    assert portfolio.execution["status"] == UNEXECUTABLE
    assert portfolio.execution["reproduced"] is False
    # the reason names an honest next step, never "clean"
    assert "not a finding" in portfolio.execution["detail"]


def test_a_clean_model_has_no_witness_to_execute() -> None:
    portfolio = PoisonPortfolio(source="token.js")
    _execute_portfolio(
        portfolio, "token.js", "", 3, 200_000, None, "", "", None,
        model=SimpleNamespace(kind="javascript"), violations=[])
    assert portfolio.execution["status"] == NO_WITNESS
    assert portfolio.execution["reproduced"] is False


def test_pallet_execution_composes_cargo_and_stays_uncontrolled(
        monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def _fake_cargo(path, sequence, invariant):  # noqa: ANN001, ANN202
        seen["path"], seen["seq"] = path, list(sequence)
        return {"status": "PASS", "kind": "model", "output": "test result: ok"}

    monkeypatch.setattr("blackheart.repro.cargo_run.run_pallet_cargo", _fake_cargo)
    portfolio = PoisonPortfolio(source="pallet.rs")
    _execute_portfolio(
        portfolio, "pallet.rs", "", 3, 200_000, None, "", "", None,
        model=SimpleNamespace(kind="pallet",
                              target=SimpleNamespace(source_path="pallet.rs")),
        violations=[{"invariant_id": "conservation", "minimal_sequence": [
            {"action": "transfer", "actor": "attacker", "params": {"amount": 1}}]}])
    assert seen["seq"][0]["action"] == "transfer"
    assert portfolio.execution["status"] == REPRODUCED
    # the cargo harness has no guarded twin, so a PASS is a run, not a confirmation
    assert portfolio.execution["reproduced"] is False
    assert _witness_words(portfolio) == [REPRODUCED_UNCONTROLLED] or not portfolio.artifacts


@pytest.mark.parametrize("target, control, word, reproduced", [
    ("REPRODUCED", "FAIL", REPRODUCED, True),
    ("REPRODUCED", None, REPRODUCED_UNCONTROLLED, False),
    ("REPRODUCED", "REPRODUCED", CONTROL_UNSOUND, False),
    ("FAIL", None, NOT_REPRODUCED, False),
    ("UNAVAILABLE", None, UNAVAILABLE, False),
    ("UNMODELLED", None, UNMODELLED, False),
    ("", None, NOT_EXECUTED, False),
])
def test_the_execution_word_requires_the_control(target, control, word, reproduced) -> None:
    assert _execution_word(target, control) == (word, reproduced)
