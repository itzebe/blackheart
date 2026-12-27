"""Acceptance bar for ``blackheart poison --execute``.

``--execute`` composes the *existing* source pipeline (prove the witness, derive a
guarded control, render a Foundry PoC, run the target and the control) and attaches
its verdict to the portfolio. These tests drive that real chain with an injected
``forge`` runner, so they need no toolchain while still exercising render -> gate ->
run -> interpret -> control -> attach.
"""

from __future__ import annotations

import json

from blackheart.poison import (
    CERTIFIED_LEAD,
    REPRODUCED,
    WITNESS,
    poison,
)


class _Proc:
    def __init__(self, stdout: str) -> None:
        self.stdout = stdout
        self.stderr = ""


def _fake_forge(command, cwd, timeout):  # noqa: ANN001, ANN201 - mirrors RunPoc
    """A forge stand-in: the target test passes, the control test fails."""
    name = command[command.index("--match-test") + 1]
    bucket = "failed" if "control" in name else "passed"
    return _Proc(json.dumps({"P": {bucket: [name + "()"]}}))


def _broken_forge(command, cwd, timeout):  # noqa: ANN001, ANN201
    raise OSError("forge is not available in this sandbox")


def test_poison_execute_reproduces_against_a_guarded_control() -> None:
    portfolio = poison("tests/fixtures/solvency", execute=True,
                       poc_runner=_fake_forge)
    assert portfolio.execution["status"] == "PASS"
    assert portfolio.execution["reproduced"] is True
    assert portfolio.execution["control"] == "FAIL"
    assert portfolio.verdict == REPRODUCED
    # the model witness the run proved now carries its executed verdict
    executed = [a for a in portfolio.artifacts
                if a.kind == WITNESS and a.execution == REPRODUCED]
    assert executed, "no WITNESS artifact recorded the executed reproduction"


def test_poison_execute_refuses_to_fake_an_unrenderable_invariant() -> None:
    # role-authorization has no PoC renderer; --execute must say so, never "clean"
    portfolio = poison("tests/fixtures/roles", execute=True, poc_runner=_fake_forge)
    assert portfolio.execution["status"] == "UNSUPPORTED"
    assert portfolio.execution["reproduced"] is False
    assert portfolio.verdict != REPRODUCED
    # the matching witness is marked unexecutable rather than silently reproduced
    assert any(a.execution == "UNEXECUTABLE" for a in portfolio.artifacts)


def test_poison_execute_tool_failure_is_incomplete_not_clean() -> None:
    portfolio = poison("tests/fixtures/solvency", execute=True,
                       poc_runner=_broken_forge)
    assert portfolio.execution["status"] == "INCOMPLETE"
    assert portfolio.execution["reproduced"] is False
    # a missing toolchain does not upgrade the model witness to a reproduction
    assert portfolio.verdict == CERTIFIED_LEAD


def test_poison_without_execute_carries_no_execution() -> None:
    portfolio = poison("tests/fixtures/solvency")
    assert portfolio.execution == {}
    assert all(a.execution == "" for a in portfolio.artifacts)
