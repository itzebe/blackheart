"""A stage that crashes carries the stack that produced it.

The verdict ``ERROR`` is the one verdict that used to carry nothing: a single
line said a stage failed without saying where, so an engine bug and a target the
engine cannot read produced the same artifact, and the line number could only be
recovered by tracing a re-run.

The crash is caused, not simulated: the model builder is replaced by a function
that raises at a known line inside this file -- the only honest way to test what
happens when a stage raises -- and the assertion is that the recorded stage
detail names *that* file and *that* line.
"""

from __future__ import annotations

import json

import pytest

from blackheart import failure, pipeline


def _raise_from_the_engine(*_args, **_kwargs):
    raise TypeError("'NoneType' object does not support item assignment")
    # ^ the shape measured on a real ERC-7201 contract: the crash the artifact
    #   reduced to one line, with no file and no line in it.
    # The raise sits on this line, which the test asserts by number.


def _cfg(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(
        "pragma solidity ^0.8.20;\n"
        "contract Vault {\n"
        "    mapping(address => uint256) public balanceOf;\n"
        "    function deposit() external payable { balanceOf[msg.sender] += msg.value; }\n"
        "}\n",
        encoding="utf-8",
    )
    return pipeline.PipelineConfig(source_path=str(src), protocol=False)


def test_a_crashing_stage_records_the_file_and_the_line(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "synthesize", _raise_from_the_engine)
    result = pipeline.run_source_pipeline(_cfg(tmp_path))

    assert result.status == "ERROR"
    model = next(stage for stage in result.stages if stage.stage == "model")
    assert model.status == "ERROR"
    # The summary stays one line; the stack lives in the stage's structured detail.
    assert model.summary == "TypeError: 'NoneType' object does not support item assignment"
    detail = model.detail["traceback"]
    # The reason stays one line: every consumer of `reasons` reads a sentence.
    assert result.reasons == ["TypeError: 'NoneType' object does not support item assignment"]
    # The detail carries the stack, and the stack names the raising frame.
    assert "Traceback (most recent call last)" in detail
    assert "test_failure_reporting.py" in detail
    raise_line = _raise_from_the_engine.__code__.co_firstlineno + 1
    assert f"line {raise_line}" in detail, detail
    assert "TypeError" in detail


def test_the_artifact_itself_carries_the_stack(tmp_path, monkeypatch):
    """No re-run: the recorded result serialises with the stack in it."""
    monkeypatch.setattr(pipeline, "synthesize", _raise_from_the_engine)
    result = pipeline.run_source_pipeline(_cfg(tmp_path))
    rendered = json.dumps(result.to_dict())
    assert "Traceback (most recent call last)" in rendered
    assert "test_failure_reporting.py" in rendered


def test_blackheart_debug_reraises_instead_of_recording(tmp_path, monkeypatch):
    monkeypatch.setenv(failure.DEBUG_ENV, "1")
    monkeypatch.setattr(pipeline, "synthesize", _raise_from_the_engine)
    with pytest.raises(TypeError):
        pipeline.run_source_pipeline(_cfg(tmp_path))


@pytest.mark.parametrize("value", ["", "0", "false", "no", "off", "OFF"])
def test_only_a_real_word_turns_debug_on(value):
    assert failure.debug_enabled({failure.DEBUG_ENV: value}) is False


@pytest.mark.parametrize("value", ["1", "true", "yes", "on", " anything "])
def test_any_other_word_turns_debug_on(value):
    assert failure.debug_enabled({failure.DEBUG_ENV: value}) is True


def test_an_absent_variable_is_not_debug():
    assert failure.debug_enabled({}) is False


def test_the_stack_is_truncated_from_the_front_so_the_raise_survives():
    """A deep recursion must not push the raising frame out of the record."""
    def deep(n):
        if n == 0:
            raise ValueError("bottom")
        return deep(n - 1)

    try:
        deep(120)
    except ValueError as exc:
        detail = failure.detail(exc, tail=400)
    assert "bottom" in detail
    assert "raise ValueError" in detail
    assert "\n\n..." in detail
    assert len(detail) < 600
