"""A verified-source tree declares no build settings, so the operator states them.

`compile_sources` always accepted `via_ir`, but the pipeline only ever passed the
setting it found in a `foundry.toml`. A tree fetched from a block explorer has no
manifest, so a contract built with `viaIR` failed to compile ("Stack too deep"),
the AST front end was skipped, and the run silently fell back to the lexer with a
much narrower model.

Measured on trust-ethos/ethos-smart-contracts' EthosBroker implementation
(0x6045d0fc…, Base, solc 0.8.26, viaIR): the model went from 15 to 60 modelled
operations and coverage from 39/67 to 100/113 functions once the setting was
applied. A build failure is not a clean build, and it is not a narrow target
either -- it is a missing input.
"""

from __future__ import annotations

from blackheart.ingest.compile import standard_json_input
from blackheart.pipeline import PipelineConfig


def test_the_pipeline_carries_an_explicit_via_ir_setting():
    assert PipelineConfig().via_ir is None, "the default must defer to the project"
    assert PipelineConfig(via_ir=True).via_ir is True
    assert PipelineConfig(via_ir=False).via_ir is False


def test_the_cli_states_the_setting_the_deployment_was_built_with():
    from blackheart.cli import build_parser

    parser = build_parser()
    assert parser.parse_args(["pipeline", "--source", "x"]).via_ir is None
    assert parser.parse_args(["pipeline", "--source", "x", "--via-ir"]).via_ir is True
    assert parser.parse_args(
        ["pipeline", "--source", "x", "--no-via-ir"]).via_ir is False


def test_the_setting_reaches_the_compiler_input():
    payload = standard_json_input({"A.sol": "contract A {}"}, via_ir=True)
    assert payload["settings"]["viaIR"] is True
    off = standard_json_input({"A.sol": "contract A {}"}, via_ir=False)
    assert off["settings"]["viaIR"] is False
