"""A creation's argument that is the creating function's own parameter is the
caller's choice, so it is a declared deployment input -- not a coverage gap.

``DAO_Creator.createDAO`` deploys ``new DAO(_curator, ..., _proposalDeposit,
_minTokensToCreate, _closingTime, msg.sender)`` with its own parameters, and the
DAO benchmark case was reported ``UNMODELLED`` at ``DAO.sol:893`` because the
binding could not evaluate an identifier. The caller *does* choose those values,
so the same rule a constructor parameter follows applies here: a value-typed slot
becomes a deployment input the search picks (``__deploy__<slot>``, offered to the
operations whose guard reads it), a pointer or authority slot stays at the
third-party default, and an argument that is genuinely unreadable is still a
named gap.
"""
from __future__ import annotations

from pathlib import Path

from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import _creation_bindings, _creation_effects

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "creation_params"


def _surfaces() -> dict:
    out = {}
    for path in sorted(FIXTURE.glob("*.sol")):
        for surface in scan_source(path.read_text(), path.name):
            out[surface.name] = surface
    return out


def _bindings() -> dict[str, object]:
    surfaces = _surfaces()
    return {b.effect.function: b
            for b in _creation_bindings(surfaces["Factory"], surfaces)}


def test_a_caller_parameter_is_a_declared_deployment_input():
    binding = _bindings()["deploy"]
    assert binding.applied is True
    assert binding.deploy_inputs == ("threshold",)
    # An authority the caller merely names is never guessed.
    assert binding.unseeded == ("owner",)
    assert "threshold" not in dict(binding.seed)
    assert "owner" not in dict(binding.seed)


def test_an_argument_the_model_cannot_read_stays_a_gap():
    binding = _bindings()["deployWithState"]
    assert binding.applied is False
    assert "stamp" in binding.reason


def test_the_child_operation_offers_the_declared_input():
    surfaces = _surfaces()
    protocol, _report = build_protocol(surfaces, name="factory", roots=("Factory",),
                                       infer_links=True)
    child = protocol.targets["Child#2"]
    assert child.deploy_inputs == ("threshold",)
    deposit = next(s for s in child.ops() if s.name == "deposit")
    assert "__deploy__threshold" in deposit.param_domain
    assert "owner" not in " ".join(child.deploy_inputs)


def test_the_tree_is_complete_when_every_argument_is_the_callers():
    surfaces = _surfaces()
    protocol, _report = build_protocol(surfaces, name="factory", roots=("Factory",),
                                       infer_links=True)
    creations = protocol.model_coverage["creations"]
    applied = {c["function"]: c for c in creations}
    assert applied["deploy"]["status"] == "MODELLED"
    # The unreadable one is still a named gap: coverage is not clean.
    assert applied["deployWithState"]["status"] == "UNMODELLED"
    assert protocol.model_coverage["complete"] is False
