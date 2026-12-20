"""A delegation slot is a trust root, and its calldata names the code.

A proxy stores its implementation as an ``address``, so the slot's *name* names
nothing and the delegatecall used to stay an unresolved external edge -- which
made every proxy permanently ``INCOMPLETE``. The calldata does name the target:
``abi.encodeWithSignature("setValue(uint256)")`` is the entry point the delegate
must expose, and exactly one contract in the tree declaring it resolves.

The pair: the unguarded proxy lets any caller write the trust root and the model
certifies the escalation; the guarded twin differs in one method and is a clean
bounded negative. Two candidates stay a gap -- a guessed target is never
invented.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

from blackheart.ingest.model_coverage import (
    _delegate_by_interface, _delegate_target,
)
from blackheart.ingest.solidity import scan_source
from blackheart.pipeline import PipelineConfig, run_source_pipeline

FIXTURES = Path(__file__).parent / "fixtures" / "proxy_trust"
UNGUARDED = FIXTURES / "UnguardedProxy.sol"
GUARDED = FIXTURES / "GuardedProxy.sol"


def _tree(path: Path):
    return {surface.name: surface
            for surface in scan_source(path.read_text(encoding="utf-8"),
                                       path.name)}


def test_the_vulnerable_proxy_certifies_the_trust_root():
    result = run_source_pipeline(PipelineConfig(
        source_path=str(UNGUARDED), protocol=True))
    assert result.status == "REPRODUCED", [
        (s.stage, s.status, s.summary) for s in result.stages]
    assert result.invariant_id == "UnguardedProxy:authorization:implementation"


def test_the_guarded_twin_is_not_incomplete_on_the_delegatecall():
    result = run_source_pipeline(PipelineConfig(
        source_path=str(GUARDED), protocol=True))
    coverage = result.stages and next(
        (s for s in result.stages if s.stage == "coverage"), None)
    assert coverage is not None
    assert coverage.status == "COMPLETE", coverage.summary
    assert result.status in ("NO_VIOLATION", "INCOMPLETE")
    assert result.status != "REPRODUCED"


def test_a_delegatecall_resolves_by_its_calldata():
    tree = _tree(GUARDED)
    # The slot is literally ``implementation``, which names no contract, so the
    # name-based resolver has nothing to match and the calldata decides.
    assert _delegate_target("GuardedProxy", tree) == ""
    assert _delegate_by_interface("GuardedProxy", tree) == "Logic"


def test_the_legacy_encode_with_signature_spelling_resolves_too():
    # The scanner blanks string literals, so the body the resolver reads is
    # reconstructed here; the resolver's contract is "given the calldata".
    tree = _tree(GUARDED)
    proxy = tree["GuardedProxy"]
    tree["GuardedProxy"] = dataclasses.replace(proxy, functions=tuple(
        dataclasses.replace(
            f, body=f.body.replace("abi.encodeCall(Logic.setValue, (v))",
                                   'abi.encodeWithSignature("setValue(uint256)", v)'))
        for f in proxy.functions))
    assert _delegate_by_interface("GuardedProxy", tree) == "Logic"


def test_two_candidates_stay_a_gap():
    tree = _tree(GUARDED)
    proxy = tree["GuardedProxy"]
    # The signature form names the entry point, not the contract: with two
    # contracts exposing it the target is ambiguous, and an ambiguous target is
    # a gap rather than a guess.
    tree["GuardedProxy"] = dataclasses.replace(proxy, functions=tuple(
        dataclasses.replace(
            f, body=f.body.replace("abi.encodeCall(Logic.setValue, (v))",
                                   'abi.encodeWithSignature("setValue(uint256)", v)'))
        for f in proxy.functions))
    assert _delegate_by_interface("GuardedProxy", tree) == "Logic"
    tree["Other"] = dataclasses.replace(tree["Logic"], name="Other")
    assert _delegate_by_interface("GuardedProxy", tree) == ""
