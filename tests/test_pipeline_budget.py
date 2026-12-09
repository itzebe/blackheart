"""Acceptance bar for the performance budget: a wall-clock cap, a value-first
sweep order, and an isolated synthesis cache.

The rule is the same one the rest of the engine follows: a run that did not
finish is ``INCOMPLETE`` with its reason, never a clean verdict. A cache hit is a
fresh copy, so one caller's mutation cannot corrupt another's model.
"""

from __future__ import annotations

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.control import load_source_tree
from blackheart.ingest.solidity import ContractSurface, FunctionSurface
from blackheart.ingest.synthesize import synthesize
from blackheart.pipeline import (
    PipelineConfig,
    _contract_registry,
    _source_contracts,
    _sweep_order,
    _sweep_priority,
    run_source_pipeline,
)


def _contracts(tree: str):
    contracts = _source_contracts(load_source_tree(tree))
    return contracts, _contract_registry(contracts)


def _fn(name: str, body: str, *, mutability: str = "nonpayable") -> FunctionSurface:
    return FunctionSurface(
        contract="C", name=name, signature=f"{name}()", visibility="external",
        mutability=mutability, modifiers=(), params=(), body=body, line=1,
    )


def test_certifier_time_budget_truncates_and_is_not_clean():
    contracts, registry = _contracts("tests/fixtures/solvency")
    bank = next(c for c in contracts if c.name == "VulnerableBank")
    target, _ = synthesize(bank, registry=registry)
    cert = certify(target, CertifyConfig(
        max_depth=6, max_sequences=10_000_000, time_budget=0.001,
        price_findings=False))
    assert "time budget" in cert.truncated_reason
    assert cert.complete_to_depth < 6
    assert not cert.complete_for_all_depths


def test_pipeline_time_budget_returns_incomplete_not_clean():
    result = run_source_pipeline(PipelineConfig(
        source_path="tests/fixtures/solvency", time_budget=0.001,
        write_finding=False, protocol=False))
    assert result.status == "INCOMPLETE"
    assert any("time budget" in reason for reason in result.reasons)


def test_model_cache_returns_isolated_copies():
    contracts, registry = _contracts("tests/fixtures/solvency")
    bank = next(c for c in contracts if c.name == "VulnerableBank")
    first, _ = synthesize(bank, registry=registry)
    original = first.name
    first.name = "mutated"
    second, _ = synthesize(bank, registry=registry)
    assert second is not first
    assert second.name == original


def test_sweep_order_prefers_a_value_moving_contract():
    vault = ContractSurface(
        name="Vault", kind="contract", path="Vault.sol", line=1,
        functions=(_fn("withdraw", "payable(msg.sender).transfer(amount);",
                       mutability="payable"),))
    registry = ContractSurface(
        name="Registry", kind="contract", path="Registry.sol", line=1,
        functions=(_fn("get", "return value;", mutability="view"),))
    assert _sweep_priority(vault) > _sweep_priority(registry)
    assert [c.name for c in _sweep_order([registry, vault])] == ["Vault", "Registry"]
