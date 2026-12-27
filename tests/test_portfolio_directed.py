"""The directed beam reaches a witness the enumeration cannot, and only it does."""

from __future__ import annotations

from blackheart.assurance.portfolio import (
    DIRECTED, STRATEGIES, PortfolioConfig, run_portfolio)
from blackheart.control import load_source_tree
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source


def _protocol(contract: str):
    files = load_source_tree("harnesses/erc4626/src")
    surfaces = {c.name: c for path, text in files.items() for c in scan_source(text, path)}
    selected = {contract: surfaces[contract], "MockERC20": surfaces["MockERC20"]}
    protocol, _report = build_protocol(selected, infer_links=True)
    return protocol


def _config(strategies):
    return PortfolioConfig(
        strategies=strategies, certify_max_sequences=2_000,
        adaptive_depth=4, guided_depth=5, directed_states=40_000,
        price_findings=False,
    )


def test_only_the_directed_strategy_reaches_the_witness():
    """A four-step attack over this alphabet truncates the enumeration.

    Every sampling strategy misses it at these budgets; the directed beam,
    which spends the budget on attack-shaped paths, finds it -- so the
    strategy is load-bearing, not decorative.
    """
    without = run_portfolio(_protocol("VulnerableVault"), _config(STRATEGIES))
    assert without.violations == [], without.to_dict()

    with_directed = run_portfolio(
        _protocol("VulnerableVault"), _config(STRATEGIES + (DIRECTED,)))
    found = [v["invariant_id"] for v in with_directed.violations]
    assert "VulnerableVault:erc4626:nonzero-shares" in found, found
    stage = next(s for s in with_directed.stages if s.strategy == DIRECTED)
    assert stage.ran
    assert stage.invariants_found == ["VulnerableVault:erc4626:nonzero-shares"]


def test_the_directed_strategy_leaves_the_guarded_twin_clean():
    result = run_portfolio(
        _protocol("SafeVault"), _config(STRATEGIES + (DIRECTED,)))
    assert result.violations == [], result.to_dict()
    stage = next(s for s in result.stages if s.strategy == DIRECTED)
    assert stage.ran
    assert "not a proof" in (stage.note or "")


def test_the_pipeline_fallback_asks_for_the_directed_strategy(monkeypatch):
    """The wiring itself: a truncated run hands the directed beam its chance."""
    import blackheart.assurance as assurance
    import blackheart.pipeline as pipeline

    captured: dict = {}

    class Result:
        violations: list = []

    def fake_run(target, cfg):
        captured["cfg"] = cfg
        return Result()

    monkeypatch.setattr(assurance, "run_portfolio", fake_run)

    class Cert:
        truncated_reason = "sequence budget 200000 reached at depth 3"
        complete_to_depth = 3
        complete_for_all_depths = False

    assert pipeline._portfolio_fallback(
        None, pipeline.PipelineConfig(max_depth=4), None, Cert()) is None
    cfg = captured["cfg"]
    assert DIRECTED in cfg.strategies
    assert cfg.directed_depth == 4
