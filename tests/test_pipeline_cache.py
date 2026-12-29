"""The pipeline reuses the deterministic certificate, so a re-run costs the delta.

The certifier is the expensive stage and it is deterministic over a target's
fingerprint and budgets, so the same surface must not be enumerated twice. The
cache is on by default, relocatable, and switchable off for a caller that wants
a cold measurement.
"""

from __future__ import annotations

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.pipeline import (
    PipelineConfig,
    _certificate_cache_dir,
    _conditioned_certify_config,
)

SRC = """
pragma solidity ^0.8.0;
contract Bank {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
        totalSupply += amount;
    }
}
"""


def _target():
    contract = next(c for c in scan_source(SRC, "Bank.sol") if c.name == "Bank")
    return synthesize(contract)[0]


def test_the_cache_is_on_by_default(monkeypatch):
    monkeypatch.delenv("BLACKHEART_CERT_CACHE", raising=False)
    monkeypatch.delenv("BLACKHEART_CERT_CACHE_DIR", raising=False)
    assert _certificate_cache_dir().endswith("cache/certificates")


def test_the_cache_can_be_switched_off_and_relocated(monkeypatch, tmp_path):
    monkeypatch.setenv("BLACKHEART_CERT_CACHE", "off")
    assert _certificate_cache_dir() == ""
    monkeypatch.setenv("BLACKHEART_CERT_CACHE", "on")
    monkeypatch.setenv("BLACKHEART_CERT_CACHE_DIR", str(tmp_path / "certs"))
    assert _certificate_cache_dir() == str(tmp_path / "certs")


def test_the_pipeline_config_carries_the_cache(monkeypatch, tmp_path):
    monkeypatch.setenv("BLACKHEART_CERT_CACHE_DIR", str(tmp_path / "certs"))
    cfg, _conditioning = _conditioned_certify_config(
        PipelineConfig(max_depth=2), _target())
    assert cfg.cache_dir == str(tmp_path / "certs")


def test_a_second_certification_is_served_from_the_cache(tmp_path):
    target = _target()
    cfg = CertifyConfig(max_depth=2, max_sequences=5_000, price_findings=False,
                        cache_dir=str(tmp_path / "certs"))
    first = certify(target, cfg)
    assert "incremental cache" not in " ".join(first.notes)
    second = certify(target, cfg)
    assert any("incremental cache" in note for note in second.notes), second.notes
    assert second.broke == first.broke


class _Truncated:
    truncated_reason = "sequence budget reached"
    complete_to_depth = 2
    complete_for_all_depths = False
    broke = False
    violations: list = []


def _fallback(target, config, result, started=None):
    from blackheart.pipeline import _portfolio_fallback

    return _portfolio_fallback(target, config, {}, _Truncated(),
                               started=started, result=result)


def test_a_repeat_portfolio_run_is_served_from_the_cache(monkeypatch, tmp_path):
    from blackheart.pipeline import PipelineResult

    monkeypatch.setenv("BLACKHEART_CERT_CACHE_DIR", str(tmp_path / "certs"))
    target = _target()
    config = PipelineConfig(max_depth=2)
    first = PipelineResult(address="", chain_id=0)
    _fallback(target, config, first)
    assert not [s for s in first.stages if s.status == "CACHED"]
    second = PipelineResult(address="", chain_id=0)
    _fallback(target, config, second)
    cached = [s for s in second.stages if s.status == "CACHED"]
    assert cached, [s.to_dict() for s in second.stages]
    assert "served from cache" in cached[0].summary


def test_a_clocked_search_is_never_cached(monkeypatch, tmp_path):
    import time

    from blackheart.pipeline import PipelineResult

    monkeypatch.setenv("BLACKHEART_CERT_CACHE_DIR", str(tmp_path / "certs"))
    target = _target()
    config = PipelineConfig(max_depth=2, time_budget=30.0)
    result = PipelineResult(address="", chain_id=0)
    _fallback(target, config, result, started=time.monotonic())
    assert not [s for s in result.stages if s.status == "CACHED"]
    assert not (tmp_path / "certs" / "portfolio").exists()


def test_a_cached_counterexample_round_trips(monkeypatch, tmp_path):
    import json

    from blackheart.pipeline import PipelineResult

    monkeypatch.setenv("BLACKHEART_CERT_CACHE_DIR", str(tmp_path / "certs"))
    target = _target()
    config = PipelineConfig(max_depth=2)
    first = PipelineResult(address="", chain_id=0)
    _fallback(target, config, first)
    files = list((tmp_path / "certs" / "portfolio").glob("*.json"))
    assert len(files) == 1, files
    key = files[0].stem
    violation = {"invariant_id": "conservation:balances-totalSupply",
                 "minimal_sequence": [{"index": 0, "actor": "attacker",
                                       "action": "deposit",
                                       "params": {"amount": 1},
                                       "target_contract": "", "expected_effect": ""}]}
    files[0].write_text(json.dumps({"schema": 1, "key": key,
                                    "violations": [violation]}), encoding="utf-8")
    second = PipelineResult(address="", chain_id=0)
    cert = _fallback(target, config, second)
    assert cert is not None
    assert cert.violations[0]["minimal_sequence"][0]["action"] == "deposit"
