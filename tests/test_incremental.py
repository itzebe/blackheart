"""The incremental certificate cache is a pure optimisation, never a stale answer."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

from blackheart.assurance import CertifyConfig, certify
from blackheart.assurance.certify import CoverageCertificate
from blackheart.invariants.engine import InvariantSpec, OpSpec, PureState

certify_mod = importlib.import_module("blackheart.assurance.certify")


@dataclass
class _State:
    balance: int = 0


class _Counter(PureState):
    name = "counter"

    def reset(self):
        return _State()

    def ops(self):
        return [OpSpec("add", ["attacker"], {"amount": [1, 2, 3]})]

    def invariants(self):
        return [InvariantSpec("bounded", "balance <= 3", lambda s: s.balance <= 3)]

    def step(self, state, op_name, actor, params):
        if op_name == "add":
            state.balance += int(params["amount"])

    def snapshot(self, state):
        return {"balance": state.balance}


def _cfg(tmp_path, **overrides) -> CertifyConfig:
    base = dict(max_depth=2, max_sequences=1000, cache_dir=str(tmp_path))
    base.update(overrides)
    return CertifyConfig(**base)


def test_cache_hit_skips_enumeration(tmp_path, monkeypatch):
    target = _Counter()
    cfg = _cfg(tmp_path)
    first = certify(target, cfg)
    assert first.violations

    calls = {"n": 0}

    def boom(*args, **kwargs):
        calls["n"] += 1
        raise AssertionError("the search was re-run on a cache hit")

    monkeypatch.setattr(certify_mod, "_certify_states", boom)
    monkeypatch.setattr(certify_mod, "_certify_sequences", boom)

    second = certify(target, cfg)
    assert calls["n"] == 0
    assert second.violations == first.violations
    assert any("incremental cache" in note for note in second.notes)


def test_changed_budget_is_a_miss(tmp_path):
    target = _Counter()
    first = certify(target, _cfg(tmp_path, max_depth=2))
    second = certify(target, _cfg(tmp_path, max_depth=3))
    assert second.max_depth == 3
    assert not any("incremental cache" in note for note in second.notes)
    assert len(list(tmp_path.glob("*.json"))) == 2
    assert first.max_depth == 2


def test_changed_invariant_filter_is_a_miss(tmp_path):
    target = _Counter()
    certify(target, _cfg(tmp_path))
    filtered = certify(target, _cfg(tmp_path, invariant_filter=("other",)))
    assert not any("incremental cache" in note for note in filtered.notes)
    assert len(list(tmp_path.glob("*.json"))) == 2


def test_corrupt_entry_is_a_miss(tmp_path):
    target = _Counter()
    cfg = _cfg(tmp_path)
    first = certify(target, cfg)
    for path in tmp_path.glob("*.json"):
        path.write_text("{not json", encoding="utf-8")
    second = certify(target, cfg)
    assert second.violations == first.violations
    assert not any("incremental cache" in note for note in second.notes)


def test_certificate_roundtrip():
    cert = certify(_Counter(), CertifyConfig(max_depth=2))
    rebuilt = CoverageCertificate.from_dict(cert.to_dict())
    assert rebuilt.to_dict() == cert.to_dict()
