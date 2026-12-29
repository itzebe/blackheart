"""Synthetic models are proposals until a proof registers them."""

from __future__ import annotations

import json
from types import SimpleNamespace

from blackheart.lessons.generated import list_generated, make_generated_target
from blackheart.lessons.synth import (
    INCOMPLETE,
    INVALID,
    NO_PROVIDER,
    PROVEN,
    synthesize,
    validate_module,
)

PROVEN_MODULE = '''from dataclasses import dataclass, field
from blackheart.invariants.engine import InvariantSpec, OpSpec, Target

@dataclass
class S:
    balances: dict = field(default_factory=dict)
    total: int = 0

def invariant(st):
    return st.total >= sum(st.balances.values())

class Vulnerable(Target):
    name = "generated-vulnerable"
    def reset(self):
        return S({"attacker": 0, "victim": 100}, 100)
    def ops(self):
        return [OpSpec("mint", ["attacker"], {"amount": [1, 10]})]
    def invariants(self):
        return [InvariantSpec("generated-total", "total covers balances", invariant)]
    def step(self, state, op, actor, params):
        if op == "mint":
            state.balances[actor] = state.balances.get(actor, 0) + int(params["amount"])
    def snapshot(self, state):
        return {"total": state.total, **state.balances}

class Guarded(Vulnerable):
    name = "generated-guarded"
    def step(self, state, op, actor, params):
        if op == "mint":
            amount = int(params["amount"])
            state.balances[actor] = state.balances.get(actor, 0) + amount
            state.total = state.total + amount
'''

BROKEN_CONTROL_MODULE = PROVEN_MODULE.replace(
    '''        if op == "mint":
            amount = int(params["amount"])
            state.balances[actor] = state.balances.get(actor, 0) + amount
            state.total = state.total + amount''',
    '''        if op == "mint":
            state.balances[actor] = state.balances.get(actor, 0) + int(params["amount"])''',
)


def _tactic():
    return SimpleNamespace(
        id="synthetic-test", name="unbacked mint", family="accounting",
        mechanism="a mint raises balances without raising total supply",
        signals=("mint",), category="accounting-manipulation")


def _reply(module: str, name: str = "generated-test") -> dict:
    return {"model_name": name, "module": module,
            "control_change": "guarded mint raises total supply"}


def test_a_proven_pair_is_registered_and_loadable(tmp_path):
    result = synthesize(_tactic(), out_dir=tmp_path,
                        completer=lambda _prompt: _reply(PROVEN_MODULE),
                        depth=3, max_sequences=2000, timeout=30)
    assert result.status == PROVEN, result.detail
    assert result.invariant_id == "generated-total"
    assert result.path
    assert list_generated(tmp_path)[0].name == "generated-test"
    vulnerable = make_generated_target("generated-test", root=tmp_path)
    guarded = make_generated_target("Guarded", root=tmp_path)
    assert vulnerable.name == "generated-vulnerable"
    assert guarded.name == "generated-guarded"


def test_a_guarded_break_is_refused_and_nothing_is_registered(tmp_path):
    result = synthesize(_tactic(), out_dir=tmp_path,
                        completer=lambda _prompt: _reply(BROKEN_CONTROL_MODULE),
                        depth=3, max_sequences=2000, timeout=30)
    assert result.status == INVALID
    assert "guarded" in result.detail
    assert not list_generated(tmp_path)


def test_dangerous_generated_code_is_refused(tmp_path):
    bad = PROVEN_MODULE.replace(
        "from dataclasses import dataclass, field",
        "import os\nfrom dataclasses import dataclass, field")
    result = synthesize(_tactic(), out_dir=tmp_path,
                        completer=lambda _prompt: _reply(bad),
                        depth=3, max_sequences=2000, timeout=30)
    assert result.status == INVALID
    assert "import os" in result.detail
    assert not list_generated(tmp_path)


def test_dunder_access_is_refused():
    source = PROVEN_MODULE.replace(
        "return st.total >= sum(st.balances.values())",
        "return st.__class__ is not None")
    assert "attribute '__class__' is not allowed" in validate_module(source)


def test_no_provider_is_not_a_success(tmp_path):
    class EmptyRouter:
        def available(self):
            return []

    result = synthesize(_tactic(), out_dir=tmp_path, router=EmptyRouter())
    assert result.status == NO_PROVIDER
    assert not result.proven
    assert not list_generated(tmp_path)


def test_a_truncated_proof_is_incomplete_not_proven(tmp_path):
    result = synthesize(_tactic(), out_dir=tmp_path,
                        completer=lambda _prompt: _reply(PROVEN_MODULE),
                        depth=4, max_sequences=1, timeout=30)
    assert result.status == INCOMPLETE
    assert not result.proven
    assert not list_generated(tmp_path)


def test_generated_model_index_is_json(tmp_path):
    synthesize(_tactic(), out_dir=tmp_path,
               completer=lambda _prompt: _reply(PROVEN_MODULE),
               depth=3, max_sequences=2000, timeout=30)
    payload = json.loads((tmp_path / "index.json").read_text())
    assert payload[0]["name"] == "generated-test"
    assert payload[0]["sha256"]


def test_lessons_synthesize_cli_and_models_list(tmp_path, capsys, monkeypatch):
    from blackheart.cli import main
    from blackheart.lessons import synth as synth_module
    from blackheart.tactics import Provenance, TacticCorpus, make_tactic

    tactic = make_tactic("unbacked mint", "accounting",
                         "a mint raises balances without raising total supply",
                         Provenance.of("test", "synthetic"),
                         category="", signals=("mint",), ident="synthetic-test")
    corpus_path = tmp_path / "corpus.json"
    TacticCorpus(path=corpus_path, tactics=[tactic]).save()

    def fake_provider(*_args, **_kwargs):
        return _reply(PROVEN_MODULE), "", "injected", "test-model"

    monkeypatch.setattr(synth_module, "_call_provider", fake_provider)
    code = main(["lessons", "synthesize", "--tactic", "synthetic-test",
                 "--corpus", str(corpus_path), "--out", str(tmp_path / "models"),
                 "--depth", "3", "--max-sequences", "2000", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == PROVEN
    assert payload["path"]

    code = main(["lessons", "models", "--root", str(tmp_path / "models"), "--json"])
    assert code == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["count"] == 1
    assert listed["models"][0]["name"] == "generated-test"


def test_registry_falls_back_to_a_proven_generated_model(tmp_path, monkeypatch):
    from blackheart.invariants.registry import make_target

    synthesize(_tactic(), out_dir=tmp_path,
               completer=lambda _prompt: _reply(PROVEN_MODULE),
               depth=3, max_sequences=2000, timeout=30)
    monkeypatch.setenv("BLACKHEART_GENERATED_MODELS", str(tmp_path))
    assert make_target("generated-test").name == "generated-vulnerable"


def test_tampered_generated_model_is_refused(tmp_path):
    synthesize(_tactic(), out_dir=tmp_path,
               completer=lambda _prompt: _reply(PROVEN_MODULE),
               depth=3, max_sequences=2000, timeout=30)
    path = tmp_path / "generated-test" / "model.py"
    path.write_text(path.read_text() + "\n# tampered\n", encoding="utf-8")
    try:
        make_generated_target("generated-test", root=tmp_path)
    except ValueError as exc:
        assert "content hash" in str(exc)
    else:  # pragma: no cover - a tamper that loads would be a defect
        raise AssertionError("a tampered generated model was loaded")


def test_lessons_audit_synthesizes_an_unmapped_mechanism(tmp_path, capsys, monkeypatch):
    from blackheart.cli import main
    from blackheart.lessons import synth as synth_module
    from blackheart.tactics.feeds import FEEDS, FeedCache

    feed = next(f for f in FEEDS if f.id == "sherlock-audit")
    cache = FeedCache(tmp_path / "cache")
    cache.put(feed.url, body=json.dumps({"items": [
        {"id": 9, "status": "FINISHED", "title": "Quux Contest"}]}))
    cache.put("https://audits.sherlock.xyz/api/contests/9", body=json.dumps({
        "report": "# Issue H-1: Quux state drift\n\n"
                  "`quux()` leaves `zorp` stale after the call. The cached value "
                  "is read by the next operation and the contract never refreshes "
                  "it, so a later caller observes state that no longer agrees with "
                  "the stored accounting record.\n"}))

    def fake_provider(*_args, **_kwargs):
        return _reply(PROVEN_MODULE), "", "injected", "test-model"

    monkeypatch.setattr(synth_module, "_call_provider", fake_provider)
    code = main(["lessons", "audit", "--corpus", str(tmp_path / "c.json"),
                 "--cache", str(tmp_path / "cache"), "--offline", "--limit", "1",
                 "--synthesize", "--model-out", str(tmp_path / "models"),
                 "--model-limit", "1", "--model-max-sequences", "2000", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["new_or_unmapped"] == 1
    assert payload["synthesis"][0]["status"] == PROVEN
    assert list_generated(tmp_path / "models")


def test_a_generated_module_that_raises_is_invalid_not_incomplete(tmp_path):
    bad = PROVEN_MODULE.replace(
        'OpSpec("mint", ["attacker"], {"amount": [1, 10]})',
        'OpSpec("mint", ["attacker"], params={"amount": [1, 10]})')
    result = synthesize(_tactic(), out_dir=tmp_path,
                        completer=lambda _prompt: _reply(bad),
                        depth=3, max_sequences=2000, timeout=30)
    assert result.status == INVALID
    assert "params" in result.detail
    assert not list_generated(tmp_path)


def test_prompt_names_the_exact_model_api():
    from blackheart.lessons.synth import _prompt

    text = _prompt(_tactic())
    assert "param_domain" in text
    assert "op == 'withdraw'" in text
    assert "step(self, state, op, actor, params)" in text
