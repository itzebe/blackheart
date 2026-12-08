"""A certified JS/TS witness is replayed on the real source through Node.

The model-level hunt proves the break on a reference model; this adapter proves
whether the *actual* class reproduces it, with the guarded twin as the
discriminating control.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.js_ts_repro import render_harness, run_js_ts_repro
from blackheart.ingest.source_model import derive_model_target

VULNERABLE = """
export class Token {
  constructor() { this.balances = {}; this.total = 0; }
  transfer(from, to, amount) {
    this.balances[to] += amount;
  }
}
"""

GUARDED = """
export class Token {
  constructor() { this.balances = {}; this.total = 0; }
  transfer(from, to, amount) {
    if (this.balances[from] < amount) throw new Error("insufficient");
    this.balances[from] -= amount;
    this.balances[to] += amount;
  }
}
"""

needs_node = pytest.mark.skipif(shutil.which("node") is None,
                                reason="node is not installed")


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


@needs_node
def test_vulnerable_source_is_reproduced(tmp_path: Path):
    path = _write(tmp_path, "token.js", VULNERABLE)
    model = derive_model_target(str(path))
    cert = certify(model.target, CertifyConfig(max_depth=3, max_sequences=200000))
    assert cert.broke
    outcome = run_js_ts_repro(model, cert.violations[0], source_path=str(path))
    assert outcome.status == "REPRODUCED", outcome.detail
    assert outcome.observed["after"] != outcome.observed["total"]


@needs_node
def test_guarded_twin_does_not_reproduce(tmp_path: Path):
    path = _write(tmp_path, "token.js", GUARDED)
    model = derive_model_target(str(path))
    witness = {"minimal_sequence": [
        {"action": "transfer",
         "params": {"from": "bob", "to": "alice", "amount": 1}}]}
    outcome = run_js_ts_repro(model, witness, source_path=str(path))
    assert outcome.status == "FAIL", outcome.detail


SUPPLY_MINT = """
export class Token {
  constructor(name, symbol, totalSupply) {
    this.name = name; this.symbol = symbol;
    this.totalSupply = totalSupply; this.balances = {};
  }
  mint(to, amount) {
    this.balances[to] += amount;
    this.totalSupply += amount;
  }
}
"""

GUARDED_SUPPLY_MINT = """
export class Token {
  constructor(name, symbol, totalSupply) {
    this.name = name; this.symbol = symbol;
    this.totalSupply = totalSupply; this.balances = {};
  }
  mint(to, amount) {
    if (amount > 100) throw new Error("too much");
    this.balances[to] += amount;
    this.totalSupply += amount;
  }
}
"""


@needs_node
def test_supply_witness_reproduces_with_camelcase_total(tmp_path: Path):
    path = _write(tmp_path, "token.js", SUPPLY_MINT)
    model = derive_model_target(str(path))
    cert = certify(model.target, CertifyConfig(max_depth=3, max_sequences=200000))
    assert cert.broke
    witness = cert.violations[0]
    assert witness["invariant_id"] == "supply-authorization"
    outcome = run_js_ts_repro(model, witness, source_path=str(path))
    assert outcome.status == "REPRODUCED", outcome.detail
    assert outcome.observed["invariant"] == "supply-authorization"


def test_guarded_mint_is_not_flagged(tmp_path: Path):
    path = _write(tmp_path, "token.js", GUARDED_SUPPLY_MINT)
    model = derive_model_target(str(path))
    assert model.target._unauth_mint == frozenset()


@needs_node
def test_typescript_source_is_reproduced(tmp_path: Path):
    path = _write(tmp_path, "token.ts", VULNERABLE)
    model = derive_model_target(str(path))
    cert = certify(model.target, CertifyConfig(max_depth=3, max_sequences=200000))
    outcome = run_js_ts_repro(model, cert.violations[0], source_path=str(path))
    assert outcome.status == "REPRODUCED", outcome.detail


def test_render_embeds_the_sequence(tmp_path: Path):
    path = _write(tmp_path, "token.js", VULNERABLE)
    model = derive_model_target(str(path))
    harness = render_harness(
        model, [{"action": "transfer", "params": {"to": "alice", "amount": 1}}],
        source_path=str(path))
    assert '"action": "transfer"' in harness
    assert "REPRODUCED" in harness


def test_missing_node_is_unavailable(tmp_path: Path, monkeypatch):
    path = _write(tmp_path, "token.js", VULNERABLE)
    model = derive_model_target(str(path))
    monkeypatch.setattr("blackheart.ingest.js_ts_repro.shutil.which",
                        lambda _name: None)
    outcome = run_js_ts_repro(
        model, {"minimal_sequence": [
            {"action": "transfer", "params": {"to": "alice", "amount": 1}}]},
        source_path=str(path))
    assert outcome.status == "UNAVAILABLE"
